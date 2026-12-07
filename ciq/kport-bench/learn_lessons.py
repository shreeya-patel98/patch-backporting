#!/usr/bin/env python3
"""kport: learn how CIQ engineers resolve hard backports, in independent batches.

Step 1 (per case): Claude reads one dev case (upstream patch, engineer's patch,
notes, commit-source, PR context) and returns a structured record: verified
tier, code source, conflict patterns, whether it was documented, and a lesson.
Step 2 (per batch): the batch's records are condensed into lesson set vN.
Step 3 (merge): v1..vN are compared; lessons seen in several batches are kept,
one-offs are listed separately for human review.

Only DEV cases are used. Held-out cases are never read.
Hard spending cap: --budget (default $30, refuses anything above $50).
Resumable: cases already in batch-N/cases.jsonl are skipped.

  learn_lessons.py [--batches 4] [--budget 30] [--dry-run]
"""
import argparse, json, os, random, re, subprocess, sys, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import anthropic

MODEL = "claude-opus-5-5"
PRICE_IN, PRICE_OUT, PRICE_CACHE_READ, PRICE_CACHE_WRITE = 4.0, 20.0, 0.20, 5.0  # $/MTok
HARD_LIMIT = 50.0
MAX_PATCH_LINES = 400
REPO = Path.home() / "ciq/kernel-src-tree"
BENCH = Path.home() / "ciq/portgpt-work/kport-bench"
OUT = BENCH / "lessons"
PRS = {p["number"]: ((p.get("mergeCommit") or {}).get("oid"), p["commits"]["totalCount"])
       for p in json.load(open(BENCH / "prs.json"))}

TIERS = """Tiers (what the backport needed):
T1 clean: upstream applies; only context/line drift.
T2 mechanical: context conflicts, older names/APIs/struct members/signatures here (often "missing commit X"),
   hunks dropped because the code doesn't exist here, trivial build fixes (casts). Same logic as upstream.
T3 precedent or prereqs: code taken from an existing backport (linux-X.y stable, CentOS Stream / RHEL, FIPS,
   or another CIQ branch), or upstream prerequisite commits cherry-picked in the same PR.
T4 fragments: specific hunks taken from OTHER named upstream commits and combined with the fix.
T5 hand adaptation: logic written/changed by the engineer with no upstream or precedent source - e.g. kABI
   preservation (RH_KABI_*, rh_reserved), applying the fix to an older code path upstream doesn't have,
   rewriting a condition by reasoning, extra initialisation for old allocation paths.
T6 should be engineer-led: embargo, large feature series, x86 entry/KVM/mm core where risk is very high."""

SYSTEM = f"""You analyse merged CIQ kernel CVE backports so an automated backport system (kport) can learn
how CIQ engineers resolve conflicts. CIQ maintains enterprise kernels (LTS 8.6/9.2/9.4/9.6, CBR 7.9,
RLC 8/9/10 rolling, CLK 6.12/6.18). Rules CIQ follows: no invented code where an upstream or precedent
source exists; prefer prerequisites and existing backports over hand adaptation; every difference from
upstream must be explained in an `upstream-diff` note; `commit-source` names the code's origin.

{TIERS}

For each case you get the upstream commit, the engineer's merged commit, both diffs, the line-level
difference, headers and the other commits in the same PR. Judge from the evidence only. Be concise.
Lessons must be general and actionable for an automated tool (not a retelling of the case)."""

CASE_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["tier", "source", "patterns", "documented", "what_kport_needed", "lesson",
                 "confidence", "reason"],
    "properties": {
        "tier": {"type": "string", "enum": ["T1", "T2", "T3", "T4", "T5", "T6"]},
        "source": {"type": "string", "enum": ["upstream", "stable_backport", "centos_rhel_fips",
                                              "other_ciq_branch", "prereqs_in_pr",
                                              "other_upstream_commits", "hand_written", "mixed"]},
        "patterns": {"type": "array", "items": {"type": "string", "enum": [
            "context_only", "older_api_or_name", "dropped_absent_code", "precedent_backport",
            "prereq_in_pr", "fragment_of_other_commit", "predecessor_code_path", "kabi_preservation",
            "extra_init", "build_fix", "semantic_rewrite", "locking_difference", "other"]}},
        "documented": {"type": "boolean"},
        "what_kport_needed": {"type": "string"},
        "lesson": {"type": "string"},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "reason": {"type": "string"},
    },
}


class Budget:
    def __init__(self, limit):
        self.limit, self.spent, self.lock = limit, 0.0, threading.Lock()

    def reserve(self, worst):
        with self.lock:
            if self.spent + worst > self.limit:
                return False
            self.spent += worst
            return True

    def settle(self, worst, usage):
        cost = (usage.input_tokens * PRICE_IN + usage.output_tokens * PRICE_OUT
                + (usage.cache_read_input_tokens or 0) * PRICE_CACHE_READ
                + (usage.cache_creation_input_tokens or 0) * PRICE_CACHE_WRITE) / 1e6
        with self.lock:
            self.spent += cost - worst
        return cost


def git(*a):
    return subprocess.run(["git", *a], cwd=REPO, capture_output=True, text=True).stdout


def clip(text, n=MAX_PATCH_LINES):
    lines = text.splitlines()
    if len(lines) <= n:
        return text
    return "\n".join(lines[:n]) + f"\n[... {len(lines) - n} more lines not shown ...]"


def evidence(c):
    eng_msg = git("show", "-s", "--format=%B", c["sha"])
    eng_diff = git("show", "--format=", "-U3", c["sha"])
    up_diff = git("show", "--format=%H %s", "-U3", c["upstream"])
    mc, n = PRS.get(c["pr"], (c["sha"], c["pr_size"]))
    pr_ctx = git("log", "--no-merges", "--reverse", "--format=%h %s", f"-n{n}", mc)
    norm = lambda s: " ".join(s.split())
    ch = lambda d: [l for l in d.splitlines() if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    e, u = ch(eng_diff), ch(up_diff)
    un, en = {norm(x) for x in u}, {norm(x) for x in e}
    extra = [x for x in e if norm(x) not in un]
    missing = [x for x in u if norm(x) not in en]
    return f"""Branch: {c['base']}  (family {c['family']})
PR #{c['pr']}: this is CVE commit {c['pr_pos'] + 1} of the PR. All commits in the PR (oldest first):
{clip(pr_ctx, 40)}

ENGINEER'S COMMIT MESSAGE:
{clip(eng_msg, 80)}

UPSTREAM PATCH ({c['upstream'][:12]}):
{clip(up_diff)}

ENGINEER'S MERGED PATCH ({c['sha'][:12]}):
{clip(eng_diff)}

LINES IN ENGINEER'S PATCH NOT IN UPSTREAM ({len(extra)}):
{clip(chr(10).join(extra), 80)}

UPSTREAM LINES NOT IN ENGINEER'S PATCH ({len(missing)}):
{clip(chr(10).join(missing), 80)}
"""


def call(client, budget, system, user, schema, max_tokens):
    worst = (60_000 * PRICE_IN + max_tokens * PRICE_OUT) / 1e6
    if not budget.reserve(worst):
        return None, 0.0, "budget"
    try:
        with client.beta.messages.stream(
                model=MODEL, max_tokens=max_tokens, system=system,
                messages=[{"role": "user", "content": user}],
                thinking={"type": "adaptive"},
                output_config={"effort": "medium",
                               "format": {"type": "json_schema", "schema": schema}},
                cache_control={"type": "ephemeral"},
                betas=["server-side-fallback-2026-07-01"], fallbacks="default") as stream:
            resp = stream.get_final_message()
    except anthropic.APIError as e:
        budget.settle(worst, type("U", (), {"input_tokens": 0, "output_tokens": 0,
                                            "cache_read_input_tokens": 0,
                                            "cache_creation_input_tokens": 0})())
        return None, 0.0, f"api-error: {e.__class__.__name__}: {str(e)[:200]}"
    cost = budget.settle(worst, resp.usage)
    if resp.stop_reason == "refusal":
        return None, cost, "refusal"
    text = "".join(b.text for b in resp.content if b.type == "text")
    try:
        return json.loads(text), cost, None
    except json.JSONDecodeError:
        return None, cost, f"bad-json (stop={resp.stop_reason})"


BATCH_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["lessons"],
    "properties": {"lessons": {"type": "array", "items": {
        "type": "object", "additionalProperties": False,
        "required": ["id", "lesson", "applies_when", "kport_action", "evidence_cases", "count"],
        "properties": {
            "id": {"type": "string"}, "lesson": {"type": "string"},
            "applies_when": {"type": "string"}, "kport_action": {"type": "string"},
            "evidence_cases": {"type": "array", "items": {"type": "string"}},
            "count": {"type": "integer"}}}}},
}

MERGE_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["confirmed", "one_offs", "conflicts"],
    "properties": {
        "confirmed": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["lesson", "applies_when", "kport_action", "seen_in_batches", "total_cases"],
            "properties": {"lesson": {"type": "string"}, "applies_when": {"type": "string"},
                           "kport_action": {"type": "string"},
                           "seen_in_batches": {"type": "array", "items": {"type": "string"}},
                           "total_cases": {"type": "integer"}}}},
        "one_offs": {"type": "array", "items": {
            "type": "object", "additionalProperties": False,
            "required": ["lesson", "batch", "cases"],
            "properties": {"lesson": {"type": "string"}, "batch": {"type": "string"},
                           "cases": {"type": "array", "items": {"type": "string"}}}}},
        "conflicts": {"type": "array", "items": {"type": "string"}},
    },
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--batches", type=int, default=4)
    ap.add_argument("--budget", type=float, default=30.0)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.budget > HARD_LIMIT:
        sys.exit(f"--budget {a.budget} is above the hard limit ${HARD_LIMIT}")

    cases = [json.loads(l) for l in open(BENCH / "cases.jsonl")]
    dev = [c for c in cases if not c["held_out"] and c["upstream"]
           and c["tier_guess"] not in ("T1", "none")]
    assert not any(c["held_out"] for c in dev)
    random.Random(a.seed).shuffle(dev)
    batches = [dev[i::a.batches] for i in range(a.batches)]
    print(f"{len(dev)} dev cases -> {a.batches} batches of ~{len(batches[0])}; budget ${a.budget:.0f}")
    if a.dry_run:
        ev = evidence(dev[0])
        print(f"sample evidence: {len(ev)} chars (~{len(ev)//4} tokens)")
        return

    client = anthropic.Anthropic()
    budget = Budget(a.budget)
    OUT.mkdir(parents=True, exist_ok=True)
    stopped = False

    for bi, batch in enumerate(batches, 1):
        bdir = OUT / f"batch-{bi}"
        bdir.mkdir(exist_ok=True)
        done = {}
        if (bdir / "cases.jsonl").exists():
            done = {json.loads(l)["id"]: json.loads(l) for l in open(bdir / "cases.jsonl")}
        todo = [c for c in batch if c["id"] not in done]
        lock = threading.Lock()

        def work(c):
            rec, cost, err = call(client, budget, SYSTEM, evidence(c), CASE_SCHEMA, 16000)
            row = {"id": c["id"], "family": c["family"], "pr": c["pr"], "auto_tier": c["tier_guess"],
                   "cost": round(cost, 4), "error": err, **(rec or {})}
            with lock:
                if err != "budget":
                    with open(bdir / "cases.jsonl", "a") as f:
                        f.write(json.dumps(row) + "\n")
            return err

        with ThreadPoolExecutor(a.workers) as ex:
            errs = list(ex.map(work, todo))
        if "budget" in errs:
            print(f"budget reached during batch {bi} (spent ${budget.spent:.2f}); stopping")
            stopped = True
            break
        recs = [json.loads(l) for l in open(bdir / "cases.jsonl")]
        good = [r for r in recs if not r.get("error")]
        print(f"batch {bi}: {len(good)}/{len(recs)} analysed, spent so far ${budget.spent:.2f}")

        if not (bdir / "lessons.json").exists():
            summary = "\n".join(json.dumps({k: r[k] for k in ("id", "family", "tier", "source", "patterns",
                                                             "documented", "what_kport_needed", "lesson")})
                                for r in good)
            les, _, err = call(client, budget, SYSTEM,
                               "These are analysed backport cases from one batch. Condense them into a "
                               "deduplicated set of general lessons for kport (max 25). For each: the "
                               "lesson, when it applies, the concrete action kport should take, the case ids "
                               "that support it, and how many cases.\n\n" + summary,
                               BATCH_SCHEMA, 32000)
            if les:
                (bdir / "lessons.json").write_text(json.dumps(les, indent=1))
            else:
                print(f"batch {bi} lesson synthesis failed: {err}")

    if stopped:
        print(f"total spent ${budget.spent:.2f}"); return
    sets = {f"v{i}": json.loads((OUT / f"batch-{i}" / "lessons.json").read_text())
            for i in range(1, a.batches + 1) if (OUT / f"batch-{i}" / "lessons.json").exists()}
    merged, _, err = call(client, budget, SYSTEM,
                          "Below are lesson sets v1..vN, each learned independently from a different "
                          "random batch of cases. Merge them. A lesson is CONFIRMED only if it appears "
                          "(same meaning) in at least 2 batches; list which batches. Lessons from only one "
                          "batch go to one_offs. List any lessons that contradict each other in conflicts.\n\n"
                          + json.dumps(sets), MERGE_SCHEMA, 32000)
    if merged:
        (OUT / "merged.json").write_text(json.dumps(merged, indent=1))
        print(f"merged: {len(merged['confirmed'])} confirmed, {len(merged['one_offs'])} one-offs, "
              f"{len(merged['conflicts'])} conflicts")
    else:
        print("merge failed:", err)
    print(f"total spent ${budget.spent:.2f}")


if __name__ == "__main__":
    main()
