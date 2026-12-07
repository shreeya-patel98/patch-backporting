#!/usr/bin/env python3
"""Run kport on kport-bench cases and score each result against the engineer's patch.

Each case starts at the commit before the engineer's fix and gets only the
upstream sha. Outcomes:
  exact    - same changed lines as the engineer's merged patch
  differs  - kport produced a patch that differs (needs review: equivalent or wrong)
  abstain  - kport produced no patch

Nothing is spent unless --go is given; without it, the selection and the
worst-case cost are printed.

  run_bench.py --split dev --sample 30 [--tier T3] [--family ciqlts9_2] [--go]
  run_bench.py --ids 1520-0 1611-2 --go
"""
import argparse, json, os, queue, random, re, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = Path.home() / "ciq/portgpt-work/kport-bench"
REPO = Path.home() / "ciq/kernel-src-tree"
WORK = Path.home() / "ciq/portgpt-work"
PY = HERE.parent.parent / ".venv/bin/python"
TOOL = HERE.parent / "ciq_portgpt.py"


def changed_from_text(diff_text):
    c = Counter()
    for l in diff_text.splitlines():
        if l[:1] in "+-" and not l.startswith(("+++", "---")):
            c[l[0] + " ".join(l[1:].split())] += 1
    return c


def engineer_changes(sha):
    out = subprocess.run(["git", "show", "--format=", "-U0", "--no-renames", sha],
                         cwd=REPO, capture_output=True, text=True).stdout
    return changed_from_text(out)


def select(cases, a):
    pool = [c for c in cases if c["upstream"] and c["tier_guess"] not in ("T1", "none")]
    if a.ids:
        want = set(a.ids)
        return [c for c in cases if c["id"] in want]
    if a.split:
        pool = [c for c in pool if c["held_out"] == (a.split == "held-out")]
    if a.tier:
        pool = [c for c in pool if c["tier_guess"] == a.tier]
    if a.family:
        pool = [c for c in pool if c["family"] == a.family]
    random.Random(a.seed).shuffle(pool)
    return pool[:a.sample]


def env_with_key():
    env = dict(os.environ)
    envsh = HERE.parent.parent / ".env.sh"
    if "ANTHROPIC_API_KEY" not in env and envsh.exists():
        m = re.search(r"ANTHROPIC_API_KEY=['\"]?([^'\"\s]+)", envsh.read_text())
        if m:
            env["ANTHROPIC_API_KEY"] = m.group(1)
    return env


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ids", nargs="*")
    ap.add_argument("--split", choices=["dev", "held-out"], default="dev")
    ap.add_argument("--sample", type=int, default=30)
    ap.add_argument("--tier")
    ap.add_argument("--family")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--max-cost", type=float, default=3.0, help="per case (USD)")
    ap.add_argument("--budget", type=float, default=40.0, help="stop the batch at this total (USD)")
    ap.add_argument("--go", action="store_true", help="actually run (spends API credit)")
    ap.add_argument("--no-precedent", action="store_true", help="baseline: disable precedent search")
    ap.add_argument("--workers", type=int, default=4, help="cases run in parallel (own worktree each)")
    a = ap.parse_args()

    if a.split == "held-out" and not a.ids:
        print("NOTE: held-out cases are for measurement only — do not tune on these results.")
    cases = [json.loads(l) for l in open(BENCH / "cases.jsonl")]
    base = {}
    if (BENCH / "baseline_cherrypick.jsonl").exists():
        base = {json.loads(l)["id"]: json.loads(l)["outcome"] for l in open(BENCH / "baseline_cherrypick.jsonl")}
    sel = select(cases, a)

    print(f"{len(sel)} cases, worst case ${len(sel) * a.max_cost:.0f} (budget ${a.budget:.0f})")
    print("tiers:", dict(Counter(c["tier_guess"] for c in sel)), " branches:", dict(Counter(c["family"] for c in sel)))
    if not a.go:
        for c in sel:
            print(f"  {c['id']:9} {c['family']:11} {c['tier_guess']:4} {c['upstream'][:12]} {c['subject'][:60]}")
        print("dry run — add --go to run")
        return

    out = BENCH / "runs" / time.strftime("%m%d-%H%M%S")
    out.mkdir(parents=True)
    env, results = env_with_key(), []
    state = {"spent": 0.0, "reserved": 0.0, "done": 0}
    lock = threading.Lock()
    slots = queue.Queue()
    for w in range(a.workers):
        slots.put(w)
    jobs = max(1, (os.cpu_count() or 4) // a.workers)

    def one(c):
        with lock:
            if state["spent"] + state["reserved"] + a.max_cost > a.budget:
                return None
            state["reserved"] += a.max_cost
        w = slots.get()
        try:
            cve = c["cve"] or "CVE-UNKNOWN"
            start = subprocess.run(["git", "rev-parse", c["start"]], cwd=REPO,
                                   capture_output=True, text=True).stdout.strip()
            log = out / f"{c['id']}.log"
            t0 = time.time()
            with open(log, "w") as lf:
                subprocess.run([str(PY), str(TOOL), c["upstream"], c["base"], "--cve", cve,
                                "--jira", "VULN-0", "--cve-tag", c["tag"], "--target", start,
                                "--max-cost", str(a.max_cost), "--fresh", "--no-commit",
                                "--precedent-before", c["merged_at"], "--exclude-family", c["family"],
                                "--worktree", f"kst-w{w}", "--run-tag", c["id"], "--jobs", str(jobs),
                                "--build-dir", str(WORK / f"build-w{w}-{c['family']}")]
                               + (["--no-precedent"] if a.no_precedent else []),
                               stdout=lf, stderr=subprocess.STDOUT, env=env)
            secs = int(time.time() - t0)
            text = log.read_text()
            costs = re.findall(r"total cost: \$([0-9.]+)", text)
            cost = float(costs[-1]) if costs else 0.0
            rdir = WORK / "runs" / f"{c['base']}-{cve}-{c['id']}"
            patch = rdir / "backport.patch"
            if patch.exists() and patch.stat().st_size:
                ptext = patch.read_text()
                (out / f"{c['id']}.patch").write_text(ptext)
                mine, eng = changed_from_text(ptext), engineer_changes(c["sha"])
                outcome = "exact" if mine == eng else "differs"
                extra = sum((mine - eng).values()) + sum((eng - mine).values())
            else:
                outcome, extra = "abstain", None
            prec = rdir / "PRECEDENT"
            r = {"id": c["id"], "family": c["family"], "tier": c["tier_guess"], "pr": c["pr"],
                 "pr_pos": c["pr_pos"], "outcome": outcome, "lines_off": extra, "cost": cost,
                 "secs": secs, "cherrypick": base.get(c["id"]),
                 "precedent_used": prec.read_text().strip() if prec.exists() else None}
        finally:
            slots.put(w)
        with lock:
            state["reserved"] -= a.max_cost
            state["spent"] += cost
            state["done"] += 1
            results.append(r)
            with open(out / "results.jsonl", "a") as f:
                f.write(json.dumps(r) + "\n")
            print(f"[{state['done']}/{len(sel)}] {c['id']:9} {c['family']:11} {c['tier_guess']:4} -> {outcome:8}"
                  f" off={extra} ${cost:.2f} {secs}s (total ${state['spent']:.2f})", flush=True)
        return r

    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(one, sel))
    if len(results) < len(sel):
        print(f"budget reached: {len(sel) - len(results)} cases not run")
    spent = state["spent"]

    by = defaultdict(Counter)
    for r in results:
        for k in (r["tier"], r["family"], "ALL"):
            by[k][r["outcome"]] += 1
    lines = [f"{'group':12} {'n':>3} {'exact':>6} {'differs':>8} {'abstain':>8}"]
    for k in sorted(by, key=lambda k: (k == "ALL", k)):
        b = by[k]
        lines.append(f"{k:12} {sum(b.values()):>3} {b['exact']:>6} {b['differs']:>8} {b['abstain']:>8}")
    lines.append(f"total cost ${spent:.2f}; 'differs' need review (equivalent vs wrong)")
    (out / "summary.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines)); print("results in", out)


if __name__ == "__main__":
    main()
