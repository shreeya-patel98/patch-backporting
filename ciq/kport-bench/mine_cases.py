#!/usr/bin/env python3
"""kport Phase 0 (kport-bench): mine merged CVE backports from ctrliq/kernel-src-tree into a test set.

Source of truth = merged PRs (rebase-merged, so a PR's commits are the last
`commits.totalCount` commits ending at mergeCommit). One row per CVE commit:
start point (parent), the human's diff (answer), upstream sha, PR grouping,
and an automatic difficulty label. No LLM calls.

Excluded: RLC "Rebase Custom Changes" PRs, Rebuild_History imports, commits
without a cve/cve-pre/cve-bf header, PRs into main.

  mine_cases.py [--repo ~/ciq/kernel-src-tree] [--out ~/ciq/portgpt-work/kport-bench]
"""
import argparse, json, os, re, subprocess, sys, time
from collections import Counter, defaultdict

GH_REPO = "ctrliq/kernel-src-tree"
# Branches CIQ maintains for kport (LTS, CBR, latest-RLC families, CLK)
FAMILIES = {"ciqlts8_6", "ciqlts9_2", "ciqlts9_4", "ciqlts9_6", "ciqcbr7_9",
            "rlc-8", "rlc-9", "rlc-10", "ciq-6.12.y", "ciq-6.18.y"}
HELD_OUT_AFTER = "2026-07-01"          # model knowledge cutoff: June 2026
QUERY = """query($endCursor: String) {
  repository(owner: "ctrliq", name: "kernel-src-tree") {
    pullRequests(states: MERGED, first: 40, after: $endCursor,
                 orderBy: {field: CREATED_AT, direction: DESC}) {
      pageInfo { hasNextPage endCursor }
      nodes { number title baseRefName mergedAt author { login }
              mergeCommit { oid } commits { totalCount } }
    }
  }
}"""
HDR = re.compile(r"^(jira|cve-pre|cve-bf|cve|commit-author|commit-source|commit-note|commit|upstream-diff)(?:\s+(.*)|\s*)$")
SHA = re.compile(r"\b[0-9a-f]{12,40}\b")
PRECEDENT = re.compile(r"stable|linux-\d|\d\.\d+\.y|centos|rhel|red hat|backport", re.I)


def run(*args, repo=None, ok_fail=False):
    r = subprocess.run(args, cwd=repo, capture_output=True, text=True)
    if r.returncode and not ok_fail:
        sys.exit(f"failed: {' '.join(args)}\n{r.stderr}")
    return r.stdout if r.returncode == 0 else None


def family(base):
    if base.startswith("rlc-"):
        return base.split("/")[0]
    return base.removesuffix("-next")


def fetch_prs(cache):
    if os.path.exists(cache):
        return json.load(open(cache))
    prs, cursor = [], None
    while True:                               # manual paging: GitHub 502s on big pages
        args = ["gh", "api", "graphql", "-f", f"query={QUERY}"]
        if cursor:
            args += ["-f", f"endCursor={cursor}"]
        for attempt in range(5):
            out = run(*args, ok_fail=True)
            if out:
                break
            time.sleep(5 * (attempt + 1))
        else:
            sys.exit(f"GitHub API kept failing after {len(prs)} PRs")
        page = json.loads(out)["data"]["repository"]["pullRequests"]
        prs += page["nodes"]
        if not page["pageInfo"]["hasNextPage"]:
            break
        cursor = page["pageInfo"]["endCursor"]
    json.dump(prs, open(cache, "w"))
    return prs


def headers(body):
    h = {}
    lines = body.splitlines()
    for i, l in enumerate(lines[:40]):
        m = HDR.match(l)
        if not m or m.group(1) in h:
            continue
        val = (m.group(2) or "").strip()
        if m.group(1) == "upstream-diff":          # take continuation lines too
            cont = []
            for nl in lines[i + 1:i + 15]:
                if not nl.strip() or HDR.match(nl):
                    break
                cont.append(nl.strip())
            val = " ".join([val.lstrip("|").strip()] + cont).strip()
        h[m.group(1)] = val
    return h


def changed_lines(repo, sha):
    """+/- lines with whitespace collapsed, and touched files."""
    out = run("git", "show", "--format=", "-U0", "--no-renames", sha, repo=repo, ok_fail=True)
    if out is None:
        return None, None
    lines, files = Counter(), set()
    for l in out.splitlines():
        if l.startswith("+++ b/") or l.startswith("--- a/"):
            files.add(l[6:])
        elif l[:1] in "+-" and not l.startswith(("+++", "---")):
            lines[l[0] + " ".join(l[1:].split())] += 1
    return lines, files


def label(repo, sha, up, note):
    """identical | context-only | dropped-hunks | changed | no-upstream (+ note-based hints)."""
    if not up:
        return "no-upstream", {}
    mine, mf = changed_lines(repo, sha)
    theirs, tf = changed_lines(repo, up)
    if theirs is None:
        return "no-upstream", {}
    def pid(s):
        return subprocess.run(["git", "patch-id", "--stable"], input=run("git", "show", s, repo=repo),
                              capture_output=True, text=True, cwd=repo).stdout.split()[:1]
    if pid(sha) == pid(up):
        kind = "identical"
    elif mine == theirs:
        kind = "context-only"
    elif not (mine - theirs) and mf <= tf:
        kind = "dropped-hunks"          # strict subset of upstream's changes
    else:
        kind = "changed"
    extra = {"added_not_upstream": sum((mine - theirs).values()),
             "upstream_not_taken": sum((theirs - mine).values()),
             "upstream_size": sum(theirs.values())}
    return kind, extra


def tier_guess(kind, note, source=""):
    """Automatic, UNVERIFIED tier hint (see PLAN.md tiers)."""
    if kind == "no-upstream":
        return "none"                   # no mainline commit (e.g. pre-merge errata fixes)
    if kind in ("identical", "context-only") and not note:
        return "T1"
    if kind in ("identical", "context-only", "dropped-hunks"):
        return "T2"
    if source and kind == "changed":
        return "T3"                     # commit-source names a precedent (stable/CentOS/sha)
    if note and PRECEDENT.search(note):
        return "T3"
    if note and len(SHA.findall(note)) >= 1:
        return "T4?"                    # names other commits: fragments or prereqs
    return "T5?"                        # changed lines with no named source


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.expanduser("~/ciq/kernel-src-tree"))
    ap.add_argument("--out", default=os.path.expanduser("~/ciq/portgpt-work/kport-bench"))
    ap.add_argument("--no-fetch", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if not a.no_fetch:
        run("git", "fetch", "-q", "origin", repo=a.repo)

    prs = fetch_prs(os.path.join(a.out, "prs.json"))
    rows, skipped = [], Counter()
    for pr in prs:
        base, title = pr["baseRefName"], pr["title"]
        if family(base) not in FAMILIES:
            skipped["pr:other-branch"] += 1; continue
        if re.search(r"rebase custom changes", title, re.I):
            skipped["pr:rlc-rebase"] += 1; continue
        mc, n = (pr.get("mergeCommit") or {}).get("oid"), pr["commits"]["totalCount"]
        if not mc or run("git", "cat-file", "-e", mc + "^{commit}", repo=a.repo, ok_fail=True) is None:
            skipped["pr:merge-commit-missing"] += 1; continue
        shas = run("git", "rev-list", "--no-merges", f"-n{n}", mc, repo=a.repo).split()[::-1]
        bot = (pr.get("author") or {}).get("login", "").startswith("app/")
        for pos, sha in enumerate(shas):
            body = run("git", "show", "-s", "--format=%B", sha, repo=a.repo)
            if re.search(r"^Rebuild_History", body, re.M):
                skipped["commit:rebuild-history"] += 1; continue
            h = headers(body)
            tag = next((t for t in ("cve", "cve-pre", "cve-bf") if t in h), None)
            if not tag:
                skipped["commit:no-cve-header"] += 1; continue
            up = (SHA.findall(h.get("commit", "")) or [None])[0]
            note = h.get("upstream-diff", "")
            source = h.get("commit-source", "")
            kind, extra = label(a.repo, sha, up, note)
            rows.append({
                "id": f"{pr['number']}-{pos}", "pr": pr["number"], "pr_pos": pos,
                "pr_size": len(shas), "pr_by_bot": bot, "base": base,
                "family": family(base), "merged_at": pr["mergedAt"],
                "held_out": pr["mergedAt"] >= HELD_OUT_AFTER,
                "sha": sha, "start": sha + "^", "upstream": up,
                "tag": tag, "cve": h[tag].split()[0] if h[tag] else None,
                "subject": body.splitlines()[0], "upstream_diff": note,
                "kind": kind, "commit_source": source,
                "tier_guess": tier_guess(kind, note, source), **extra})

    path = os.path.join(a.out, "cases.jsonl")
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")

    # summary
    by = defaultdict(Counter)
    for r in rows:
        by[r["family"]][r["tier_guess"]] += 1
        by[r["family"]]["_total"] += 1
        by[r["family"]]["_held_out"] += r["held_out"]
        by[r["family"]]["_undocumented"] += r["kind"] == "changed" and not r["upstream_diff"]
    tiers = ["T1", "T2", "T3", "T4?", "T5?", "none"]
    print(f"{'family':14} {'total':>6} " + " ".join(f"{t:>5}" for t in tiers)
          + f" {'held':>5} {'undoc':>5}")
    for fam in sorted(by):
        c = by[fam]
        print(f"{fam:14} {c['_total']:>6} " + " ".join(f"{c[t]:>5}" for t in tiers)
              + f" {c['_held_out']:>5} {c['_undocumented']:>5}")
    print("skipped:", dict(skipped))
    print("wrote", path, len(rows), "cases")


if __name__ == "__main__":
    main()
