#!/usr/bin/env python3
"""kport-bench baseline: what does a plain `git cherry-pick` get right?

For each case, cherry-pick the upstream commit onto the case's start point
in-memory (git merge-tree, no checkout) and compare the result with the
engineer's merged diff. No LLM calls.

Outcomes:
  conflict  - cherry-pick does not apply
  match     - applies, and the changed lines equal the engineer's
  differs   - applies cleanly but the result differs from what was merged
              (dangerous: a naive tool would ship this)

  baseline_cherrypick.py [--cases ~/ciq/portgpt-work/kport-bench/cases.jsonl] [--all]
"""
import argparse, json, os, subprocess, sys
from collections import Counter, defaultdict


def git(repo, *a, ok_fail=False):
    r = subprocess.run(["git", *a], cwd=repo, capture_output=True, text=True)
    if r.returncode and not ok_fail:
        sys.exit(f"git {' '.join(a)}: {r.stderr}")
    return r


def changed(repo, a, b):
    out = git(repo, "diff", "-U0", "--no-renames", a, b).stdout
    c = Counter()
    for l in out.splitlines():
        if l[:1] in "+-" and not l.startswith(("+++", "---")):
            c[l[0] + " ".join(l[1:].split())] += 1
    return c


def pick(repo, start, up):
    r = git(repo, "merge-tree", "--write-tree", "--no-messages",
            f"--merge-base={up}^", start, up, ok_fail=True)
    return r.stdout.split()[0] if r.returncode == 0 else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.expanduser("~/ciq/kernel-src-tree"))
    ap.add_argument("--cases", default=os.path.expanduser("~/ciq/portgpt-work/kport-bench/cases.jsonl"))
    ap.add_argument("--all", action="store_true", help="include T1 (clean) cases")
    a = ap.parse_args()

    cases = [json.loads(l) for l in open(a.cases)]
    cases = [c for c in cases if c["upstream"] and (a.all or c["tier_guess"] != "T1")]
    res, by_tier = [], defaultdict(Counter)
    for i, c in enumerate(cases, 1):
        start = git(a.repo, "rev-parse", c["start"]).stdout.strip()
        tree = pick(a.repo, start, c["upstream"])
        if tree is None:
            out = "conflict"
        else:
            out = "match" if changed(a.repo, start, tree) == changed(a.repo, start, c["sha"]) else "differs"
        res.append({"id": c["id"], "outcome": out})
        by_tier[c["tier_guess"]][out] += 1
        by_tier["ALL"][out] += 1
        if i % 50 == 0:
            print(f"  {i}/{len(cases)}", file=sys.stderr)

    path = os.path.join(os.path.dirname(a.cases), "baseline_cherrypick.jsonl")
    with open(path, "w") as f:
        for r in res:
            f.write(json.dumps(r) + "\n")
    print(f"{'tier':6} {'cases':>6} {'conflict':>9} {'match':>6} {'differs':>8}")
    for t in sorted(by_tier, key=lambda t: (t == "ALL", t)):
        c = by_tier[t]
        print(f"{t:6} {sum(c.values()):>6} {c['conflict']:>9} {c['match']:>6} {c['differs']:>8}")
    print("wrote", path)


if __name__ == "__main__":
    main()
