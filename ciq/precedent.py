#!/usr/bin/env python3
"""kport precedent search: find existing backports of an upstream commit.

Lesson #1 from kport-bench (62 of 280 hard cases): before adapting anything,
look for an existing backport of the same upstream commit - sibling CIQ
branch, linux-X.y stable, or CentOS Stream - and start from the closest one.

  precedent.py index                 # build/refresh the index (minutes, once)
  precedent.py find <upstream-sha> [--before ISO-DATE] [--exclude-family F] [--target REF]

The index maps upstream sha -> [(source, repo, commit, commit-time)].
`--before` hides backports committed at/after that time (honest evaluation).
`--target` ranks candidates by how cleanly they apply to that commit.
"""
import argparse, json, os, re, subprocess, sys, time
from pathlib import Path

HOME = Path.home()
INDEX = HOME / "ciq/portgpt-work/precedent-index.json"
SOURCES = [
    # (repo, exclude-history-ref, [(label, ref)])
    (HOME / "ciq/kernel-src-tree", "origin/kernel-mainline", [
        ("centos-8", "origin/centos8"), ("centos-9", "origin/centos9"), ("centos-10", "origin/centos10"),
        ("ciq:ciqlts8_6", "origin/ciqlts8_6"), ("ciq:ciqlts9_2", "origin/ciqlts9_2"),
        ("ciq:ciqlts9_4", "origin/ciqlts9_4"), ("ciq:ciqlts9_6", "origin/ciqlts9_6"),
        ("ciq:ciqcbr7_9", "origin/ciqcbr7_9"), ("ciq:ciq-6.12.y", "origin/ciq-6.12.y"),
        ("ciq:ciq-6.18.y", "origin/ciq-6.18.y"), ("ciq:rlc-8", "LATEST:origin/rlc-8/"),
        ("ciq:rlc-9", "LATEST:origin/rlc-9/"), ("ciq:rlc-10", "LATEST:origin/rlc-10/")]),
    (HOME / "ciq/claude/kernel-src-tree", "linus-upstream/master", [
        (f"stable-{v}", f"stable/linux-{v}") for v in
        ("4.14.y", "4.19.y", "5.4.y", "5.10.y", "5.15.y", "6.1.y", "6.6.y", "6.12.y", "6.18.y")]),
]
# lines that name the upstream commit a backport came from
REF_RE = re.compile(r"(?:^commit\s+|[Uu]pstream commit\s+|cherry picked from commit\s+|"
                    r"Upstream Status:\s*|^\s*commit\s+)([0-9a-f]{40})|([0-9a-f]{40}) upstream\.", re.M)


def git(repo, *a):
    return subprocess.run(["git", *a], cwd=repo, capture_output=True, text=True).stdout


def latest(repo, prefix):
    refs = git(repo, "for-each-ref", "--format=%(refname:short)", f"refs/remotes/{prefix}").split()
    key = lambda r: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", r)]
    return sorted(refs, key=key)[-1] if refs else None


def build():
    idx = {}
    for repo, exclude, refs in SOURCES:
        for label, ref in refs:
            if ref.startswith("LATEST:"):
                ref = latest(repo, ref[7:])
            if not ref or not git(repo, "rev-parse", "-q", "--verify", ref).strip():
                print(f"  skip {label}: no ref"); continue
            t0 = time.time()
            out = git(repo, "log", "--no-merges", "--format=%x1e%H %ct%n%B", ref, f"^{exclude}")
            n = 0
            for rec in out.split("\x1e")[1:]:
                head, _, body = rec.partition("\n")
                sha, ct = head.split()
                ups = {a or b for a, b in REF_RE.findall(body)} - {sha}
                for up in ups:
                    idx.setdefault(up, []).append([label, str(repo), sha, int(ct)])
                    n += 1
            print(f"  {label:16} {ref:40} {n:6} refs  {time.time()-t0:5.0f}s")
    INDEX.write_text(json.dumps(idx))
    print(f"index: {len(idx)} upstream commits -> {INDEX}")


def applies(repo, target, cand_repo, cand):
    """Does the candidate's patch apply to target? Returns (ok, conflicts)."""
    patch = git(cand_repo, "format-patch", "-1", "--stdout", cand, "--", ".", ":(exclude)ciq")
    env = dict(os.environ, GIT_INDEX_FILE=f"/tmp/kport-prec-{os.getpid()}.idx")
    subprocess.run(["git", "read-tree", target], cwd=repo, env=env, capture_output=True)
    r = subprocess.run(["git", "apply", "--cached", "--check", "-"], cwd=repo, env=env,
                       input=patch, capture_output=True, text=True)
    os.unlink(env["GIT_INDEX_FILE"])
    return r.returncode == 0, r.stderr.count("error:")


TIE = {"ciq": 0, "centos": 1, "stable": 2}


def find(up, before=None, exclude_family=None, target=None, repo=HOME / "ciq/kernel-src-tree"):
    idx = json.loads(INDEX.read_text())
    cands = [c for c in idx.get(up, []) if (before is None or c[3] < before)
             and not (exclude_family and c[0] == f"ciq:{exclude_family}")]
    origin = lambda l: 0 if l.startswith(("centos", "stable")) else 1
    best = {}
    for c in sorted(cands, key=lambda c: origin(c[0])):
        best.setdefault(c[2], c)               # one row per commit, labelled by its origin
    cands = list(best.values())
    out = []
    for label, crepo, sha, ct in cands:
        files = git(crepo, "show", "--name-only", "--format=", sha).split()
        if not files or all(f.startswith("ciq/") for f in files):
            continue                           # rebuild-history record (.failed), no code
        row = {"source": label, "repo": crepo, "commit": sha, "time": ct}
        if target:
            row["applies"], row["conflicts"] = applies(repo, target, crepo, sha)
        out.append(row)
    kind = lambda s: s.split(":")[0].split("-")[0]
    out.sort(key=lambda r: (not r.get("applies", False), r.get("conflicts", 0), TIE.get(kind(r["source"]), 9)))
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("index")
    f = sub.add_parser("find")
    f.add_argument("sha"); f.add_argument("--before"); f.add_argument("--exclude-family")
    f.add_argument("--target")
    a = ap.parse_args()
    if a.cmd == "index":
        build(); return
    before = None
    if a.before:
        from datetime import datetime
        before = int(datetime.fromisoformat(a.before.replace("Z", "+00:00")).timestamp())
    for r in find(a.sha, before, a.exclude_family, a.target):
        print(f"{r['source']:16} {r['commit'][:12]} {time.strftime('%Y-%m-%d', time.gmtime(r['time']))}"
              + (f"  applies={r['applies']} conflicts={r['conflicts']}" if "applies" in r else ""))


if __name__ == "__main__":
    main()
