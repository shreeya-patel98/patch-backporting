# kport: plan

**kport** — autonomous CVE backporting for CIQ kernels. A system, not a single agent:
triage + backport agent (PortGPT on Claude) + gates + a test set (**kport-bench**).

Goal: when a CVE (and maybe an exploit) comes in, find which CIQ branches are affected and
produce correct backports in CIQ format — **or say it can't, and why**.
End goal: no human work for any CVE. Autonomy is earned tier by tier, measured on kport-bench.

Full details, evidence and lessons: [PLAN-details.md](PLAN-details.md)

## Principles
- **Accurate or abstain.** No patch is better than a wrong patch.
- **Upstream code only.** Cherry-pick, prerequisites, or existing backports (CentOS / stable).
  No invented code; hand adaptation stays with engineers.
- **Check the code, not the version.** RHEL backports newer code onto old kernels.
- **Engineers approve.** Nothing is pushed without approval.

## Flow (v1)
| # | Step | Who |
|---|---|---|
| 1 | **Understand:** fix commit, follow-up fixes, what the exploit needs | Scripts + Claude |
| 2 | **Exposure table:** for each branch — already fixed? bug present? built in config? reachable? duplicate work? | Scripts + Claude; **engineer confirms** |
| 3 | **Backport** affected branches, easiest route first | PortGPT agent (Claude) |
| 4 | **Checks:** builds, no invented code, symbols exist, kABI, commit format, Claude reviews the patch | Scripts + Claude; any failure = abstain |
| 5 | **Verify:** push branch → kernel CI (build, boot, kselftest, LTP) | Kernel CI; **engineer approves push** |
| 6 | **Package + learn:** PR text, summary, record outcome, add lesson | Claude |

## How kport learns
Every wrong answer is a lesson, not just a failure:
1. **See the mistake** — compare kport's patch with the engineer's merged patch.
2. **Find why** — missing info (prereq, stable backport, rename), missing check, or bad reasoning.
3. **Fix the root cause** — add a lesson (rule), add past backports as examples
   (similar cases from our history), or add a check/tool that catches that mistake.
4. **Re-run kport-bench** — the fix must help and must not break other cases.

Learn only from **dev** cases; **held-out** cases stay unseen so scores stay honest.
After go-live, every engineer correction becomes a new lesson and a new test case.
(We don't retrain Claude — kport learns through our lessons, examples and checks.)

## Difficulty tiers
| Tier | Case | Tool does it? |
|---|---|---|
| T0 | Not affected / already fixed (with evidence) | Yes |
| T1 | Clean cherry-pick | Yes (existing bot today) |
| T2 | Mechanical conflict: context, renamed API, code absent here | Yes |
| T3 | Missing prerequisites, or an existing CentOS / stable backport | Yes |
| T4 | Parts of other named upstream commits | Yes |
| T5 | Hand adaptation (old code paths, kABI redesign, extra init) | No — hand over analysis |
| T6 | Embargo, big feature series, critical code (x86 entry, KVM, mm) | No — engineer-led |

## Status
- Done: PortGPT on Claude, builds in branch CI images, CIQ commit format, cost caps,
  wrong-function check, eval harness. Blind test: 6/10 correct (all 4 misses compiled fine).
- kport-bench v0 (`ciq/kport-bench/mine_cases.py`): 3050 CVE commits from 1567 merged PRs
  (2024-09 → now), 634 non-clean, 236 of those held out (merged after June 2026).
  RLC rebase PRs and Rebuild_History imports excluded.

## Phases
| # | Phase | Result |
|---|---|---|
| 0 | **kport-bench** — test set from merged PRs, labelled by tier | Every later phase is measured on it |
| 1 | **Exposure table** — fixed? bug present? config? reachable? duplicate work? | First fully automatic piece |
| 2 | **Checks** — no-invented-code, symbols, kABI, follow-ups, commit format, reviewer | Replace human review |
| 3 | **Backport ladder** — cherry-pick → precedent (CIQ sibling, CentOS Stream, stable) → prereqs → fragments. Sources: mainline, maintainer/next trees, lore patches via `b4` (unmerged: record version, watch for v2/merge, engineer-led) | Covers T1–T4 |
| 4 | **Integration** — Jira intake, shadow mode, PR creation, kernel CI | End to end, humans approve |
| 5 | **Remove approval per tier** — after 100% on two held-out runs + shadow mode | No human for that tier |
| 6 | **Stronger proof** — exploit repro before/after, KASAN | Needed for harder tiers |
| 7 | **Hand adaptation (T5)** | Backed by phase 6 proof |
| 8 | **Hardest cases (T6)** — embargo, large series, KVM/mm/x86 entry | Last; needs embargo policy |

## Later
Reviewing colleagues' PRs (exploit repro and KASAN are phase 6)

## Open questions
Embargo policy for API use · team API key · where the diffofdiffs bot can run
