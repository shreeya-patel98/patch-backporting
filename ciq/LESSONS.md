# kport lessons

Learned from 280 hard dev cases of kport-bench (merged CIQ CVE backports, 2024-09 → 2026-06),
in 4 independent batches (v1–v4). A lesson is confirmed only if found in ≥2 batches.
Held-out cases (merged after June 2026) were not used. Generated 2026-12-07.

## Decisions (resolving contradictions between batches)
1. **Missing refactor:** cherry-pick it as `cve-pre` if small, self-contained, kABI-safe and applies cleanly,
   or if the fix depends on its behaviour (not just names), or stable took it as Stable-dep-of.
   Otherwise translate to the older names (T2) and name the missing commit in upstream-diff.
2. **Precedent choice:** the precedent closest to our code wins (applies cleanly, smallest diff-of-diffs).
   Tie-break: sibling CIQ branch → CentOS Stream same RHEL major → stable. Always first confirm upstream
   can't be cherry-picked directly and that the precedent took its prereqs.
3. **Large prereq:** take the whole commit. Partial hunks only if the whole is a feature or breaks kABI,
   named in upstream-diff — kport hands these to an engineer.
4. **Missing lock:** kport abstains (T5). Engineers: prefer the lock from the introducing upstream commit;
   reuse a coarser lock only with proof it covers every path.
5. **Missing #include / prototype / cast:** trivial build fix (T2), allowed; mention in upstream-diff.

## Confirmed lessons (batches seen / cases)
- **Before hand-adapting, look for an existing backport of the same upstream commit and cherry-pick the one whose code base best matches the target. Sources are sibling CIQ branches, linux-X.y stable of similar vintage, and CentOS Stream/RHEL/FIPS. Reconcile only the residual differences.** (4/4, 62 cases)
  - When: Upstream conflicts structurally: older APIs or helpers, refactored functions, newer infrastructure (ptdesc, guard, splice rework, mm/vma.c), or missing context.
  - kport: Search sibling CIQ branches, stable 4.19–6.12 and CentOS Stream 9/10 for the upstream SHA in commit and cherry-picked-from lines. Pick the precedent whose surrounding code matches the target, including the labels and prerequisite fragments it carries. Set commit-source to it. Document the residual differences in upstream-diff.
- **Conflicts confined to unchanged context lines are drift caused by missing refactors, renames, annotations or padding. Keep the local context and apply the +/- lines verbatim.** (4/4, 49 cases)
  - When: The added and removed logic is identical but the surrounding lines differ because a later upstream commit is absent.
  - kport: Re-anchor on stable local lines and keep local names and calls. Verify the missing context is not a functional dependency. Name the missing commit in upstream-diff as context-only.
- **When upstream uses names, signatures, types, members, helpers, headers or config symbols from a later API change, translate to the target's older equivalent. Do not backport the refactor.** (4/4, 41 cases)
  - When: Upstream code uses an identifier, argument list, folio/netmem/ptdesc type, struct path, logging macro, constant or Kconfig symbol that does not exist locally, but an older equivalent does.
  - kport: Grep the target for the callee or definition. Map each use to the local form, for example folio_* to page APIs, errorf to ERROR, renamed members or locals, or the older config symbol. Drop arguments that serve absent features and add only new parameters. Verify equivalence and cite the missing commit in upstream-diff.
- **Cherry-pick missing prerequisites in the same PR, in upstream order and marked cve-pre, rather than open-coding them. Prerequisites include the Fixes: target, commits that add helpers or symbols the fix uses, and series predecessors. Also include upstream follow-ups tagged Fixes: <cve sha>.** (4/4, 40 cases)
  - When: The fix relies on helpers or structure from absent earlier commits, its Fixes: target is missing, or later commits fix the CVE commit.
  - kport: Resolve Fixes: tags, blame the context and find where each missing symbol was introduced. Apply the prerequisites first, in order, tagged cve-pre. Within prereqs, drop only hunks for absent features and name them. Append the Fixes-tagged follow-ups after the fix.
- **When the fix patches a newer mechanism (MSG_SPLICE_PAGES, splice-based sendmsg, unified validators, per-net init, insn_decode handlers), the vulnerability usually still exists in the predecessor path. Dropping the hunk leaves the CVE unfixed.** (4/4, 26 cases)
  - When: Upstream hunks target code created by a later refactor, while the target does the same job through an older path (sendpage, ip_append_page, tls_sw_do_sendpage, global init).
  - kport: Look for a stable or RHEL backport that maps the fix onto the predecessor. Otherwise port the logic there, mapping flags such as SKBFL_* to SKBTX_*, and evaluate each family or protocol file separately. Mark the result T5 for engineer review and document it.
- **Drop hunks that touch functions, files, symbols, tests or docs introduced by never-backported feature commits. Do this only after confirming the code is truly absent, not renamed, and not where the vulnerability lives.** (4/4, 25 cases)
  - When: A hunk's target function, file, Kconfig symbol or table does not exist in the tree and has no predecessor equivalent.
  - kport: Grep for the target and its likely renames. If it is absent, drop the hunk and keep the rest verbatim. Name each dropped hunk and its introducing commit in upstream-diff. Do not pull the feature in or invent callers.
- **Anchor insertions on function semantics, not layout. Locate moved or renamed functions by name or role, insert at the equivalent logical point, and re-indent for different nesting. Keep the older mechanisms intact.** (4/4, 24 cases)
  - When: The anchor code was added or removed by a missing commit, the function moved, or nesting or indentation differs (BUG_ON vs lockdep, extra enclosing block).
  - kport: Find the semantically equivalent spot, preserving ordering relative to locks, allocations and teardown. Insert the lines byte-identically, re-indented as needed. Retry with whitespace-insensitive matching, and cite the commit that changed the layout.
- **For crypto fixes that use memcpy_sglist or the sg_table-based af_alg_sgl, keep the tree's existing null-skcipher or crypto_*_copy_sgl helper. Propagate its errors and keep the old sgl.sg/npages fields. Reuse the CentOS Stream backport.** (4/4, 19 cases)
  - When: af_alg, algif or authenc(esn) fixes on RHEL-derived trees that lack memcpy_sglist.
  - kport: Take the CentOS Stream 9/10 backport verbatim. If none exists, route each copy through the existing helper with err checks and goto paths, and add the includes it needs. Record the equivalence in upstream-diff.
- **On RHEL-derived branches, members added to kABI-tracked structs, or signature changes in them, must use RH_KABI handling.** (4/4, 17 cases)
  - When: A fix changes task_struct, struct page, perf_event, dst_ops, tcf_proto_ops or a similar struct on LTS, CBR or RLC branches.
  - kport: Choose by available space: RH_KABI_FILL_HOLE for a hole or bitfield gap, an rh_reserved or RH_KABI_REPLACE_SPLIT slot, or RH_KABI_EXTEND at the tail. Use RH_KABI_REPLACE for function-pointer changes and RH_KABI_BROKEN_INSERT for unreachable or size-neutral cases. Include rh_kabi.h, run check-kabi, justify the choice in upstream-diff, and mark T5.
- **Map file and directory renames back to the old paths instead of backporting the move.** (4/4, 16 cases)
  - When: An upstream path is absent, e.g. fs/smb/client->fs/cifs, fs/smb/server->fs/ksmbd, i2c-core-base.c->i2c-core.c, or linux/unaligned.h->asm/unaligned.h.
  - kport: Use a rename map or git log --follow to retarget hunks and includes. Cite the rename commit in upstream-diff.
- **Removed or moved lines must be taken from the local tree, even when they differ because intermediate commits are missing.** (3/4, 15 cases)
  - When: '-' lines or moved blocks do not match the local text.
  - kport: Rebuild the removal or move from the local code and keep the '+' logic verbatim. Check whether the missing intermediate fixes affect semantics, and flag the case if they do.
- **When a fix is restructured onto an older function shape, such as a single call instead of a loop, preserve error-path and ownership semantics.** (3/4, 12 cases)
  - When: The fix adds allocations or frees, removes err initialisations, or retargets labels in a differently structured older function.
  - kport: Trace every return path. Keep the initialisations the old code relies on and retarget gotos to valid cleanup labels. Free only what the patch allocates and define the locals the loop provided. Mark T5 for review.
- **Apply minimal build fixes rather than pulling unrelated commits: explicit includes, prototypes, min_t/max_t, and casts for type-strict check_*_overflow macros.** (4/4, 12 cases)
  - When: After the apply, the build fails with implicit declarations, missing transitive includes, alias macros, or type mismatches in min() or overflow macros.
  - kport: Build-test, then add the #include (taken from the upstream commit that added it, if any), a prototype, a cast or a literal value. Document each as a build fix in upstream-diff.
- **When upstream inserts into a braced block or #else that is still braceless or absent locally, add the minimal braces or #else. Insert only the new lines, without sibling lines from missing features.** (4/4, 11 cases)
  - When: Block shape differs because later commits added statements or branches.
  - kport: Add braces or a bare #else and insert only the fix lines. Prefer a precedent backport's shape if one exists, and document the omission.
- **Switches, whitelists, trace enums and feature lists added by a fix must include only cases and constants the target actually handles or references.** (4/4, 10 cases)
  - When: A new helper or EM()/enum hunk lists cases, flags or helper calls introduced by later commits.
  - kport: Check each entry or call for local support, and drop unsupported, non-essential ones. Add only the constants that applied code references, positioned among the local entries. Cite the missing commits.
- **When a changed line also contains identifiers that unrelated upstream commits renamed or recast, keep the target's form. Apply only the tokens the fix itself changes.** (2/4, 8 cases)
  - When: Modified lines differ locally in member names (sgl.sg vs sgl.sgt.sgl), casts or variable names.
  - kport: Diff the upstream '-' line against the local line and carry over only the changed tokens. Note each substitution.
- **The upstream-diff note must match the hunks actually applied, adapted or dropped. Added lines and strings must stay byte-identical to upstream.** (3/4, 8 cases)
  - When: Every backport, especially multi-file or ipv4/ipv6 sibling fixes and precedent-based ports.
  - kport: Generate a per-hunk status list (applied, adapted, dropped) and derive upstream-diff from it. Post-check the result against upstream for unexplained string, whitespace or EOF differences.
- **Signature changes, predicate substitutions and systematic conversions must be re-derived across the whole target tree. Older trees have extra callers or sites that upstream already removed.** (3/4, 7 cases)
  - When: A fix changes a function signature, converts all users of a field or lock, substitutes a predicate, or corrects a pattern.
  - kport: Grep every caller and instance in the target and adapt each one. Rename struct members where possible so missed sites fail to compile. Document the extra changes and mark them T5.
- **Convert scope-based cleanup (guard, scoped_guard, __free) and C99 loop declarations to explicit lock/unlock or free calls on trees without cleanup.h.** (4/4, 7 cases)
  - When: Upstream uses cleanup.h constructs on 4.18 or 5.14-era trees.
  - kport: Prefer a stable backport's conversion. Otherwise lock at the guard point and unlock or free before every exit, auditing early returns. Hoist loop variables, and document the change.
- **A later upstream commit may already be backported out of order. Context or post-image differences can come from it.** (2/4, 5 cases)
  - When: Local code already matches a hunk's post-image, or conflicting context matches a fix the branch already carries.
  - kport: Search the branch log for the commit that changed the context. Keep that code, and skip hunks whose post-image already exists. Record the earlier backport in upstream-diff.
- **When upstream's lock is missing, or callers do not hold it as upstream assumes, adapt the locking carefully. Every path that takes a lock must also release it.** (2/4, 3 cases)
  - When: Upstream references a lock such as srv_lock that the tree lacks, or uses lockdep_assert_held where local callers do not hold the lock.
  - kport: Reuse the lock the branch already uses for that field, or port only the lock member and its init with a citation. Take the lock locally where needed, keep sleeping calls outside spinlocks, and unlock on all branches. Mark T5.

## One-offs (single batch — not yet trusted, review before use)
- Convert #ifdef CONFIG_X to IS_ENABLED when X is tristate in the target, and drop cases for absent symbols.
- When removing a driver or option, also remove its Kconfig, Makefile and configs/* references.
- If a stable backport targets an older base than the branch, mix sources per function, taking whichever of stable or upstream is closer for each.
- When upstream's condition uses a helper or variable from a missing commit, verify the local open-coded condition is equivalent before adding the clause, and flag it if it is weaker.
- Do not port a fix whose semantics need a newer sync or transaction context onto an older async variant. Drop it and cite the missing conversion.
- A fix that only ORs in a flag or adds a clamp should be applied to the target's existing equivalent statement, keeping the local base arguments.
- A removed line that differs by value rather than name may hide a prerequisite behaviour change. Blame it, then pull the prerequisite or document the change.
- When an old kernel lacks the security mechanism a fix gates on (e.g. lockdown LSM), map the gate to the local equivalent (get_securelevel), accept coarser granularity, and mark T5.
- Apply hunks for headers created by a later split to the original header where the definitions still live.
- When a large feature commit is needed only as a prerequisite, take only the hunks later commits depend on and list the dropped parts.
- If upstream reverts commit X, revert the branch's own adapted backport of X and diff the result against the upstream revert.
- Insert sorted ID-table entries in order relative to the local neighbours, and re-anchor header appends before #endif.

## Tier boundaries (from the 30-case label check)
- T1 = upstream applies with `git cherry-pick` (objective). Context-only conflicts are T2.
- Code identical to upstream but taken from a precedent = T2 (the source is noted, the work was mechanical).
- T4 (fragments) seen in 1/280 cases — treat as T3 with an engineer hand-off.
