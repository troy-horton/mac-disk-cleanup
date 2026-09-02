# Policy and approval

## Policy semantics

Use version 1 policy with these decisions:

- `protect`: hard deny; never recommend as executable.
- `review`: explain but do not place in a manifest.
- `cleanup`: eligible for a manifest when every safety check passes.

When several rules match, apply `protect` over `review` over `cleanup`. A cleanup
decision never authorizes execution.

Policy files use JSON-compatible YAML so the stock Python runtime can parse them.
Conventional YAML also works when the optional PyYAML dependency is installed.
Merge a machine-local policy after the committed policy; protect precedence still
applies across all rules.

## Preference updates

- Translate “keep this” into the narrowest stable exact path, category, Compose
  project, or Docker resource selector.
- Prefer Compose project plus config/working-directory identity over display names.
- Translate “always clean this” into narrow cleanup eligibility with minimum age
  and size where useful.
- Show the proposed policy diff and validate it before saving.
- Never weaken hard-protected roots or Docker ambiguity defaults.

## Rescanning

`Policy.scan_digest` covers only `scan.*` (roots, excludes, size thresholds,
which sources are included, fast-scan settings) -- it is what determines
whether an existing inventory is still usable. Editing protect/review/
cleanup rules changes `Policy.digest` but not `scan_digest`, so after a
rules-only preference update, re-run `recommend` against the existing
inventory; do not re-run `audit` unless `scan.*` itself changed or the
existing inventory is stale/missing for another reason. `recommend`/`plan`
already fail closed with an explicit message when a real rescan is needed
-- do not second-guess that message in either direction.

## Broad selection

`plan` accepts `--select-tool` (codex/copilot/claude-code/claude-desktop/
vscode/docker), `--select-category`, `--select-safety-class`
(safe_cleanup/rebuild_cost/confirm/destructive), and `--select-all-eligible`
alongside exact `--select` IDs; the result is their union. These only ever
match candidates the current policy has already marked `eligible: true` --
they cannot grant new eligibility, and an unknown tool/safety-class name or
a selector matching nothing fails closed rather than silently planning an
empty or unexpected manifest. Prefer `--dry-run` to show the user exactly
what a broad selector would match (candidate list and total bytes) before
creating a real manifest from it.

## Manifest approval

Bind a manifest to inventory, recommendations, policy digest, exact action,
preconditions, creation time, and expiry. Require the user to approve either
exact candidate IDs or the entire immutable manifest by its exact ID in the
current interaction. Whole-manifest approval must expand to and record every
exact candidate ID; it is not permission to add or discover new targets.

Invalidate approval when the manifest expires, policy changes, target identity or
metadata changes, the resource becomes protected/in use, or any target becomes
ambiguous. Old chats, prior runs, cleanup rules, and scheduled tasks are not
current approval.

Bind local Time Machine snapshot cleanup to an exact purgeable snapshot UUID,
name, date, XID, and APFS volume. Use Time Machine's native exact-date operation
after deriving the date from the canonical name; never thin all snapshots or
remove OS update/non-purgeable snapshots.

## Relocation instead of deletion

A candidate is `relocatable` only when it is both already `eligible`
(cleanup-eligible under current policy) and in one of a small, explicit set
of categories that are neither regenerable nor latency-sensitive: archives,
installers, Xcode Archives, Downloads, and AI coding-agent chat/edit
history. Relocation is a different execution *action* for the same
governance decision -- it never loosens eligibility, and it is never
offered for Docker data, package/build caches, node_modules, or simulator/
emulator data, since those need to stay on fast local storage (or are
regenerable, in which case deletion is simply the better choice). Selecting
a non-relocatable candidate for a `--move-to` plan fails closed with a
specific per-candidate error.

Execution copies the full candidate to the destination and verifies every
byte read back at the destination against the source before deleting
anything from the primary disk; a directory containing a symlink refuses
the entire move rather than silently skipping that one entry. Report a
completed move the same way as a completed delete (bytes reclaimed from the
primary disk) while making clear the data still exists at the reported
destination path, not that it was destroyed.

## Execution reporting

Execute one item at a time. Record failures per item and continue with independent
approved items that still pass all safety checks. Do not attempt a BuildKit parent
when a dependent record failed, was blocked, or was omitted. Record completed,
failed, and unattempted items truthfully. Verify path moves from the original to
Trash/quarantine. For Docker, report command success as provisional and request a
new read-only audit for current state.
