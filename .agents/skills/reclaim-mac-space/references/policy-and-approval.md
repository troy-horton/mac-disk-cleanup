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

## Execution reporting

Execute one item at a time. Record failures per item and continue with independent
approved items that still pass all safety checks. Do not attempt a BuildKit parent
when a dependent record failed, was blocked, or was omitted. Record completed,
failed, and unattempted items truthfully. Verify path moves from the original to
Trash/quarantine. For Docker, report command success as provisional and request a
new read-only audit for current state.
