# Repository instructions

## Safety invariants

- Treat all disk inspection as read-only unless the user explicitly requests an
  execution phase.
- Never delete, prune, uninstall, truncate, overwrite, move, or modify anything
  outside this repository while developing or testing this project.
- Use synthetic fixtures and temporary directories for tests. Never test against
  live user data, Docker resources, package-manager state, or system directories.
- Keep recommendation and execution as separate workflows. A recommendation,
  policy match, or prior approval is not current authorization to mutate data.
- Require item-level approval against a generated manifest immediately before any
  future cleanup execution.
- Treat protect rules as hard denials. Never allow a cleanup rule to override a
  protect rule.
- Never implement broad destructive commands such as `rm -rf`, `docker system
  prune`, wildcard deletion, or recursive deletion from an unresolved path.
- Prefer application-native cleanup, Trash, or a quarantine directory over
  permanent deletion. Report when an action is not recoverable.
- Preserve Docker Compose projects, containers, images, networks, volumes, bind
  mounts, and source directories named by policy.
- Fail closed on missing policy, ambiguous identity, stale inventory, permission
  errors, changed targets, or unsupported filesystem/resource types.
- Treat a target that is already gone when revalidated immediately before
  action as an idempotent no-op success (`skipped`), never as a failure.
  Repeated execution of the same manifest must be safe.
- Where a tool's storage format mixes history with required application
  state in one file/database with no documented, safe way to split them,
  report it for visibility and leave it hard-protected rather than
  guessing at a partial deletion.

## Engineering expectations

- Keep the reusable Codex workflow in `.agents/skills/` and deterministic behavior
  in testable scripts or library code.
- Do not add a custom subagent unless its task is narrow, independently useful,
  and enforceably read-only.
- Keep generated inventories, manifests, logs, and local path preferences out of
  Git unless they are sanitized fixtures.
- Validate configuration schemas and command targets before execution.
- Run the full automated test suite after behavior or policy changes.
