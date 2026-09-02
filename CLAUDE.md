# Repository instructions (Claude Code)

This project is a personal, safety-first governance system for auditing and
cleaning macOS disk usage. It is designed to be run by more than one coding
agent — Codex reads [AGENTS.md](AGENTS.md), Claude Code reads this file — and
both must hold the same safety invariants below so behavior never depends on
which agent happens to be running. Prefer the deterministic CLI in
`src/mac_disk_cleanup/` for every fact and action; do not construct cleanup
shell commands by hand.

## Safety invariants

- Treat all disk inspection as read-only unless the user explicitly requests
  an execution phase.
- Never delete, prune, uninstall, truncate, overwrite, move, or modify
  anything outside this repository while developing or testing this project.
- Use synthetic fixtures and temporary directories for tests. Never test
  against live user data, Docker resources, package-manager state, or system
  directories.
- Keep recommendation and execution as separate workflows. A recommendation,
  policy match, or prior approval is not current authorization to mutate
  data.
- Require item-level approval against a generated manifest immediately before
  any cleanup execution. Claude Code's own permission prompt for a shell
  command is a separate, independent gate on top of this — approving the
  command is not the same as approving the manifest item it runs, and never
  treat one as satisfying the other.
- Treat protect rules as hard denials. Never allow a cleanup rule to override
  a protect rule.
- Never implement or run broad destructive commands such as `rm -rf`, `docker
  system prune`, wildcard deletion, or recursive deletion from an unresolved
  path, regardless of the active permission mode.
- If a permission prompt denies a command, stop and ask rather than
  retrying with a broader-scoped or differently-phrased command to route
  around the denial.
- Prefer application-native cleanup, Trash, or a quarantine directory over
  permanent deletion. Report when an action is not recoverable.
- Preserve Docker Compose projects, containers, images, networks, volumes,
  bind mounts, and source directories named by policy.
- Fail closed on missing policy, ambiguous identity, stale inventory,
  permission errors, changed targets, or unsupported filesystem/resource
  types.
- Treat a target that is already gone when revalidated immediately before
  action as an idempotent no-op success (`skipped`), never as a failure.
  Repeated execution of the same manifest must be safe.
- Where a tool's storage format mixes history with required application
  state in one file/database with no documented, safe way to split them,
  report it for visibility and leave it hard-protected rather than guessing
  at a partial deletion.

## Engineering expectations

- Keep the reusable workflow in `.agents/skills/reclaim-mac-space/`; Claude
  Code discovers the same skill through the `.claude/skills/reclaim-mac-space`
  symlink. Do not fork the skill instructions or reference docs into a
  separate copy — they are written to be agent-neutral, and drift between two
  copies is itself a safety risk.
- Do not add a custom subagent unless its task is narrow, independently
  useful, and enforceably read-only.
- Keep generated inventories, manifests, logs, and local path preferences out
  of Git unless they are sanitized fixtures.
- Validate configuration schemas and command targets before execution.
- Run the full automated test suite after behavior or policy changes.
