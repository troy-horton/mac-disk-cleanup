# AI coding-agent storage

## Discovery

Codex, Claude Code, Claude Desktop, and VS Code (which is also where GitHub
Copilot Chat keeps its session history) are detected from their real,
documented storage locations -- `$CODEX_HOME` or `~/.codex`,
`$CLAUDE_CONFIG_DIR` or `~/.claude`, `~/Library/Application Support/Claude`,
and `~/Library/Application Support/Code` -- never from guessed paths. A tool
that is not installed reports `available: false` with no error; that is not
a coverage gap.

Each tool runs as an independent, isolated, timed source next to the
filesystem scan and Docker. One tool being unavailable or failing never
prevents the others from reporting.

## Classification

- Per-file chat/session history (Claude Code's
  `~/.claude/projects/**/*.jsonl`, VS Code/Copilot Chat's per-workspace
  `chatSessions/*.json` and the global "empty window" sessions, Codex's
  `attachments/`) carries its real last-modified time, so a `min_age_days`
  retention rule implements "keep the most recent N days" with no special
  syntax. Default suggestion when a user asks to trim history: 30 days.
- Where a tool stores chat/session history and required application state
  in the same database file (Codex's `thread_history_*.sqlite`/
  `logs_*.sqlite`/`state_*.sqlite`, Copilot Chat's legacy
  `session-store.db`), that file is reported for visibility only and is
  always hard-protected. There is no supported way to delete only the old
  rows from inside one of these files -- never propose one.
- Credentials, config, and user-authored instructions/memory (Codex's
  `auth.json`/`config.toml`/`AGENTS.md`/`memories/`, Claude Code's
  `CLAUDE.md`/`settings.json`/`policy-limits.json`) are always
  hard-protected regardless of age.
- Regenerable caches (Codex's `cache/`/`.tmp/`, Claude Desktop's Chromium
  caches, VS Code's `Cache`/`CachedData`/`logs`, Copilot's embedding
  caches/debug logs) carry no history and are low risk to clean.
- A VS Code workspace whose `workspace.json` points at a project folder
  that no longer exists is reported as `vscode-orphaned-workspace-storage`
  and is low risk regardless of age -- reopening that path in VS Code would
  simply recreate empty state.
- Claude Desktop's remaining app state (cookies, IndexedDB, local/session
  storage, partitions) may hold an active login session; it is
  hard-protected and reported for visibility only, not proposed for
  cleanup.

## Preferences and execution

Treat these categories exactly like any other filesystem candidate: a
`cleanup` decision is eligibility, not authorization, and execution still
revalidates the exact target immediately before moving it to Trash. When a
user says "clean up old Claude/Codex/Copilot history," propose the
narrowest `min_age_days` retention rule for the relevant
`*-chat-history`/`*-chat-attachments` categories rather than an
unconditional cleanup rule, and never touch the categories listed above as
always hard-protected.
