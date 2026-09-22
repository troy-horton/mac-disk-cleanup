# mac-disk-cleanup

Safety-first Codex governance for auditing a Mac, recommending disk-space
recovery, learning what to keep, and executing only explicitly approved cleanup.

The project contains a repository-scoped `$reclaim-mac-space` skill and a
deterministic Python CLI. Scheduled runs are report-only. Cleanup requires a
current manifest ID plus exact candidate IDs in an interactive session.

## Safety model

- Metadata-only filesystem inspection; file contents are not opened or hashed.
- Protect rules always override review and cleanup rules.
- Default policy is review-only: nothing is initially cleanup-eligible.
- Docker Compose ownership is propagated to images, networks, volumes, bind
  mounts, config files, and source directories.
- Images referenced by running or stopped containers are hard-protected, and
  those exact references are revalidated immediately before image removal.
- Named volumes without reliable ownership are protected by default. A policy
  opt-in can make an unlabeled volume eligible only when no running or stopped
  container references it; the reference check is repeated before execution.
- Manifests expire and bind policy, inventory, target identity, and metadata.
- Files move to existing same-filesystem Trash/quarantine; Trash is never emptied.
- Docker removal is separately flagged as irreversible and never uses broad prune.
- BuildKit cache is inventoried per builder and exact cache record. Shared cache
  bytes are not counted as directly reclaimable because images still own them.
- Execution records drift, ambiguity, permission failures, and action errors per
  item, then continues with independent approved items that still pass every
  safety check.
- Execution is idempotent: a target already removed by a prior run (or by
  Docker itself, or by the user) is recorded as a no-op `skipped` success,
  never as a failure, and repeated runs never retry a permanently
  inaccessible item into a loop.
- Each analysis source (the filesystem scan, Docker, each AI coding-agent
  scanner, Time Machine snapshots) runs independently and is isolated: one
  source failing or being unavailable never prevents the others from
  reporting.
- AI coding-agent storage (Codex, Claude Code, Claude Desktop, VS Code/
  Copilot Chat) is discovered from real installed locations, not guessed
  paths, and chat/session history is classified separately from required
  application state. Where a tool mixes history and state in one database
  file with no safe way to split them, that file is reported for
  visibility only and is never cleanup-eligible.
- Only `scan.*` policy settings determine whether an existing inventory is
  still usable; changing protect/review/cleanup rules never requires a new
  audit, only a fresh `recommend`. Selecting a broad classification for a
  manifest (`--select-tool`/`--select-category`/`--select-safety-class`/
  `--select-all-eligible`) only ever matches candidates already marked
  eligible under current policy -- it cannot grant new eligibility, and an
  unknown name or a selector matching nothing fails closed.
- Moving a candidate to external storage (`plan --move-to`) is offered only
  for an explicit, conservative set of categories that are neither
  regenerable nor latency-sensitive, and only when the candidate is already
  cleanup-eligible. Execution fully copies and verifies every byte at the
  destination against the source -- refusing outright if the directory
  contains a symlink -- before ever touching the original.

See [PLAN.md](PLAN.md) for the threat model, architecture, and acceptance criteria.

## Requirements and setup

Use Python 3.11 or later. The checked-in policy uses JSON syntax, which is valid
YAML and requires no runtime dependencies. Conventional YAML is supported when
the optional `PyYAML` package is installed.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
mac-disk-cleanup policy validate --policy config/policy.yaml
```

Without installation, prefix commands with `PYTHONPATH=src python3 -m
mac_disk_cleanup`.

## Configure what to keep

Edit [config/policy.yaml](config/policy.yaml) for preferences safe to keep in the
personal repository. Put sensitive machine-specific paths in ignored
`config/policy.local.yaml` and pass both policies in order:

```bash
mac-disk-cleanup policy validate \
  --policy config/policy.yaml \
  --policy config/policy.local.yaml
```

Use [config/policy.example.yaml](config/policy.example.yaml) for selector examples.
Important Docker Compose stacks belong in `docker.protected_compose_projects`.
Rules support path globs, categories, kinds, Docker projects/resource IDs, minimum
allocated bytes, and minimum age.

Set `docker.cleanup_unreferenced_unlabeled_volumes` to `true` only when exact
unlabeled volumes with zero references from every running and stopped container
should be eligible for cleanup rules. The default is `false`. Referenced,
ambiguous, explicitly protected, and protected-project volumes remain hard
denials, and execution never uses forced volume removal.

Decisions mean:

- `protect`: hard denial.
- `review`: report only.
- `cleanup`: eligible for an approval manifest, but not authorized for execution.

## Run an audit

`audit` defaults to a **fast scan**: instead of walking every file on disk, it
checks known high-value locations (caches, DerivedData, package-manager
stores, Downloads, Trash) plus a bounded, pruned walk that finds project-level
rebuildable artifacts (`node_modules`, `build`, `dist`, ...) without visiting
every file inside them. Docker, each AI coding-agent scanner, and the
filesystem scan itself all run concurrently. This is the normal workflow and
finishes in seconds to tens of seconds even on a large developer machine.

```bash
mac-disk-cleanup audit \
  --policy config/policy.yaml \
  --output reports/current

mac-disk-cleanup recommend \
  --policy config/policy.yaml \
  --inventory reports/current/inventory.json \
  --output reports/current
```

Read `reports/current/inventory.md` and
`reports/current/recommendations.md`. The recommendations report groups
findings by tool (Codex, Copilot, Claude Code, Claude Desktop, VS Code,
Docker) and shows allocated bytes by category so the biggest opportunities
are obvious without reading through thousands of individual candidates.
Coverage gaps are findings, not reasons to elevate privileges automatically.

For the previous exhaustive behavior (recursively inspect every entry under
the configured `scan.roots`, honoring `min_file_bytes`/`min_directory_bytes`),
pass `--mode deep`. Deep mode can take a very long time on a real machine;
use it only when fast mode's coverage is not enough.

```bash
mac-disk-cleanup audit --policy config/policy.yaml --mode deep --output reports/current
```

Useful flags for `audit --mode fast`:

- `--project-root DIR` (repeatable): where the bounded project-artifact walk
  starts. Defaults to the home directory.
- `--no-include-docker` / `--no-include-ai-agents` /
  `--include-time-machine-snapshots`: opt individual sources out or in.
- `--home DIR`: override the home directory used for AI-agent, hotspot, and
  Docker-VM-disk discovery. Mainly for testing/sandboxing.

## AI coding-agent storage

Codex, Claude Code, Claude Desktop, and VS Code (which is also where GitHub
Copilot Chat keeps its session history) are detected from their real,
documented storage locations, not guessed paths. Each item is classified
before it can be recommended:

- Per-file chat/session history (Claude Code's `~/.claude/projects/*.jsonl`,
  VS Code/Copilot Chat's per-workspace `chatSessions/*.json` and the global
  "empty window" sessions) is reported with its real last-modified time, so
  a retention rule like the one below implements "keep the most recent 30
  days":

  ```json
  {
    "id": "cleanup-ai-chat-history-older-than-30-days",
    "decision": "cleanup",
    "selectors": {
      "categories": ["claude-chat-history", "vscode-chat-history", "copilot-chat-history", "codex-chat-attachments"],
      "min_age_days": 30
    }
  }
  ```

- Where a tool stores chat history and required application state in the
  same database file (Codex's `thread_history_*.sqlite`, Copilot Chat's
  legacy `session-store.db`), that file is reported for visibility only
  (category ending in `-app-state-db` or `-chat-history-db`) and is always
  hard-protected: there is no supported way to delete only the old rows.
- Credentials, config, and user-authored instructions/memory (Codex's
  `auth.json`/`config.toml`/`AGENTS.md`/`memories/`, Claude Code's
  `CLAUDE.md`/`settings.json`) are always hard-protected.
- A VS Code workspace whose project folder no longer exists on disk is
  reported as `vscode-orphaned-workspace-storage` and is low-risk to clean
  regardless of age -- reopening that path would just recreate empty state.

See `config/policy.example.yaml` for a full retention-rule example.

## Docker coverage

Beyond containers/images/networks/volumes and per-record BuildKit cache
(already inventoried with exact ownership), each image is flagged
`docker_dangling` when it has no repository tag, and Docker Desktop's own
VM disk (`~/Library/Containers/com.docker.docker`, the file that actually
backs `docker system df`'s totals) is reported as one informational,
hard-protected item -- its size reflects Docker's own logical usage and
shrinks only through Docker's own reclamation, not through direct deletion.

## Move to external storage

Some cleanup-eligible data is worth keeping rather than deleting, just not
on the primary disk: archives, installers, Xcode Archives, Downloads, and
AI coding-agent chat/edit history. These are flagged `relocatable: true` in
recommendations (see the report's "Move to external storage" section and
`summary.relocatable_bytes`) -- deliberately conservative and explicit, never
the size-only `large-file`/`large-directory` catch-alls, and never anything
regenerable or latency-sensitive (Docker, package/build caches, node_modules,
iOS/Android simulator/emulator data are never offered here, since moving
them off fast local storage would hurt or break the tool that needs them).
A candidate is only ever relocatable if it is already cleanup-eligible under
current policy -- relocating is a different *action* for the same
governance decision, not a looser one.

Plan a move instead of a delete with `--move-to`:

```bash
mac-disk-cleanup plan --policy config/policy.yaml \
  --inventory reports/current/inventory.json \
  --recommendations reports/current/recommendations.json \
  --select-category archive,claude-chat-history \
  --move-to "/Volumes/MyExternalDrive/mac-disk-cleanup-archive" \
  --output manifests/relocate.json
```

Selecting a candidate that is not relocatable in a `--move-to` plan fails
closed with a specific error rather than silently falling back to deletion.
Execution copies the file/directory to the destination in full first (an
existing symlink inside a directory refuses the whole move rather than
silently skipping it), verifies every byte on disk at the destination
against the source before touching anything, and only then removes the
original from the primary disk -- so a crash or a bad copy never costs you
the only copy. The commit step (moving the fully-verified copy from a
staging name into its final destination name) is a same-filesystem rename
on the destination, so it is atomic; if execution is interrupted afterward
but before the source is removed, re-running is a safe idempotent no-op
that finishes the job by re-verifying the existing copy and removing the
source. The relocated copy is reported as `reversible: true` -- the data
still exists, just moved -- and requires no `--allow-irreversible`.

## History and trends

Every `audit`/`recommend` run appends a small snapshot (category totals,
per-tool totals, free disk space, coverage-gap count) to `state/history.jsonl`
by default. Use `--no-history` to skip it.

```bash
mac-disk-cleanup history --limit 20
```

This is deliberately lightweight -- not a monitoring system -- but enough to
see, after a few runs, that e.g. "Docker build cache is growing about 40
GiB/week" or "Claude session storage grew 18 GiB in four days."

## Plan approved cleanup

Only candidates matched by an explicit `cleanup` rule can enter a manifest.
Select by exact candidate ID, or target a broad classification -- a tool
group, a category, or a `safety_class` -- and let the tool expand it to the
exact eligible candidate IDs at plan time:

```bash
# Exact IDs
mac-disk-cleanup plan --policy config/policy.yaml \
  --inventory reports/current/inventory.json \
  --recommendations reports/current/recommendations.json \
  --select fs-example-id \
  --output manifests/current.json

# Everything eligible for one tool (codex, copilot, claude-code,
# claude-desktop, vscode, docker)
mac-disk-cleanup plan --policy config/policy.yaml \
  --inventory reports/current/inventory.json \
  --recommendations reports/current/recommendations.json \
  --select-tool docker \
  --output manifests/docker.json

# Everything eligible in specific categories, or by safety_class
# (safe_cleanup, rebuild_cost, confirm, destructive)
mac-disk-cleanup plan ... --select-category docker-build-cache,claude-chat-history --output manifests/current.json
mac-disk-cleanup plan ... --select-safety-class safe_cleanup --output manifests/current.json

# Preview what a selector would match without creating a manifest
mac-disk-cleanup plan ... --select-tool docker --dry-run
```

Selectors only ever match candidates current policy has already marked
`eligible: true` -- they select among what cleanup is already allowed, they
never grant new eligibility, and an unknown tool/safety-class name or a
selector matching nothing fails closed with a clear error instead of
silently creating an empty or unexpected manifest. All selector kinds
(`--select`, `--select-category`, `--select-tool`, `--select-safety-class`,
`--select-all-eligible`) can be combined; the result is their union.

Review the generated Markdown companion. A manifest defaults to a 15-minute
expiry. Planning and re-planning never rescans -- it only reads the
`inventory.json`/`recommendations.json` you already have.

### Changing policy without rescanning

Only `scan.*` settings (roots, excludes, size thresholds, which sources are
included, fast-scan settings) determine what a scan can find. Editing
protect/review/cleanup rules does not change that, so `recommend` and `plan`
work from the existing `inventory.json` after a rules-only policy change --
only `audit` needs to run again, and only when `scan.*` itself changed:

```bash
# Edit config/policy.yaml (add/adjust a rule) ...
mac-disk-cleanup recommend --policy config/policy.yaml \
  --inventory reports/current/inventory.json --output reports/current   # no rescan needed
```

If `scan.*` did change, `recommend`/`plan` fail closed with an explicit
"run audit again" error rather than silently recommending against stale
coverage.

## Execute interactively

Approve the entire immutable manifest by its content-addressed ID:

```bash
mac-disk-cleanup execute \
  --policy config/policy.yaml \
  --manifest manifests/current.json \
  --approve-manifest manifest-example-id \
  --output logs/current-execution.json
```

The execution record expands and stores every exact candidate ID from the
manifest. For partial execution, approve only named candidates and separately
confirm the manifest ID:

```bash
mac-disk-cleanup execute \
  --policy config/policy.yaml \
  --manifest manifests/current.json \
  --approve fs-example-id \
  --confirm-manifest-id manifest-example-id \
  --output logs/current-execution.json

mac-disk-cleanup verify \
  --manifest manifests/current.json \
  --execution logs/current-execution.json \
  --output logs/current-verification.json
```

Filesystem cleanup moves items to `~/.Trash` by default. An alternate
`--trash-dir` must already exist on the same filesystem. Docker removal requires
`--allow-irreversible`, re-inspects the exact ID, and never force-deletes a
resource. BuildKit cleanup revalidates the builder, cache ID, size, type,
mutability, sharing, and reclaimability before using an exact `id=<cache-id>`
filter; its `--force` flag only suppresses Docker's prompt after manifest
approval. BuildKit records shared with images are protected because exact cache
pruning cannot release their image-owned bytes. Broad builder or system pruning
remains forbidden.

`execute`'s output includes a `summary` bucketing every approved item as
`reclaimed`, `skipped_already_clean` (idempotent no-op -- something already
removed it), `failed` (with `failed_permission`/`failed_locked` breakouts), or
`not_attempted` (blocked by a dependency, e.g. an unapproved BuildKit parent).
Running the same manifest twice is safe: anything already gone is reported as
`skipped`, not `failed`, and does not block unrelated items.

Manifest-wide approval does not weaken any execution gate: expired or modified
manifests, changed policy or targets, and protected resources still fail closed.
If any selected action is irreversible, `--allow-irreversible` is still required.

Purgeable Time Machine local snapshots are inventoried by exact APFS UUID, name,
date, XID, and volume. Cleanup revalidates all identity fields, derives the exact
date only from the canonical snapshot name, uses `tmutil deletelocalsnapshots`
for that date, and checks that the UUID is absent afterward. OS update and
non-purgeable snapshots are hard-protected. APFS does not expose unique snapshot
bytes in this inventory, so snapshot recovery is reported separately from
estimated candidate bytes.

CoreSimulator dyld caches use Apple's scoped `simctl runtime dyld_shared_cache
remove --all` operation. This preserves simulator devices and runtime images;
the caches are regenerated when needed.

Exact Android system-image packages use `sdkmanager --uninstall` with the SDK
root and package ID derived from the inventoried package directory. The action
revalidates the complete directory snapshot immediately before execution and
verifies that the exact package path is gone afterward. Android AVD quick-boot
snapshot directories remain separate, reversible Trash candidates; neither
action removes AVD definitions or userdata.

## Schedule weekly recommendations

Use [automation/weekly-audit-prompt.md](automation/weekly-audit-prompt.md) when
creating a weekly scheduled task in the ChatGPT desktop app. Select this local Git
project and keep the Mac on with the app running at the scheduled time.

The prompt explicitly forbids manifests and execution. Review initial runs before
relying on the cadence. Start a separate interactive `$reclaim-mac-space` session
when you want to update preferences or approve cleanup.

## Test

All automated tests use temporary directories and synthetic Docker inspect data:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v
```

No test connects to the live Docker socket or scans the live home directory.
Fast-mode tests pass `--home`/`home=` and `--no-system-defaults` (CLI) or
`include_system_defaults=False` (library) to fully sandbox `scan_hotspots`
and the AI-agent scanners away from the real machine.
