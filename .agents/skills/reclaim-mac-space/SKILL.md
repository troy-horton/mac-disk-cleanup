---
name: reclaim-mac-space
description: Safely audit macOS disk usage, explain cleanup candidates, update durable protect/review/cleanup preferences, generate exact approval manifests, execute explicitly approved reversible cleanup, verify results, and assess Docker resources with Compose-aware protection. Use only when the user explicitly invokes this skill for a Mac disk-space audit, cleanup recommendation, preference change, cleanup plan, approved execution, or verification.
---

# Reclaim Mac Space

Use the repository CLI for all inventory, policy evaluation, manifest generation,
execution, and verification. Do not construct cleanup shell commands yourself.

## Select a mode

Choose exactly one mode from the user's request:

- `audit`: collect metadata and Docker ownership facts; make no external changes.
- `recommend`: explain existing inventory using current policy; make no changes.
- `preferences`: propose a narrow policy diff; save only after the user reviews it.
- `plan`: create an expiring manifest for exact eligible candidate IDs; do not execute it.
- `execute`: execute either the exact IDs the user approves or every item in one
  immutable manifest the user explicitly approves by manifest ID.
- `verify`: verify one execution record against its manifest.

If the request is ambiguous between `plan` and `execute`, stop after `plan`.

## Apply the workflow

1. Run from the repository root and validate policy first:

   ```bash
   PYTHONPATH=src python3 -m mac_disk_cleanup policy validate --policy config/policy.yaml
   ```

   Add `--policy config/policy.local.yaml` only when that file exists.

2. For `audit`, read [macos-storage.md](references/macos-storage.md), explain the
   configured roots and exclusions, then run:

   ```bash
   PYTHONPATH=src python3 -m mac_disk_cleanup audit \
     --policy config/policy.yaml --output reports/current
   ```

   This is a fast, bounded scan by default (known high-value locations plus
   a pruned project-artifact walk), not an exhaustive walk of every file.
   Only use `--mode deep` when the user specifically wants exhaustive
   coverage of the configured `scan.roots`; explain that it can take much
   longer. Docker, AI coding-agent storage, and Time Machine snapshots run
   alongside the filesystem scan unless the user asked to exclude one
   (`--no-include-docker`, `--no-include-ai-agents`,
   `--include-time-machine-snapshots`).

3. For Docker findings, read [docker-safety.md](references/docker-safety.md). Treat
   protected or ambiguous resources as unavailable for cleanup. For Codex,
   Claude, Copilot, or VS Code storage findings, read
   [ai-agent-storage.md](references/ai-agent-storage.md).

4. For `recommend`, run:

   ```bash
   PYTHONPATH=src python3 -m mac_disk_cleanup recommend --policy config/policy.yaml \
     --inventory reports/current/inventory.json --output reports/current
   ```

   Present candidate IDs, allocated bytes, evidence, impact, risk, confidence,
   `safety_class` (never_delete/safe_cleanup/rebuild_cost/confirm/destructive/
   unknown), reversibility, decision, matching rules, and coverage gaps. Lead
   with the report's "By tool" and "Category totals" sections so the largest
   opportunities are visible before any per-item detail.

5. For `preferences`, read [policy-and-approval.md](references/policy-and-approval.md).
   Convert “keep” into the narrowest durable `protect` selector. Convert “always
   clean” into `cleanup` eligibility, never standing execution authorization. For
   AI coding-agent chat/session history specifically, prefer a `min_age_days`
   retention rule (default suggestion: 30 days) over an unconditional cleanup
   rule -- see `config/policy.example.yaml`. Show the diff before editing policy.

6. For `plan`, accept only IDs marked `eligible: true` in the current
   recommendations and generate a short-lived manifest:

   ```bash
   PYTHONPATH=src python3 -m mac_disk_cleanup plan --policy config/policy.yaml \
     --inventory reports/current/inventory.json \
     --recommendations reports/current/recommendations.json \
     --select <candidate-ids> --output manifests/current.json
   ```

   When the user asks to target a broad classification ("clean up Docker",
   "clean up old chat history", "clean up everything safe") instead of
   listing candidate IDs by hand, use `--select-tool`
   (codex/copilot/claude-code/claude-desktop/vscode/docker),
   `--select-category`, `--select-safety-class`
   (safe_cleanup/rebuild_cost/confirm/destructive), or
   `--select-all-eligible` -- these only ever expand to candidates already
   `eligible: true`, never grant new eligibility, and can be combined with
   `--select` and each other (the result is their union). Run with
   `--dry-run` first and show the user the matched candidates and total
   bytes before creating a real manifest, especially for a broad selector.
   `plan` never rescans; it only reads the existing inventory/
   recommendations files. If only protect/review/cleanup rules changed
   since the last `audit`, re-run `recommend` (not `audit`) before
   planning -- a new audit is only required when `scan.*` settings
   themselves changed, and the CLI will say so explicitly if it is.

   When the user wants to keep something but off the primary disk (an
   external drive, typically) rather than delete it, check the
   recommendation's `relocatable` field (or the report's "Move to external
   storage" section) and pass `--move-to <existing-directory>` instead of
   the default delete action. Only offer this for candidates already
   `relocatable: true` -- archives, installers, Xcode Archives, Downloads,
   and AI coding-agent chat/edit history are the only categories ever
   eligible for it; Docker data, package/build caches, simulator/emulator
   data, and anything else latency-sensitive or regenerable are never
   relocatable, and selecting a non-relocatable candidate with `--move-to`
   fails closed rather than silently deleting it. Confirm the destination
   directory already exists on the intended drive before planning.

7. For `execute`, read [policy-and-approval.md](references/policy-and-approval.md),
   display the exact manifest ID and selected actions. Accept either exact
   candidate IDs or an explicit approval of the entire immutable manifest in the
   current interaction. For whole-manifest approval, run `execute` with
   `--approve-manifest <manifest-id>`; the CLI expands and records every exact ID.
   For partial approval, use the exact `--approve` values and
   `--confirm-manifest-id`. Do not add `--allow-irreversible` unless the user
   separately approves that warning.

8. For `verify`, run `verify` with the exact manifest and execution record. Report
   estimated verified bytes separately from actual filesystem free-space changes.
   `execute`'s output `summary` already buckets results into
   reclaimed/skipped_already_clean/failed/not_attempted; report it directly
   instead of re-deriving totals from the raw results list.

9. When the user asks what is growing or wants a trend over time, run
   `mac_disk_cleanup history --limit 20` and report its `trends` section
   (category and per-tool byte deltas, days covered) rather than comparing
   raw inventory files by hand.

## Enforce safety gates

- Keep scheduled/background runs in `audit` and `recommend` modes only.
- Treat protect rules as hard denials and fail closed on ambiguity or drift.
- Never bypass macOS privacy controls or the current agent's sandbox/permission
  approvals (Codex's sandbox and approval mode, Claude Code's permission
  prompts and settings).
- Never follow symlinks, cross unapproved mounts, inspect file contents, or use
  broad prune/recursive deletion commands.
- Never treat a recommendation, cleanup policy, old message, or scheduled prompt
  as execution approval.
- Record each execution failure and continue with independent approved items.
  Do not attempt a BuildKit parent when an approved dependent record failed or
  was blocked.
- Prefer Trash or same-filesystem quarantine. Explain that emptying Trash is a
  separate irreversible action outside this workflow.
