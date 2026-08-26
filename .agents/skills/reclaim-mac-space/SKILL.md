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

3. For Docker findings, read [docker-safety.md](references/docker-safety.md). Treat
   protected or ambiguous resources as unavailable for cleanup.

4. For `recommend`, run:

   ```bash
   PYTHONPATH=src python3 -m mac_disk_cleanup recommend --policy config/policy.yaml \
     --inventory reports/current/inventory.json --output reports/current
   ```

   Present candidate IDs, allocated bytes, evidence, impact, risk, confidence,
   reversibility, decision, matching rules, and coverage gaps.

5. For `preferences`, read [policy-and-approval.md](references/policy-and-approval.md).
   Convert “keep” into the narrowest durable `protect` selector. Convert “always
   clean” into `cleanup` eligibility, never standing execution authorization.
   Show the diff before editing policy.

6. For `plan`, accept only IDs marked `eligible: true` in the current
   recommendations and generate a short-lived manifest:

   ```bash
   PYTHONPATH=src python3 -m mac_disk_cleanup plan --policy config/policy.yaml \
     --inventory reports/current/inventory.json \
     --recommendations reports/current/recommendations.json \
     --select <candidate-ids> --output manifests/current.json
   ```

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

## Enforce safety gates

- Keep scheduled/background runs in `audit` and `recommend` modes only.
- Treat protect rules as hard denials and fail closed on ambiguity or drift.
- Never bypass macOS privacy controls, the Codex sandbox, or approval prompts.
- Never follow symlinks, cross unapproved mounts, inspect file contents, or use
  broad prune/recursive deletion commands.
- Never treat a recommendation, cleanup policy, old message, or scheduled prompt
  as execution approval.
- Record each execution failure and continue with independent approved items.
  Do not attempt a BuildKit parent when an approved dependent record failed or
  was blocked.
- Prefer Trash or same-filesystem quarantine. Explain that emptying Trash is a
  separate irreversible action outside this workflow.
