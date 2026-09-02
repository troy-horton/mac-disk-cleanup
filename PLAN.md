# Mac disk cleanup governance plan

## Outcome

Build a personal, version-controlled Codex workflow that can inspect the Mac's
local storage, produce prioritized cleanup recommendations, remember explicit
keep/cleanup preferences, and perform only the exact cleanup actions approved in
an interactive run.

The system will be conservative by construction:

- Audit is broad and read-only.
- Recommendation does not imply permission.
- Scheduled runs never delete.
- Protect rules always win.
- Cleanup uses an itemized, time-bounded approval manifest.
- Targets are revalidated immediately before action.
- Reversible actions are preferred and results are audited.

## Recommended Codex design

Use four layers, each with one responsibility.

| Layer | Repository location | Responsibility |
| --- | --- | --- |
| Project governance | `AGENTS.md` | Non-negotiable safety and development rules Codex reads before work |
| Reusable workflow | `.agents/skills/reclaim-mac-space/` | Orchestrate audit, recommendation, preference updates, approval, execution, and verification |
| Deterministic engine | `src/mac_disk_cleanup/` plus a small CLI | Inventory, normalize, classify, evaluate policy, generate manifests, execute guarded actions, and write reports |
| Optional reviewers | `.codex/agents/*.toml` | Analyze independent inventory domains in read-only mode and return evidence to the parent agent |

Do not build a plugin or MCP server initially. A repository-scoped skill is the
simplest fit for a personal checked-in workflow. Consider packaging it as a
plugin only if it later needs distribution or external connectors.

Do not use an LLM to crawl the filesystem or construct deletion commands. Use a
deterministic scanner to produce structured facts; use Codex to interpret those
facts, explain tradeoffs, reconcile preferences, and manage approvals.

### Skill

Create one focused skill named `reclaim-mac-space` with:

```text
.agents/skills/reclaim-mac-space/
├── SKILL.md
├── agents/openai.yaml
└── references/
    ├── macos-storage.md
    ├── docker-safety.md
    └── policy-and-approval.md
```

Keep `SKILL.md` concise and procedural. It should route to references only for the
active domain. Its workflow should be:

1. Confirm the requested mode: `audit`, `recommend`, `preferences`, `plan`,
   `execute`, or `verify`.
2. Load and validate policy.
3. Run the deterministic CLI with the least privileges required.
4. Summarize evidence, uncertainty, permission gaps, risk, and estimated savings.
5. In `preferences` mode, translate the user's decisions into a proposed policy
   diff and request review before saving.
6. In `plan` mode, generate a manifest but make no system changes.
7. In `execute` mode, require explicit approval of exact manifest items or of the
   immutable manifest as a whole, revalidate each item, and record drift or
   ambiguity as an item failure while continuing with independent safe items.
8. Verify actual reclaimed space and record outcomes without sensitive file
   contents.

Set `allow_implicit_invocation: false` in `agents/openai.yaml`. Disk-wide
inspection and cleanup should start only through explicit `$reclaim-mac-space`
invocation.

### Agents

Start without custom subagents. The scanner itself can collect facts more
reliably and cheaply. Add read-only agents only after the single-agent workflow is
correct and inventory reports become too large for effective review.

Potential later agents:

- `filesystem_advisor`: assess large files, old downloads, caches, build output,
  simulators, and package-manager artifacts.
- `docker_advisor`: assess images, stopped containers, build cache, networks, and
  volumes while resolving Compose ownership.
- `risk_reviewer`: challenge recommendations against policy and identify unsafe
  or weakly supported actions.

All three must use `sandbox_mode = "read-only"`. They may recommend or veto; they
may not mutate resources or request cleanup approval. The parent agent remains
the only approval coordinator and executor.

## Safety and authorization model

Separate the lifecycle into hard gates:

```text
inventory -> recommendation -> policy decision -> manifest -> approval
          -> target revalidation -> guarded action -> verification -> audit log
```

An artifact from one gate is input to the next, never authorization to skip it.

### Gate 1: inventory

- Read metadata only by default: path, type, logical size, allocated size,
  timestamps, ownership, filesystem, and category.
- Never read file contents to decide whether something is disposable.
- Scan approved local writable volumes and report skipped mounts, permission
  failures, and macOS Full Disk Access gaps.
- Avoid following symlinks across boundaries and detect filesystem loops.
- Exclude pseudo-filesystems, network mounts, Time Machine destinations, recovery
  volumes, and removable drives unless policy opts them in.
- Treat `/System`, `/bin`, `/sbin`, protected `/usr`, recovery data, and unknown
  APFS/system data as non-actionable.

"Entire disk" means inventory every accessible, policy-approved local data
volume. It does not mean bypass macOS privacy protections or treat every found
item as eligible for cleanup.

### Gate 2: recommendation

Each candidate must include:

- Stable candidate ID.
- Category and exact target identity.
- Allocated bytes likely to be recovered, not just logical file size.
- Last-used evidence and evidence quality.
- Why it may be safe to remove.
- What could break and how to rebuild or restore it.
- Proposed action, reversibility, and risk level.
- Matching protect/review/cleanup policy rules.
- Confidence and any unresolved ambiguity.

Rank primarily by recoverable bytes, then confidence and risk. Keep low-confidence
items in a review-only section.

### Gate 3: policy decision

Use a versioned YAML policy with three decisions:

- `protect`: never propose or execute cleanup.
- `review`: show as a recommendation but never auto-select.
- `cleanup`: eligible for a manifest when all safeguards also pass.

Protect has absolute precedence. Cleanup eligibility is not execution approval.

Support selectors for:

- Exact paths and path globs.
- Categories such as caches, downloads, logs, build outputs, package-manager
  caches, Xcode data, iOS simulators, and Docker resources.
- Minimum size and age.
- Volume identifier.
- Application/package manager.
- Docker Compose project, config path, working directory, resource label, image,
  volume, and container.

Keep reusable preferences in `config/policy.yaml`. Allow sensitive machine-local
paths in ignored `config/policy.local.yaml`; merge local rules with the same
protect-first precedence. Provide a sanitized `config/policy.example.yaml`.

When the user says "keep this," propose the narrowest stable protect selector.
When the user says "always clean this," propose a cleanup selector but explain
that each destructive run still requires approval.

### Gate 4: manifest and approval

Generate an immutable JSON manifest and readable Markdown companion containing:

- Manifest ID, creation time, expiry time, policy digest, and inventory digest.
- One exact action per candidate ID.
- Resolved paths/resource IDs without unresolved variables, command substitution,
  or globs.
- Precondition snapshot such as type, owner, device, inode/resource ID, size, and
  modification time.
- Expected reclaimed bytes, reversibility, and risk.

The user approves candidate IDs from that manifest. Approval expires quickly and
is invalid if policy, target identity, or relevant metadata changes. Do not accept
blanket phrases from older conversations as current approval.

### Gate 5: guarded execution

- Re-resolve and re-stat each target immediately before action.
- Refuse symlinks, mount points, roots, home directories, repository roots,
  protected ancestors, or targets that changed since planning.
- Prefer application-native cleanup commands when their scope is explicit.
- Prefer moving user files to Trash or a quarantine area with a restore manifest.
- Require a second warning for irreversible actions.
- Execute one manifest item at a time; record its result before continuing.
- Stop on the first unexpected target, permission problem, command expansion, or
  policy mismatch.
- Never synthesize a recursive deletion command from model-written text.

## Docker and Compose safeguards

Docker needs resource-aware policy rather than age/size heuristics alone.

Inventory with Docker metadata and Compose labels, including project name,
working directory, config files, service, and one-off status. Build an ownership
graph connecting Compose projects to containers, images, networks, volumes, bind
mounts, and source directories.

Rules:

- Protect every resource reachable from a protected Compose project or protected
  Compose config/working directory.
- Protect resources used by running containers.
- Default named volumes to `protect` unless explicitly approved by exact identity.
- Treat unlabeled volumes and images shared across projects as review-only.
- Never use `docker system prune`, `docker volume prune`, or other host-wide prune
  operations.
- Use exact resource IDs and Docker-native remove commands only after approval.
- Never remove bind-mounted host content as part of Docker cleanup.
- Show how an image can be rebuilt or pulled before recommending removal.

## Candidate categories

Implement category analyzers incrementally:

1. User-controlled obvious candidates: Trash, Downloads, disk images, archives,
   duplicate installers, and large stale files.
2. Rebuildable developer artifacts: project build directories, language package
   caches, Homebrew cache/old versions, Xcode DerivedData/Archives, simulators,
   Android build data, and IDE caches.
3. Application caches and logs with app-aware guidance.
4. Docker resources with Compose ownership mapping.
5. APFS/Time Machine snapshots as report-only until a separately reviewed design
   exists.

Do not start with duplicate-file deletion. Reliable duplicate handling requires
content hashing, hard-link/APFS-clone awareness, and a separate review UX.

## Repository layout

Target layout after implementation:

```text
.
├── AGENTS.md
├── README.md
├── PLAN.md
├── pyproject.toml
├── .gitignore
├── .agents/skills/reclaim-mac-space/
├── .codex/agents/                 # optional, later phase
├── config/
│   ├── policy.example.yaml
│   └── policy.yaml
├── src/mac_disk_cleanup/
│   ├── cli.py
│   ├── inventory/
│   ├── analyzers/
│   ├── policy/
│   ├── planning/
│   ├── execution/
│   └── reporting/
└── tests/
    ├── fixtures/
    ├── unit/
    └── integration/
```

Ignore machine inventories, manifests, execution logs, quarantine data, local
policy, caches, and reports. Commit only sanitized fixtures.

## CLI contract

Design a deterministic CLI that prints structured output and never prompts:

```text
mac-disk-cleanup audit --policy config/policy.yaml --output <directory>
mac-disk-cleanup recommend --inventory <file> --policy <file> --output <directory>
mac-disk-cleanup policy validate --policy <file>
mac-disk-cleanup plan --inventory <file> --policy <file> --select <candidate-ids>
mac-disk-cleanup execute --manifest <file> --approve <candidate-ids>
mac-disk-cleanup execute --manifest <file> --approve-manifest <manifest-id>
mac-disk-cleanup verify --manifest <file>
```

All commands except `execute` are read-only with respect to the Mac. `execute`
accepts only manifest candidate IDs or the exact content-addressed manifest ID,
never arbitrary paths or shell fragments. Whole-manifest approval resolves to
and records every exact candidate ID before execution.

## Recurring operation

After local testing, create a weekly ChatGPT desktop scheduled task in this Git
project. It should explicitly invoke `$reclaim-mac-space` in audit/recommend mode,
write only repository-local ignored reports, and summarize changes since the last
run. The Mac must be on and the desktop app running for a task that needs local
files.

Never schedule execution. Scheduled/background runs may not be able to surface a
fresh approval, and destructive work should be interactive. A recommendation
report should tell the user how to start a separate interactive cleanup session.

## Delivery phases

### Phase 0: decisions and threat model

- Confirm macOS versions, APFS layout, local/removable volume scope, Docker
  runtime, desired report cadence, and preferred reversible-action behavior.
- Write abuse cases: stale manifests, symlink swaps, mount replacement, policy
  conflicts, Docker shared resources, permission gaps, and partial failures.
- Freeze safety invariants in tests before implementing execution.

Exit criterion: agreed policy semantics and an explicit list of permanently
protected roots/resources.

### Phase 1: skill and read-only inventory MVP

- Initialize the skill with the official skill-creator scaffolder.
- Implement policy schema/validation and filesystem inventory.
- Report large directories, files, permission gaps, mount boundaries, and
  allocated-space totals.
- Generate JSON plus Markdown reports.

Exit criterion: repeated audits are read-only, deterministic, interruptible, and
accurate within documented filesystem limitations.

### Phase 2: recommendations and preference loop

- Implement low-risk category analyzers.
- Add explainable ranking and confidence.
- Support conversational keep/review/cleanup updates as reviewed policy diffs.
- Compare inventories across runs.

Exit criterion: the user can protect a path/category and see it consistently
excluded from cleanup eligibility.

### Phase 3: Docker ownership graph

- Inventory Docker resource IDs, labels, use state, and Compose relationships.
- Add protected-project reachability and exact-resource recommendations.
- Test shared/unlabeled volumes and overlapping Compose stacks with fixtures.

Exit criterion: protected stacks and their reachable resources cannot enter an
execution manifest.

### Phase 4: manifest and reversible execution

- Implement immutable manifests, expiry, digests, preconditions, target
  revalidation, item-level approval, Trash/quarantine, and audit logs.
- Add fault injection for drift, interruption, permission changes, and partial
  failure.
- Keep irreversible cleanup disabled until reversible paths pass review.

Exit criterion: no mutation is possible without a current exact manifest and
matching item IDs, and changed targets fail closed.

### Phase 5: validation and scheduling

- Validate skill metadata and triggering.
- Forward-test audit, preference, Docker-protection, and execution-refusal prompts
  in fresh subagent threads using synthetic fixtures only.
- Run the scheduled task in report-only mode and review the first several runs.
- Document recovery from Trash/quarantine and execution-log interpretation.

Exit criterion: scheduled audits produce useful reports without approval prompts
or external mutations; interactive execution remains separately gated.

## Test strategy

Automate at least these cases:

- Protect overrides cleanup at every specificity.
- Missing/invalid policy fails closed.
- Path normalization cannot escape allowed roots.
- Symlinks, hard links, APFS clones, sparse files, mount points, and permission
  failures are represented safely.
- Manifest expiry, policy drift, inventory drift, inode/resource replacement, and
  mount replacement block execution.
- Candidate IDs cannot authorize arbitrary paths.
- Docker protected-project reachability covers containers, networks, images,
  volumes, bind mounts, and source directories.
- Shared and unlabeled Docker resources default to review/protect.
- Partial execution produces a resumable, truthful audit record without silently
  retrying destructive actions.
- Scheduled/audit mode has no mutating code path.

Use temporary directories, fake command adapters, and recorded sanitized command
output. Never point automated tests at live home directories or the live Docker
socket.

## Initial defaults to adopt

- Explicit skill invocation only.
- Audit all accessible internal data volumes; opt in removable/network volumes.
- Metadata-only scanning.
- Report-only scheduled runs, weekly.
- No automatic cleanup category.
- Protect system roots, active application data, named Docker volumes, running
  Docker resources, Time Machine/APFS snapshots, and unknown resources.
- Minimum 1 GiB candidate size for the first report, with smaller candidates
  aggregated by category.
- Trash/quarantine first; irreversible deletion disabled in the MVP.
- Local reports and machine-specific policy remain untracked.

## Definition of done

The governance is ready for regular use when:

1. A repo-local explicit skill can produce a complete read-only report with
   permission gaps called out.
2. The user can persist keep/review/cleanup preferences without editing code.
3. Protected Compose stacks and all attributable resources are demonstrably
   excluded.
4. Every proposed action is explainable, exact, and backed by evidence.
5. No cleanup can occur from a scheduled run or recommendation alone.
6. Interactive cleanup requires unexpired item-level approval and target
   revalidation.
7. Reclaimed space and failures are verified and auditable.
8. Unit, integration, safety, and skill-validation tests pass on synthetic data.

## Revision: fast analysis, AI-agent coverage, and resilience

The original design above assumed a single exhaustive metadata scan of every
configured root. In practice that scan dominated `audit` runtime (measured:
tens of seconds just for the exclude-pattern check alone, before any real
work, due to re-normalizing static exclude patterns on every one of
hundreds of thousands of files visited) and made no attempt to bound scope
to what actually matters for disk reclamation. The following changes were
made without abandoning the gate model (inventory -> recommendation ->
policy decision -> manifest -> approval -> revalidation -> guarded action
-> verification) or the item schema:

- `audit` now defaults to a **fast scan** (`scan_hotspots` in
  `inventory.py`): a fixed list of known high-value locations plus a
  bounded, pruned directory-name walk that stops descending the moment it
  finds a regenerable subtree (`node_modules`, `build`, ...), scanned
  concurrently with a small bounded thread pool. The original exhaustive
  walk survives unchanged as `scan_filesystem`, selected with `--mode deep`.
- Docker, each AI coding-agent scanner, Time Machine snapshots, and the
  filesystem scan itself all run through one bounded, isolated, timed
  dispatch (`providers.py`). A failure or a timeout in one source is
  recorded as a coverage gap for that source only; it never prevents the
  others from reporting or crashes the run.
- New AI-agent scanners (`ai_agents/`) for Codex, Claude Code, Claude
  Desktop, and VS Code (which also covers Copilot Chat) discover storage
  from real installed locations and classify it: per-file chat/session
  history (safe to age out with a `min_age_days` policy rule -- no new
  selector syntax was needed), versus files where history and required
  application state share one database with no safe way to split them
  (always hard-protected, reported for visibility only).
- Execution is now idempotent: a target that is already gone when
  revalidated immediately before action (Docker resource not found,
  filesystem target already deleted, BuildKit cache record already pruned)
  is recorded as a `skipped` no-op success, not a `failed` error, and
  `execute`'s output includes a `summary` bucketing every approved item as
  reclaimed/skipped/failed/not_attempted.
- A lightweight `history.jsonl` (one small JSON object per `audit`/
  `recommend` run: category totals, per-AI-tool totals, free disk space)
  makes category growth between runs visible via `mac-disk-cleanup
  history`, without building a monitoring system.
- `recommend`/`create_manifest` previously required an inventory's full
  `policy_digest` to match the current policy, so any rule edit forced a
  full rescan before you could see new recommendations. `Policy` now
  exposes a second `scan_digest` covering only `scan.*` (roots, excludes,
  size thresholds, included sources, fast-scan settings) -- the part that
  actually determines what a scan can find. Inventories are checked
  against `scan_digest`; only a `scan.*` change requires a new `audit`. A
  rule-only change just needs a fresh (cheap, sub-second) `recommend`.
  `create_manifest` still requires recommendations to match the full
  current `policy.digest` -- rules matter for eligibility -- but that is a
  `recommend` re-run, not a rescan.
- `plan` gained broad selection (`--select-tool`, `--select-category`,
  `--select-safety-class`, `--select-all-eligible`, unionable with each
  other and with exact `--select` IDs, plus `--dry-run` to preview a match
  without creating a manifest) so "clean up Docker" or "clean up old chat
  history" does not require pasting dozens of candidate IDs by hand. These
  selectors only expand to candidates already `eligible: true`; they
  cannot grant new eligibility, and an unknown name or an empty match
  fails closed (`manifest.py: resolve_candidate_ids`).
- Added a "move to external storage" action as an alternative to deletion
  for a conservative, explicit set of categories (`recommend.py:
  RELOCATABLE_CATEGORIES` -- archives, installers, Xcode Archives,
  Downloads, AI coding-agent chat/edit history) that are neither
  regenerable nor latency-sensitive; a candidate is `relocatable` only when
  it is already `eligible` under current policy, so relocation is a
  different *action* for the same governance decision, never a looser one.
  `plan --move-to <dir>` builds a `move_to_external_volume` action instead
  of `trash_path` for selected candidates (`manifest.py: _move_action`),
  and fails closed if any selected candidate is not relocatable rather
  than silently deleting it instead. Execution
  (`execution.py: _execute_move_to_external`) copies to a staging name
  under the destination, verifies every byte read back against a hash of
  the source computed during the copy (justified here specifically:
  the source is about to be permanently removed from the primary disk, and
  this is the only way to know the write actually landed correctly),
  atomically renames staging into its final destination name (same
  filesystem as the destination, so this is a true commit point), and only
  then removes the source -- refusing the entire operation up front if a
  symlink is found inside a directory candidate. This reuses the existing
  drift/protected-path/policy revalidation (`_validate_filesystem_item`)
  and the existing "already gone" idempotency and verify-by-
  original-path-and-destination logic unchanged, rather than duplicating
  them for a new action type.

These extend the existing architecture (normalized item dicts merged from
independent collector modules, evaluated by one policy engine, executed by
one guarded executor) rather than replacing it, per the "use the
architecture already present" guidance above.

## References used for this design

- [Build skills](https://learn.chatgpt.com/docs/build-skills)
- [Custom instructions with AGENTS.md](https://learn.chatgpt.com/docs/agent-configuration/agents-md)
- [Subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents)
- [Sandbox](https://learn.chatgpt.com/docs/sandboxing)
- [Agent approvals and security](https://learn.chatgpt.com/docs/agent-approvals-security)
- [Scheduled tasks](https://learn.chatgpt.com/docs/automations)
