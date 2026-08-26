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
- Named volumes without reliable ownership are protected by default.
- Manifests expire and bind policy, inventory, target identity, and metadata.
- Files move to existing same-filesystem Trash/quarantine; Trash is never emptied.
- Docker removal is separately flagged as irreversible and never uses broad prune.
- BuildKit cache is inventoried per builder and exact cache record. Shared cache
  bytes are not counted as directly reclaimable because images still own them.
- Execution records drift, ambiguity, permission failures, and action errors per
  item, then continues with independent approved items that still pass every
  safety check.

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

Decisions mean:

- `protect`: hard denial.
- `review`: report only.
- `cleanup`: eligible for an approval manifest, but not authorized for execution.

## Run an audit

The committed policy scans `/`, skips protected system/removable areas, does not
cross filesystem boundaries, and reports only files/directories at least 1 GiB.
macOS may require Full Disk Access for broader coverage. Review the configured
roots and exclusions before the first run.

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
`reports/current/recommendations.md`. Coverage gaps are findings, not reasons to
elevate privileges automatically.

## Plan approved cleanup

Only candidates matched by an explicit `cleanup` rule can enter a manifest:

```bash
mac-disk-cleanup plan \
  --policy config/policy.yaml \
  --inventory reports/current/inventory.json \
  --recommendations reports/current/recommendations.json \
  --select fs-example-id \
  --output manifests/current.json
```

Review the generated Markdown companion. A manifest defaults to a 15-minute
expiry.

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
