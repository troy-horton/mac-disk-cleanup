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
- Execution stops on the first drift, ambiguity, permission failure, or error.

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

Provide the exact manifest ID and only the candidate IDs approved in the current
interaction:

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
approval. Broad builder or system pruning remains forbidden.

CoreSimulator dyld caches use Apple's scoped `simctl runtime dyld_shared_cache
remove --all` operation. This preserves simulator devices and runtime images;
the caches are regenerated when needed.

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
