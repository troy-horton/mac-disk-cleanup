# macOS storage audit rules

## Coverage

- Interpret “entire disk” as every accessible, configured local data root.
- Report macOS privacy, Full Disk Access, permission, and mount-boundary gaps.
- Never attempt to bypass privacy protections or elevate privileges just to improve coverage.
- Scan metadata only: identity, type, ownership, timestamps, and logical/allocated size.
- Do not open or hash file contents.
- Do not follow symlinks or traverse a different filesystem unless policy opts in.
- Exclude network, removable, Time Machine, and recovery volumes by default.

## Non-actionable areas

Treat the following as hard protected: `/`, `/System`, `/bin`, `/sbin`,
`/usr/bin`, `/usr/sbin`, `/dev`, `/private/var/db`, `/private/var/vm`, the user's
home directory itself, and the governance repository. Protect their descendants
where applicable.

Treat APFS and Time Machine snapshots as report-only. Do not thin or delete them
without a separately designed and approved workflow.

## Evidence quality

- Prefer allocated bytes over logical size when estimating recoverable space.
- Explain that directory candidates can overlap and must not be summed blindly.
- Treat access time as weak evidence on macOS. Prefer category knowledge plus
  modification time and application-native ownership.
- Keep unknown large files and directories review-only.
- Call out sparse files, hard links, clones, permission failures, and unsupported
  types when they affect confidence.

## Reversible cleanup

Move exact approved paths to an existing same-filesystem Trash/quarantine
directory. Never empty Trash automatically. Refuse symlinks, mount points, roots,
changed targets, cross-device moves, or destination collisions.
