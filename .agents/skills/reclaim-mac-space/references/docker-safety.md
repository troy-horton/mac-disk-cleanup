# Docker and Compose safety

## Inventory

Use exact Docker inspect data and Compose labels. Build relationships from a
container to its image, attached networks, named volumes, bind mounts, Compose
project, working directory, and config files.

Treat Docker creation timestamps as weak age evidence, never last-use evidence.
An old creation time can support review and ranking, but cannot establish that a
resource is unused. Confirm current dependencies and ownership before planning.

## Protection

- Protect running containers.
- Protect containers belonging to a configured protected Compose project.
- Protect images referenced by any running or stopped container; record and
  revalidate the exact container references before any image removal.
- Propagate protection to their images, networks, volumes, and bind-mount paths.
- Protect resources whose exact IDs appear in policy.
- Protect unlabeled named volumes by default. A policy may explicitly opt in to
  cleanup eligibility for unlabeled volumes only when the inventory proves that
  no running or stopped container references the exact volume; revalidate the
  same condition immediately before execution and never force removal.
- Protect built-in `bridge`, `host`, and `none` networks.
- Treat shared or ambiguous resources as protected/review-only.
- Never remove bind-mounted host content as Docker cleanup.

## Recommendation and execution

- Never use `docker system prune`, `docker volume prune`, force removal, globs, or
  host-wide cleanup operations.
- Recommend only exact resource IDs with captured ownership and use state.
- Treat BuildKit as item-level inventory: bind each record to its exact builder
  and cache ID, count only private reclaimable bytes, and revalidate size, type,
  mutability, sharing, and reclaimability before an exact-ID filtered prune.
- Explain rebuild/pull options for images and data-loss risk for volumes.
- Images with no repository tag are flagged `docker_dangling`; they are
  unreachable by name and, once no container references them, exist only
  to be pruned -- still recommend by exact resource ID, never a blanket
  `dangling=true` prune command.
- Docker Desktop's own VM disk (`~/Library/Containers/com.docker.docker`,
  the file `docker system df` totals actually come from) is reported as
  one informational, hard-protected item. Its size reflects Docker's own
  logical usage; explain that it shrinks through Docker's own reclamation
  as images/volumes/build cache are removed, and never propose deleting
  from inside it directly.
- Re-inspect the exact resource immediately before action.
- Refuse running, protected, missing, changed, or ambiguous resources.
- Require the manifest ID, candidate ID, and a separate irreversible-action flag.
- Stop if Docker reports that a dependency still uses the resource.
