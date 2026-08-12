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
- Propagate protection to their images, networks, volumes, and bind-mount paths.
- Protect resources whose exact IDs appear in policy.
- Protect unlabeled named volumes by default.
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
- Re-inspect the exact resource immediately before action.
- Refuse running, protected, missing, changed, or ambiguous resources.
- Require the manifest ID, candidate ID, and a separate irreversible-action flag.
- Stop if Docker reports that a dependency still uses the resource.
