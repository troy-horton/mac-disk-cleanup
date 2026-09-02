class CleanupError(Exception):
    """Base class for expected, user-facing failures."""


class PolicyError(CleanupError):
    """Raised when policy is missing, invalid, or unsafe."""


class InventoryError(CleanupError):
    """Raised when inventory input cannot be trusted."""


class ManifestError(CleanupError):
    """Raised when a cleanup manifest is invalid or stale."""


class SafetyError(CleanupError):
    """Raised when an action violates a safety invariant."""


class AlreadyCleanError(SafetyError):
    """Raised when a target is already gone.

    This is not a failure: something else (a prior run, Docker itself, the
    user) already removed the exact target. Execution treats this as an
    idempotent no-op success rather than an error, per the requirement that
    repeated cleanup runs are safe.
    """
