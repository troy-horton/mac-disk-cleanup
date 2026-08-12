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
