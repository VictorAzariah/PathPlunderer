"""Custom exceptions for PathPlunderer."""

from __future__ import annotations


class PathPlundererError(Exception):
    """Base exception for all PathPlunderer errors."""


class ConfigError(PathPlundererError, ValueError):
    """Invalid or conflicting configuration or CLI parameters."""


class DependencyError(PathPlundererError, RuntimeError):
    """Raised when a required runtime dependency is missing for an active action."""


class TargetConnectionError(PathPlundererError):
    """Raised when the target cannot be reached during prechecks."""


class ScanAbortedError(PathPlundererError):
    """Raised when a scan is interrupted or aborted gracefully."""
