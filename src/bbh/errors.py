"""Exception hierarchy. Every failure of a safety check is an exception, never a silent pass."""

from __future__ import annotations


class BbhError(Exception):
    """Base class for all harness errors."""


class ConfigError(BbhError):
    """Program/model configuration is missing, invalid, or still contains placeholders."""


class UrlError(BbhError):
    """A URL could not be safely normalized."""


class OutOfScopeError(BbhError):
    """A URL is not permitted by the program scope."""

    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"out of scope: {url!r} ({reason})")
        self.url = url
        self.reason = reason


class RequestRejectedError(BbhError):
    """A request violates configured testing limits (method, headers, ...)."""


class BudgetExceededError(BbhError):
    """The configured max_requests budget is exhausted."""


class StateError(BbhError):
    """Invalid operation on the research state (bad status, missing record, ...)."""


class ModelError(BbhError):
    """Model routing configuration problem."""


class ModelUnavailableError(ModelError):
    """The model selected for a task is not available; no substitution is made."""
