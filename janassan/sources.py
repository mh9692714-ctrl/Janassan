"""Base class for passive data sources."""

from __future__ import annotations

from abc import ABC, abstractmethod

from janassan.config import Config
from janassan.models import SourceResult


class Source(ABC):
    """A passive data source for one root domain.

    Subclasses return hostnames and, when the source provides them, dated
    evidence. They raise :class:`SourceError` for failures and
    :class:`SourceUnavailableError` when they cannot run in this environment.
    """

    name: str = ""
    description: str = ""
    requires_key: bool = False

    def __init__(self, config: Config) -> None:
        self.config = config

    def check_available(self) -> str | None:
        """Return a reason string if the source cannot run, else None."""
        return None

    @abstractmethod
    def collect(self, domain: str) -> SourceResult:
        """Query the source for ``domain`` and return raw results."""
