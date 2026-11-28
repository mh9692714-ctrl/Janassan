"""Exception hierarchy for Janassan."""

from __future__ import annotations


class JanassanError(Exception):
    """Base class for all expected, user-reportable errors."""


class ConfigError(JanassanError):
    """Invalid or unusable configuration."""


class InvalidDomainError(JanassanError):
    """The supplied domain name is not acceptable."""


class DatabaseError(JanassanError):
    """A database operation failed."""


class DomainNotFoundError(JanassanError):
    """The requested root domain has no stored data."""


class SourceError(JanassanError):
    """A data source failed (network error, bad response, non-zero exit)."""


class SourceUnavailableError(SourceError):
    """A data source cannot run here (missing binary, missing API key)."""


class ExportError(JanassanError):
    """Writing an export file failed."""
