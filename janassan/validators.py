"""Domain validation and hostname normalisation."""

from __future__ import annotations

import re

from janassan.exceptions import InvalidDomainError

_ROOT_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_MAX_NAME_LENGTH = 253


def validate_root_domain(raw: str) -> str:
    """Validate and normalise a root domain such as ``example.com``.

    The result is lower case, without a trailing dot, in IDNA (ASCII) form.
    Labels cannot start with a hyphen, so the value is also safe to pass as a
    command-line argument value.

    Raises:
        InvalidDomainError: if the value is not a plain registrable-style domain.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise InvalidDomainError("The domain must not be empty.")
    text = raw.strip().lower().rstrip(".")
    if any(token in text for token in ("://", "/", "@", ":", " ", "*")):
        raise InvalidDomainError(
            f"'{raw}' is not a bare domain name. Use the form example.com."
        )
    try:
        ascii_name = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomainError(f"'{raw}' is not a valid domain name.") from exc
    if len(ascii_name) > _MAX_NAME_LENGTH:
        raise InvalidDomainError("The domain name is too long.")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise InvalidDomainError(
            f"'{raw}' has no top-level domain. Use the form example.com."
        )
    if not all(_ROOT_LABEL.match(label) for label in labels):
        raise InvalidDomainError(f"'{raw}' is not a valid domain name.")
    if labels[-1].isdigit():
        raise InvalidDomainError("IP addresses are not supported; supply a domain name.")
    return ascii_name


def normalize_hostname(raw: object) -> str | None:
    """Normalise a hostname reported by a source, or return None if unusable.

    Wildcard entries (``*.example.com``) are rejected because they do not name a
    concrete host.
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower().rstrip(".")
    if not text or len(text) > _MAX_NAME_LENGTH or text.startswith("*"):
        return None
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = text.split(".")
    if not all(_HOST_LABEL.match(label) for label in labels):
        return None
    return text


def belongs_to_domain(hostname: str, root_domain: str) -> bool:
    """True if ``hostname`` is a proper subdomain of ``root_domain``."""
    return hostname.endswith("." + root_domain)


def clean_hostname(raw: object, root_domain: str) -> str | None:
    """Normalise ``raw`` and return it only if it is in scope for ``root_domain``."""
    hostname = normalize_hostname(raw)
    if hostname is None or not belongs_to_domain(hostname, root_domain):
        return None
    return hostname
