import pytest

from janassan.exceptions import InvalidDomainError
from janassan.validators import (
    belongs_to_domain,
    clean_hostname,
    normalize_hostname,
    validate_root_domain,
)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("example.com", "example.com"),
        ("  Example.COM. ", "example.com"),
        ("sub.example.co.uk", "sub.example.co.uk"),
        ("bücher.de", "xn--bcher-kva.de"),
    ],
)
def test_valid_root_domains(raw, expected):
    assert validate_root_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "localhost", "http://example.com", "example.com/path", "a@b.com",
     "-d.example.com", "exa mple.com", "*.example.com", "example..com", "10.0.0.1",
     "example.com:8080", "-flag.com", "a" * 64 + ".com"],
)
def test_invalid_root_domains(raw):
    with pytest.raises(InvalidDomainError):
        validate_root_domain(raw)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("WWW.Example.com.", "www.example.com"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("*.example.com", None),
        ("user@example.com", None),
        ("bad host.example.com", None),
        ("-bad.example.com", None),
        ("", None),
        (None, None),
        (42, None),
    ],
)
def test_normalize_hostname(raw, expected):
    assert normalize_hostname(raw) == expected


def test_scope_check():
    assert belongs_to_domain("a.example.com", "example.com")
    assert not belongs_to_domain("example.com", "example.com")
    assert not belongs_to_domain("badexample.com", "example.com")
    assert not belongs_to_domain("a.example.com.evil.org", "example.com")
    assert clean_hostname("A.Example.com", "example.com") == "a.example.com"
    assert clean_hostname("a.other.com", "example.com") is None
