"""End-to-end tests that drive the real CLI against a temporary database."""

import csv
import json
import re
from dataclasses import replace

import pytest

from janassan import cli
from janassan.enumerator import HackerTargetSource, SubfinderSource
from janassan.exceptions import SourceError
from janassan.historical import CrtShProvider, OTXPassiveDNSProvider

from conftest import FakeSource, days, evidence


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("JANASSAN_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("JANASSAN_DB", raising=False)
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("NO_COLOR", "1")


def use_sources(monkeypatch, sources):
    monkeypatch.setattr(cli, "build_sources", lambda config: dict(sources))


def run(capsys, *argv):
    code = cli.main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "Janassan 1.0.0" in capsys.readouterr().out
    code, out, _ = run(capsys)
    assert code == 2 and "scan" in out and "export" in out


def test_scan_list_export_flow(capsys, monkeypatch, tmp_path):
    crt_ev = [evidence("www.example.com", days(-300)), evidence("api.example.com", days(-30))]
    use_sources(monkeypatch, {
        "subfinder": FakeSource("subfinder", ["www.example.com", "mail.example.com", "x.example.com"]),
        "crtsh": FakeSource("crtsh", ["www.example.com", "api.example.com"], crt_ev),
    })
    code, out, err = run(capsys, "scan", "Example.com")
    assert code == 0, err
    assert "JANASSAN — SUBDOMAIN INTELLIGENCE" in out
    assert "Target: example.com" in out and "Scan Status: Completed" in out
    assert "Total Subdomains: 4" in out and "New Subdomains: 4 (initial scan)" in out
    assert "Creation Date" in out and "Unknown" in out
    assert "Traceback" not in out + err

    code, out, _ = run(capsys, "scan", "example.com", "--filter", "evidence", "--sort", "creation", "--order", "asc")
    assert code == 0
    rows = [ln for ln in out.splitlines() if re.search(r"\b(www|api|mail|x)\.example\.com", ln) and "20" in ln]
    assert [re.search(r"\b(www|api|mail|x)\.", ln).group(1) for ln in rows] == ["www", "api"]
    assert "New Subdomains: 0" in out

    code, out, _ = run(capsys, "list", "example.com", "--sort", "creation")
    lines = [ln for ln in out.splitlines() if ".example.com" in ln and "20" in ln]
    order = [re.search(r"\b(www|api|mail|x)\.", ln).group(1) for ln in lines]
    assert order[:2] == ["api", "www"] and set(order[2:]) == {"mail", "x"}  # undated rows last

    code, out, _ = run(capsys, "domains")
    assert "example.com" in out and code == 0
    code, out, _ = run(capsys, "stats", "example.com")
    assert "Successful scans" in out and "With historical evidence" in out and "crtsh" in out

    target = tmp_path / "out.csv"
    code, out, _ = run(capsys, "export", "example.com", "--format", "csv", "-o", str(target))
    assert code == 0 and "Exported 4 subdomains" in out
    rows = list(csv.DictReader(target.open()))
    assert {r["subdomain"] for r in rows} == {"www.example.com", "api.example.com", "mail.example.com", "x.example.com"}
    assert {r["creation_date"] for r in rows if r["subdomain"] == "mail.example.com"} == {"Unknown"}

    code, out, _ = run(capsys, "export", "example.com", "--format", "json", "-o", "-", "--filter", "unknown")
    data = json.loads(out)
    assert data["metadata"]["tool"] == "Janassan"
    assert sorted(s["subdomain"] for s in data["subdomains"]) == ["mail.example.com", "x.example.com"]


def test_rescan_detects_new_and_not_seen(capsys, monkeypatch):
    use_sources(monkeypatch, {"a": FakeSource("a", ["one.example.com", "two.example.com"])})
    run(capsys, "scan", "example.com")
    use_sources(monkeypatch, {"a": FakeSource("a", ["one.example.com", "three.example.com"])})
    code, out, _ = run(capsys, "scan", "example.com", "--filter", "new")
    assert code == 0
    assert "New Subdomains: 1" in out and "Not Seen In Latest Scan: 1" in out
    table = out[out.index("Subdomain"):]  # skip the per-source status lines
    assert "+ three.example.com" in table
    assert "one.example.com" not in table and "two.example.com" not in table
    code, out, _ = run(capsys, "list", "example.com", "--filter", "known")
    assert "one.example.com" in out and "two.example.com" in out and "three.example.com" not in out


def test_error_messages_and_exit_codes(capsys, monkeypatch):
    code, _, err = run(capsys, "scan", "http://example.com")
    assert code == 1 and "not a bare domain" in err
    code, _, err = run(capsys, "list", "never-scanned.com")
    assert code == 1 and "No stored data" in err and "janassan scan" in err
    code, _, err = run(capsys, "scan", "example.com", "--sources", "nope")
    assert code == 1 and "Unknown source" in err
    code, _, err = run(capsys, "stats", "never-scanned.com")
    assert code == 1
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "example.com", "--sort", "sideways"])
    assert exc.value.code == 2


def test_all_sources_failing_is_reported(capsys, monkeypatch):
    use_sources(monkeypatch, {
        "a": FakeSource("a", error=SourceError("HTTP 503")),
        "b": FakeSource("b", error=SourceError("unavailable-ish")),
    })
    code, out, err = run(capsys, "scan", "example.com")
    assert code == 1 and "nothing was recorded" in err
    assert "[fail] a" in out and "HTTP 503" in out
    code, out, _ = run(capsys, "domains")
    assert "No domains are monitored" in out


def test_partial_failure_warns(capsys, monkeypatch):
    use_sources(monkeypatch, {
        "a": FakeSource("a", ["x.example.com"]),
        "b": FakeSource("b", error=SourceError("boom")),
    })
    code, out, _ = run(capsys, "scan", "example.com")
    assert code == 0 and "Completed with warnings" in out and "failed" in out


def test_backup_command(capsys, monkeypatch, tmp_path):
    use_sources(monkeypatch, {"a": FakeSource("a", ["x.example.com"])})
    run(capsys, "scan", "example.com")
    target = tmp_path / "b.db"
    code, out, _ = run(capsys, "backup", "-o", str(target))
    assert code == 0 and target.exists() and "backed up" in out
    code, _, err = run(capsys, "backup", "-o", str(target))
    assert code == 1 and "already exists" in err


def test_options_work_before_and_after_subcommand(capsys, monkeypatch, tmp_path):
    use_sources(monkeypatch, {"a": FakeSource("a", ["x.example.com"])})
    db = tmp_path / "custom.db"
    assert run(capsys, "--db", str(db), "scan", "example.com")[0] == 0
    assert db.exists()
    code, out, _ = run(capsys, "domains", "--db", str(db), "--no-color")
    assert code == 0 and "example.com" in out


def test_pagination_flags(capsys, monkeypatch):
    names = [f"h{i:02d}.example.com" for i in range(12)]
    use_sources(monkeypatch, {"a": FakeSource("a", names)})
    run(capsys, "scan", "example.com", "--no-table")
    code, out, _ = run(capsys, "list", "example.com", "--sort", "alpha", "--page-size", "5", "--page", "3")
    assert "h10.example.com" in out and "h11.example.com" in out and "h09.example.com" not in out
    assert "page 3/3" in out


def test_verbose_mode_emits_debug_logs(capsys, monkeypatch):
    use_sources(monkeypatch, {"a": FakeSource("a", ["x.example.com"])})
    code, out, err = run(capsys, "-vv", "scan", "example.com")
    assert code == 0 and "Stored 0 new evidence records" in err
    code, out, err = run(capsys, "scan", "example.com")
    assert "Stored 0 new evidence records" not in err + out


def test_sources_command(capsys):
    code, out, _ = run(capsys, "sources")
    assert code == 0
    for name in ("subfinder", "crtsh", "otx", "hackertarget", "securitytrails"):
        assert name in out
    assert "JANASSAN_SECURITYTRAILS_KEY" in out


def test_integration_real_sources_against_local_servers(capsys, monkeypatch, server, fake_subfinder, tmp_path):
    """Real HTTP and subprocess code paths, with only the endpoints swapped for local ones."""
    server.route("/crt/", [
        {"name_value": "www.example.com\nvpn.example.com", "not_before": "2020-05-05T00:00:00",
         "entry_timestamp": "2020-05-05T01:00:00"},
    ])
    server.route("/otx/example.com/passive_dns", {"passive_dns": [
        {"hostname": "vpn.example.com", "first": "2018-01-01T00:00:00"},
        {"hostname": "old.example.com", "first": "2016-01-01T00:00:00"},
    ]})
    server.route("/ht/", "www.example.com,1.1.1.1\nblog.example.com,2.2.2.2\n")
    sub = fake_subfinder('{"host":"www.example.com"}\n{"host":"git.example.com"}\n')

    def build(config):
        config = replace(config, subfinder_path=sub)
        return {
            "subfinder": SubfinderSource(config),
            "crtsh": CrtShProvider(config, base_url=server.url + "/crt/"),
            "otx": OTXPassiveDNSProvider(config, base_url=server.url + "/otx"),
            "hackertarget": HackerTargetSource(config, base_url=server.url + "/ht/"),
        }

    monkeypatch.setattr(cli, "build_sources", build)
    code, out, err = run(capsys, "scan", "example.com", "--sort", "creation", "--order", "asc")
    assert code == 0, err
    assert "Total Subdomains: 5" in out
    body = [ln for ln in out.splitlines() if re.search(r"^\s*\+? ?\w+\.example\.com", ln)]
    order = [re.search(r"(\w+)\.example\.com", ln).group(1) for ln in body]
    assert order[:3] == ["old", "vpn", "www"] and set(order[3:]) == {"git", "blog"}
    old_line = next(ln for ln in body if "old.example" in ln)
    assert "2016-01-01 00:00" in old_line and "otx" in old_line and "Low" in old_line
    www_line = next(ln for ln in body if "www.example" in ln)
    assert "2020-05-05 01:00" not in www_line and "2020-05-05 00:00" in www_line and "Medium" in www_line
