import sqlite3
from datetime import timedelta

import pytest

from janassan.database import Database
from janassan.exceptions import DatabaseError
from janassan.models import SCAN_COMPLETED
from janassan.timeutil import from_iso

from conftest import T0


def _scan(db, domain_id, when):
    return db.create_scan(domain_id, when, when, SCAN_COMPLETED)


def test_first_seen_is_preserved_and_last_seen_updated(db):
    with db.transaction():
        did = db.get_or_create_domain("example.com", T0)
        s1 = _scan(db, did, T0)
        assert db.record_observation(did, s1, "a.example.com", ["crtsh"], T0) is True
        s2 = _scan(db, did, T0 + timedelta(days=3))
        assert db.record_observation(did, s2, "a.example.com", ["subfinder"], T0 + timedelta(days=3)) is False
    row = db.fetch_subdomains(did)[0]
    assert from_iso(row["first_seen"]) == T0
    assert from_iso(row["last_seen"]) == T0 + timedelta(days=3)
    assert row["first_scan_id"] == s1 and row["last_scan_id"] == s2
    assert len(db.fetch_subdomains(did)) == 1
    assert sorted(r["source"] for r in db.fetch_sources(did)) == ["crtsh", "subfinder"]


def test_last_seen_never_moves_backwards(db):
    with db.transaction():
        did = db.get_or_create_domain("example.com", T0)
        s = _scan(db, did, T0)
        db.record_observation(did, s, "a.example.com", ["x"], T0 + timedelta(days=5))
        db.record_observation(did, s, "a.example.com", ["x"], T0)
    assert from_iso(db.fetch_subdomains(did)[0]["last_seen"]) == T0 + timedelta(days=5)


def test_domains_are_unique_and_separate(db):
    with db.transaction():
        a = db.get_or_create_domain("example.com", T0)
        assert db.get_or_create_domain("example.com", T0 + timedelta(days=1)) == a
        b = db.get_or_create_domain("example.org", T0)
        sa, sb = _scan(db, a, T0), _scan(db, b, T0)
        db.record_observation(a, sa, "www.example.com", ["x"], T0)
        db.record_observation(b, sb, "www.example.org", ["x"], T0)
    assert [r["root_domain"] for r in db.list_domains()] == ["example.com", "example.org"]
    assert len(db.fetch_subdomains(a)) == 1 and len(db.fetch_subdomains(b)) == 1


def test_evidence_deduplicated_and_all_sources_kept(db):
    with db.transaction():
        did = db.get_or_create_domain("example.com", T0)
        s = _scan(db, did, T0)
        db.record_observation(did, s, "a.example.com", ["x"], T0)
        sid = db.find_subdomain_id(did, "a.example.com")
        assert db.add_evidence(sid, T0, "crtsh", "ct_log_entry_timestamp", "Medium", T0)
        assert not db.add_evidence(sid, T0, "crtsh", "ct_log_entry_timestamp", "Medium", T0)
        assert db.add_evidence(sid, T0 - timedelta(days=9), "otx", "passive_dns_first_seen", "Low", T0)
    assert len(db.fetch_evidence(did)) == 2


def test_mark_not_seen(db):
    with db.transaction():
        did = db.get_or_create_domain("example.com", T0)
        s1 = _scan(db, did, T0)
        db.record_observation(did, s1, "a.example.com", ["x"], T0)
        db.record_observation(did, s1, "b.example.com", ["x"], T0)
        s2 = _scan(db, did, T0 + timedelta(days=1))
        db.record_observation(did, s2, "a.example.com", ["x"], T0 + timedelta(days=1))
        assert db.mark_not_seen(did, s2) == 1
    status = {r["name"]: r["status"] for r in db.fetch_subdomains(did)}
    assert status == {"a.example.com": "active", "b.example.com": "not_seen"}


def test_transaction_rolls_back_on_error(db):
    with pytest.raises(RuntimeError):
        with db.transaction():
            db.get_or_create_domain("example.com", T0)
            raise RuntimeError("boom")
    assert db.get_domain("example.com") is None


def test_constraint_violation_becomes_database_error(db):
    with pytest.raises(DatabaseError):
        with db.transaction():
            did = db.get_or_create_domain("example.com", T0)
            s = _scan(db, did, T0)
            db.record_observation(did, s, "a.example.com", ["x"], T0)
            sid = db.find_subdomain_id(did, "a.example.com")
            db.add_evidence(sid, T0, "crtsh", "t", "Bogus", T0)  # violates CHECK
    assert db.get_domain("example.com") is None


def test_sql_injection_is_inert(db):
    nasty = "x'; DROP TABLE domains; --.example.com"
    with db.transaction():
        did = db.get_or_create_domain("example.com", T0)
        s = _scan(db, did, T0)
        db.record_observation(did, s, nasty, ["x"], T0)
    assert db.fetch_subdomains(did)[0]["name"] == nasty
    assert db.get_domain("example.com") is not None


def test_persistence_across_connections(tmp_path):
    path = tmp_path / "persist.db"
    with Database(path) as first:
        with first.transaction():
            did = first.get_or_create_domain("example.com", T0)
            s = _scan(first, did, T0)
            first.record_observation(did, s, "a.example.com", ["x"], T0)
    with Database(path) as second:
        row = second.get_domain("example.com")
        assert row is not None
        assert [r["name"] for r in second.fetch_subdomains(row["id"])] == ["a.example.com"]


def test_backup_is_consistent_and_refuses_overwrite(tmp_path):
    with Database(tmp_path / "src.db") as database:
        with database.transaction():
            did = database.get_or_create_domain("example.com", T0)
            s = _scan(database, did, T0)
            database.record_observation(did, s, "a.example.com", ["x"], T0)
        target = database.backup(tmp_path / "bk" / "copy.db")
        with pytest.raises(DatabaseError):
            database.backup(target)
    copy = sqlite3.connect(target)
    assert copy.execute("SELECT COUNT(*) FROM subdomains").fetchone()[0] == 1
    assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    copy.close()


def test_newer_schema_rejected(tmp_path):
    path = tmp_path / "future.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    with pytest.raises(DatabaseError):
        Database(path)


def test_unopenable_path(tmp_path):
    with pytest.raises(DatabaseError):
        Database(tmp_path / "missing-dir" / "x.db")
