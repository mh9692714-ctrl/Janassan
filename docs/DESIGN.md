# Janassan design notes

## 1. Architecture

```
cli.py ──► tracker.py ──► enumerator.py ──► sources (subfinder, hackertarget,
   │          │   │                          securitytrails, historical.*)
   │          │   └────► database.py (SQLite)
   │          └────────► historical.py (earliest-evidence calculation)
   ├──► sorting.py   filters and ordering of SubdomainRecord lists
   ├──► display.py   Rich terminal output (the only module that prints tables)
   └──► exporter.py  CSV / JSON
```

| Module | Responsibility |
| --- | --- |
| `config.py` | Paths, timeouts and API credentials, read from environment variables |
| `validators.py` | Root-domain validation, hostname normalisation, scope check |
| `sources.py` | `Source` base class shared by every data source |
| `http_client.py` | Standard-library HTTP GET with retries, size cap and error mapping |
| `enumerator.py` | Source registry, subprocess/HTTP sources, concurrent execution |
| `historical.py` | Providers that return dated evidence (crt.sh, AlienVault OTX); earliest-evidence logic |
| `database.py` | Schema, transactions, parameterised queries, backup |
| `tracker.py` | Scan orchestration, first/last seen bookkeeping, record assembly, statistics |
| `sorting.py` | Sort keys and filters; missing dates always sort last |
| `display.py` | Rich banner, progress, tables, pagination, messages |
| `exporter.py` | CSV and JSON export with metadata |
| `cli.py` | argparse command line (`janassan`) |

Network access is made only by the sources. Nothing ever contacts a discovered host:
there is no DNS resolution, port scan, HTTP probe or brute force.

## 2. Evidence model

Three different timestamps are kept apart, in different tables and under different names.

| Concept | Meaning | Stored in |
| --- | --- | --- |
| Creation Date | Earliest dated *evidence* that the name existed, taken from third-party data | `historical_evidence` (many rows per subdomain) |
| Discovery Date | UTC time Janassan first recorded the name | `subdomains.first_seen` (never updated) |
| Last Seen | UTC time Janassan last found the name | `subdomains.last_seen` |

"Creation Date" is always the minimum `evidence_date` over the stored evidence rows. It is
never described as the DNS creation date. Each row keeps its own source, evidence type,
confidence and retrieval timestamp, so disagreeing sources are preserved side by side.

Evidence types and confidence levels:

| Evidence type | Source | Confidence | Reason |
| --- | --- | --- | --- |
| `ct_log_entry_timestamp` | crt.sh | Medium | A certificate naming the host was logged by this time; log timestamps cannot be backdated by the requester |
| `ct_certificate_not_before` | crt.sh | Medium | The CA's validity start for a certificate naming the host. Issuance is not DNS creation |
| `passive_dns_first_seen` | AlienVault OTX | Low | When a passive-DNS sensor first saw the name; the name may be much older |

`High` is reserved for a source that explicitly reports a registration/creation date for the
hostname itself. No such free source exists for arbitrary subdomains, so none is implemented
and no record is currently labelled High.

A host seen by Subfinder or HackerTarget only has no dated evidence and shows `Unknown`.
Dates earlier than 1985 or later than one day in the future are rejected as implausible.

## 3. Database schema (SQLite)

```
domains(id, root_domain UNIQUE, date_added)
scans(id, domain_id → domains, started_at, finished_at, status, total_found, new_found, sources_summary)
subdomains(id, domain_id → domains, name, first_seen, last_seen, status,
           first_scan_id → scans, last_scan_id → scans,
           UNIQUE(domain_id, name), CHECK(last_seen >= first_seen))
discovery_sources(subdomain_id → subdomains, source, first_seen, last_seen, PRIMARY KEY(subdomain_id, source))
historical_evidence(id, subdomain_id → subdomains, evidence_date, source, evidence_type,
                    confidence, retrieved_at,
                    UNIQUE(subdomain_id, source, evidence_type, evidence_date))
```

* Timestamps are ISO 8601 UTC text (`2026-11-27T11:14:00Z`), which sorts correctly as text.
* `status` is `active` (found in the latest scan) or `not_seen`.
* "New" means `first_scan_id` equals the latest successful scan.
* Each scan is written in one transaction. `PRAGMA foreign_keys=ON`, WAL journal.
* A scan where any source *failed* does not mark absent hosts as `not_seen`, because the
  missing hosts may simply belong to the failed source. Skipped (unavailable) sources do not
  block this.
* `PRAGMA user_version` holds the schema version.
* Backups use SQLite's online backup API.

## 4. External dependencies and what they actually provide

| Dependency | Needs | Provides | Dated? |
| --- | --- | --- | --- |
| ProjectDiscovery Subfinder (binary) | Installed separately; optional provider keys in its own config | Aggregated passive hostnames | No |
| crt.sh | None | CT certificate hostnames with log and validity dates | Yes |
| AlienVault OTX passive DNS | None (optional `JANASSAN_OTX_KEY` raises rate limits) | Hostnames with first/last seen | Yes |
| HackerTarget hostsearch | None (free tier is rate limited) | Hostnames | No |
| SecurityTrails | `JANASSAN_SECURITYTRAILS_KEY` (paid/limited free) | Hostnames | No (the API's historical DNS endpoints need a higher plan and are not used) |
| Rich (Python) | `pip install rich` | Terminal rendering | n/a |

Everything else uses the Python standard library.
