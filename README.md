# lockfile-guard

**Static supply-chain triage for the lockfiles you already ship.** One command reads
`package-lock.json`, `poetry.lock`, or `uv.lock`, queries OSV for known vulnerabilities,
detects typosquatted dependency names, and enforces a license policy — then exits non-zero
so CI can block the merge.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

## Problem

Dependency review usually happens at the wrong layer. `npm audit` and `pip-audit` are
ecosystem-specific, license checks live in a separate tool, and typosquat detection is
often a manual code-review ritual. A polyglot repository ends up with three scanners,
three output formats, and three failure modes.

`lockfile-guard` treats the lockfile as the single source of truth:

- **Deterministic** — the same lockfile produces the same ordered findings and SARIF
  regardless of traversal order, so diffs are reviewable and cacheable. (JSON embeds a
  `generated_at` timestamp, so whole-file bytes differ between runs.)
- **Offline-first** — OSV responses are cached on disk with a TTL; `--offline` never
  touches the network and degrades explicitly instead of silently passing.
- **Policy as code** — a committed `.lockfile-guard.toml` defines allow/deny/warn license
  sets, per-package exceptions with mandatory reasons, and ignored rule IDs.
- **CI-native** — exit codes, SARIF 2.1.0 upload, and a JSON schema designed for bots.

## Architecture

```mermaid
flowchart LR
    A[package-lock.json] --> P[Parser registry]
    B[poetry.lock] --> P
    C[uv.lock] --> P
    P --> N[Normalised Package model]
    N --> T[Typosquat scanner]
    N --> L[License policy engine]
    N --> O[OSV batch client]
    T --> G[Consensus / dedup]
    L --> G
    O --> G
    G --> F[Findings]
    F --> R1[Rich table]
    F --> R2[JSON]
    F --> R3[SARIF 2.1.0]
    F --> H[(SQLite history)]
    K[(Disk cache)] <--> O
    CFG[.lockfile-guard.toml] --> T
    CFG --> L
    CFG --> G
```

### Parsing and normalisation

Each parser walks the native lockfile and emits `Package` records with a stable identity:

```
key = "<ecosystem>:<normalised-name>@<version>"
```

- **npm** — supports `lockfileVersion` 2 and 3 (including the legacy `dependencies` tree
  inside v2). Scoped names keep their `@scope/` prefix; `integrity` is preserved. v1 and
  unknown versions are rejected with an actionable error rather than a partial scan.
- **Poetry** — reads `[[package]]` tables, dependency groups, extras, and the
  adjacent `pyproject.toml` to classify direct dependencies.
- **uv** — reads `[[package]]` plus `version = 1` metadata; newer lockfile versions are
  rejected explicitly.

Names are normalised with PEP 503 (PyPI) and npm's case rules before comparison, so
`Django` and `django` cannot hide from the policy engine.

### Typosquat detection

The detector compares every dependency against a committed corpus of the 1,000+ most
deployed names per ecosystem (provenance is recorded in each corpus header):

1. **Damerau-Levenshtein** distance, capped at 2 edits, catches transpositions such as
   `reqeusts` → `requests` and `lodahs` → `lodash`.
2. **Delimiter skeletons** collapse `-`, `_`, and `.` so `python_dateutils` is compared
   with `python-dateutil`.
3. **Homoglyph skeletons** fold visually confusable characters and digraphs before the
   final comparison.

Matches are scored by similarity and technique; exact corpus names are never flagged.
A candidate is reported when `distance <= 2`, `len(name) >= 4`, and
`similarity = 1 - distance / max(len(name), len(target))` is at least `min_similarity`
(default `0.8`). At most two corpus matches are reported per package.

### Vulnerability lookup

```
POST https://api.osv.dev/v1/querybatch
{"queries": [{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.20"}]}
```

Packages are de-duplicated by `key`, sorted, and chunked (default 250 queries). Responses
are cached per package as JSON files named by SHA-256 of the key. 429/5xx/transport
failures retry with exponential backoff and jitter. CVSS v3 and v2 vectors are parsed
locally; `--min-severity` drops lower advisories before they become findings. If the
network is unavailable, the report is marked `degraded` and exits `4` instead of
pretending the scan succeeded.

### License policy

The policy engine resolves SPDX expressions (`OR`, `AND`, `WITH`), compares the result
against the `allow` / `deny` / `warn` sets, and applies per-package exceptions:

```toml
[license]
allow = ["MIT", "Apache-2.0", "BSD-3-Clause"]
deny = ["AGPL-3.0-only", "SSPL-1.0"]
warn = ["MPL-2.0"]
unknown = "flag"          # allow | flag | deny

[[license.exceptions]]
package = "legacy-parser"
reason = "Legal approved on 2023-08-01; replacement tracked in ENG-412"
```

A missing license is `unknown` and follows the configured policy. Exceptions without a
reason are rejected at config load time, so waivers stay reviewable.

## Quickstart

```bash
git clone https://github.com/Aria-Abbasi/lockfile-guard.git
cd lockfile-guard

make install                 # creates .venv and installs .[dev]
make test                    # 81 collected tests (70 functions plus parametrisation), no network required
make lint

# Scan the bundled example without touching the network
.venv/bin/lockfile-guard scan \
  --lockfile examples/npm-app/package-lock.json \
  --no-vulns --no-license --format table

# Full scan (network + cache)
.venv/bin/lockfile-guard scan --lockfile examples/poetry-app/poetry.lock --format json

# Generate a policy file, then edit it
.venv/bin/lockfile-guard init
```

`make test` and `make lint` use `$(PYTHON)`; point it at the virtualenv if it is not on
`PATH`:

```bash
make test PYTHON=.venv/bin/python
```

## CLI reference

```
lockfile-guard scan [OPTIONS]
  -l, --lockfile PATH      repeatable; defaults to discovery in the working directory
  -f, --format TEXT        table | json | sarif
  -o, --output PATH        write the report to a file
      --fail-on TEXT       none | unknown | low | moderate | high | critical
      --min-severity TEXT  drop advisories below this severity
  -c, --config PATH        policy file (default ./.lockfile-guard.toml)
      --licenses PATH      JSON license inventory merged into the policy input
      --no-vulns           skip OSV
      --no-typosquat       skip typosquat detection
      --no-license         skip license policy
      --offline            cache-only; never touch the network
      --cache-dir PATH     override the OSV cache directory
      --cache-ttl FLOAT    cache lifetime in seconds
      --no-cache           disable the disk cache
      --save-history       record the scan in SQLite
      --quiet              suppress human-readable output

lockfile-guard init [--path PATH] [--force] [--print]
lockfile-guard corpus [--ecosystem pypi|npm] [--format table|json] [--sample N]
lockfile-guard history [--db PATH] [--limit N] [--scan-id N] [--format table|json]
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Usage error, or a lockfile that is unsupported/malformed |
| `3` | Invalid policy file or environment configuration |
| `4` | Scan degraded (network unavailable, no cache, partial OSV results) |

## Environment variables

Every variable is read by `lockfile_guard.settings.Settings.from_env`; the policy file is
separate and only owns scanning policy.

| Variable | Default | Description |
| --- | --- | --- |
| `LOCKFILE_GUARD_CONFIG` | `./.lockfile-guard.toml` | Policy file path |
| `LOCKFILE_GUARD_CACHE_DIR` | `~/.cache/lockfile-guard/osv` | OSV response cache directory (the `.env.example` value is a repo-local dev override) |
| `LOCKFILE_GUARD_CACHE_TTL` | `86400` | Cache lifetime in seconds |
| `LOCKFILE_GUARD_CACHE_ENABLED` | `true` | Enable the disk cache |
| `LOCKFILE_GUARD_OSV_URL` | `https://api.osv.dev/v1/querybatch` | OSV batch endpoint |
| `LOCKFILE_GUARD_CHUNK_SIZE` | `250` | Queries per HTTP request (1–1000) |
| `LOCKFILE_GUARD_MAX_RETRIES` | `4` | Retries per chunk (0–20) |
| `LOCKFILE_GUARD_TIMEOUT` | `20` | Per-request timeout in seconds |
| `LOCKFILE_GUARD_FAIL_ON` | `high` | Exit-code severity threshold |
| `LOCKFILE_GUARD_FORMAT` | `table` | Default output format |
| `LOCKFILE_GUARD_HISTORY_DB` | `~/.local/share/lockfile-guard/history.db` | SQLite history database |
| `LOCKFILE_GUARD_LOG_LEVEL` | `WARNING` | `DEBUG`/`INFO`/`WARNING`/`ERROR` |
| `LOCKFILE_GUARD_OFFLINE` | `false` | Force cache-only operation |
| `NO_COLOR` | unset | Disable ANSI colour in tables |

## Security and performance trade-offs

- **Network is opt-in by failure mode.** A network error never turns into a green build:
  the report is flagged `degraded` and exits `4`. `--offline` makes that explicit.
- **Cache poisoning surface.** Cache entries are keyed by package identity and written
  atomically (temp file + `os.replace`); they contain only public OSV data, never
  credentials. The cache directory is user-owned and not shared across trust boundaries.
- **No code execution.** Parsers read JSON/TOML and never import or execute dependency
  code. Archive extraction is not part of the scan.
- **Corpus staleness.** Typosquat detection is bounded by a curated corpus; a brand-new
  package cannot be flagged as a lookalike until the corpus is refreshed. The corpus is
  versioned in-repo, so review and updates are auditable.
- **Cost of determinism.** Packages are sorted and de-duplicated before querying, which
  costs O(n log n) but keeps JSON/SARIF stable and maximises OSV chunk reuse.
- **Rate limits.** Chunking plus bounded retries keeps request volume predictable; a
  5,000-package monorepo issues ~20 batch requests, not 5,000.
- **License inference is not legal advice.** SPDX resolution is deliberately conservative;
  unknown licenses are flagged rather than guessed. Exceptions require a written reason.

## Development

```bash
make install
make test          # pytest: unit + integration, no network
make lint          # ruff
make run           # scans examples/npm-app without vulnerability lookups
```

Test layout:

```
tests/
├── test_parsers.py        # npm v2/v3, legacy v2, Poetry, uv, malformed inputs
├── test_typosquat.py      # edit distance, skeletons, corpus, findings
├── test_license_policy.py # allow/deny/warn/unknown, exceptions, SPDX expressions
├── test_osv_client.py     # chunking, retries, cache hits, offline degradation
├── test_sarif.py          # SARIF 2.1.0 structure and determinism
├── test_cli.py            # formats, exit codes, init, corpus, offline
└── test_config.py         # policy parsing and validation
```

## Repository layout

```
lockfile_guard/
├── parsers/        # npm, Poetry, uv; format detection and normalisation
├── scanners/       # OSV client, typosquat, license policy, SPDX, CVSS
├── report/         # rich tables, JSON, SARIF 2.1.0
├── data/           # committed typosquat corpora with provenance headers
├── cli.py          # Typer entry points
├── scan.py         # orchestration and exit-code policy
├── cache.py        # atomic TTL disk cache
├── store.py        # SQLite scan history
├── settings.py     # environment precedence
├── config.py       # .lockfile-guard.toml schema and validation
├── models.py       # Package, Finding, Ecosystem, Severity
├── errors.py       # typed errors and their exit codes
└── logging_config.py  # structured stderr logging
scripts/
└── build_corpus.py # regenerates the committed corpora
examples/
├── npm-app/        # package-lock.json v3 fixture project
├── poetry-app/     # poetry.lock fixture project
└── uv-app/         # uv.lock fixture project
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2024 Aria Abbasi.
