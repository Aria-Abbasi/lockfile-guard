"""SQLite-backed scan history.

The history database is optional: `scan --save-history` records a scan and
`history` lists previous runs. The schema is versioned with
`PRAGMA user_version` and migrated forward in place, so an older database
keeps working after an upgrade.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .errors import LockfileGuardError

if TYPE_CHECKING:
    from .scan import ScanReport

LOGGER = logging.getLogger("lockfile_guard.store")

SCHEMA_VERSION = 2

_SCHEMA_V1 = (
    """
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        started_at TEXT NOT NULL,
        tool_version TEXT NOT NULL,
        fail_on TEXT NOT NULL,
        lockfiles TEXT NOT NULL,
        packages INTEGER NOT NULL,
        findings INTEGER NOT NULL,
        critical INTEGER NOT NULL DEFAULT 0,
        high INTEGER NOT NULL DEFAULT 0,
        moderate INTEGER NOT NULL DEFAULT 0,
        low INTEGER NOT NULL DEFAULT 0,
        unknown INTEGER NOT NULL DEFAULT 0,
        degraded INTEGER NOT NULL DEFAULT 0,
        exit_code INTEGER NOT NULL DEFAULT 0,
        cache_hits INTEGER NOT NULL DEFAULT 0,
        cache_misses INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        package TEXT NOT NULL,
        version TEXT NOT NULL,
        message TEXT NOT NULL,
        details TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)",
    "CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at)",
)

_MIGRATIONS: dict[int, tuple[str, ...]] = {
    2: (
        "ALTER TABLE scans ADD COLUMN degraded_reason TEXT",
        "CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings(rule_id)",
    ),
}


class StoreError(LockfileGuardError):
    """The history database cannot be opened or written."""

    kind = "store_error"


class ScanStore:
    """Read and write scan history in a single SQLite file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StoreError(
                f"cannot create history directory: {self.path.parent}",
                context={"path": str(self.path.parent), "reason": str(exc)},
            ) from exc
        try:
            self._connection = sqlite3.connect(str(self.path), timeout=10.0)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA foreign_keys = ON")
        except sqlite3.Error as exc:
            raise StoreError(
                f"cannot open history database: {self.path}",
                context={"path": str(self.path), "reason": str(exc)},
            ) from exc
        self._migrate()

    def __enter__(self) -> "ScanStore":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        try:
            self._connection.close()
        except sqlite3.Error:
            LOGGER.exception("failed to close history database %s", self.path)

    @property
    def schema_version(self) -> int:
        row = self._connection.execute("PRAGMA user_version").fetchone()
        return int(row[0])

    def _migrate(self) -> None:
        try:
            version = self.schema_version
            if version > SCHEMA_VERSION:
                raise StoreError(
                    f"history database schema {version} is newer than this build ({SCHEMA_VERSION})",
                    hint="upgrade lockfile-guard or point --db at a fresh file",
                    context={"path": str(self.path)},
                )
            if version == 0:
                for statement in _SCHEMA_V1:
                    self._connection.execute(statement)
                self._connection.execute("PRAGMA user_version = 1")
                version = 1
            while version < SCHEMA_VERSION:
                target = version + 1
                for statement in _MIGRATIONS.get(target, ()):
                    self._apply(statement)
                self._connection.execute(f"PRAGMA user_version = {target}")
                version = target
            self._connection.commit()
        except sqlite3.Error as exc:
            raise StoreError(
                f"cannot migrate history database: {self.path}",
                context={"path": str(self.path), "reason": str(exc)},
            ) from exc

    def _apply(self, statement: str) -> None:
        if statement.startswith("ALTER TABLE scans ADD COLUMN degraded_reason"):
            columns = {
                row["name"]
                for row in self._connection.execute("PRAGMA table_info(scans)").fetchall()
            }
            if "degraded_reason" in columns:
                return
        self._connection.execute(statement)

    def record(self, report: "ScanReport") -> int:
        """Persist one scan and its findings in a single transaction."""

        counts = report.counts()
        osv = report.osv
        degraded_reason = "; ".join(report.degraded_errors) if report.degraded_errors else None
        try:
            with self._connection:
                cursor = self._connection.execute(
                    """
                    INSERT INTO scans (
                        started_at, tool_version, fail_on, lockfiles, packages, findings,
                        critical, high, moderate, low, unknown, degraded, degraded_reason,
                        exit_code, cache_hits, cache_misses
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.generated_at.isoformat(),
                        report.tool_version,
                        report.fail_on,
                        json.dumps([str(lockfile.path) for lockfile in report.lockfiles]),
                        len(report.packages),
                        len(report.findings),
                        counts["critical"],
                        counts["high"],
                        counts["moderate"],
                        counts["low"],
                        counts["unknown"],
                        int(report.degraded),
                        degraded_reason,
                        report.exit_code(),
                        osv.cache_hits if osv is not None else 0,
                        osv.cache_misses if osv is not None else 0,
                    ),
                )
                scan_id = int(cursor.lastrowid)
                self._connection.executemany(
                    """
                    INSERT INTO findings (
                        scan_id, kind, rule_id, severity, ecosystem, package, version,
                        message, details
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            scan_id,
                            finding.kind.value,
                            finding.rule_id,
                            finding.severity.value,
                            finding.package.ecosystem.slug,
                            finding.package.name,
                            finding.package.version,
                            finding.message,
                            json.dumps(finding.details, sort_keys=True, default=str),
                        )
                        for finding in report.findings
                    ],
                )
        except sqlite3.Error as exc:
            raise StoreError(
                f"cannot record scan in {self.path}",
                context={"path": str(self.path), "reason": str(exc)},
            ) from exc
        LOGGER.info("recorded scan %s with %s findings", scan_id, len(report.findings))
        return scan_id

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return the most recent scans, newest first."""

        if limit < 1:
            raise ValueError("limit must be at least 1")
        rows = self._connection.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def get(self, scan_id: int) -> dict[str, Any] | None:
        """Return one scan with its findings, or `None`."""

        row = self._connection.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
        if row is None:
            return None
        payload = _row_to_dict(row)
        payload["findings"] = self.findings_for(scan_id)
        return payload

    def count(self) -> int:
        row = self._connection.execute("SELECT COUNT(*) FROM scans").fetchone()
        return int(row[0])

    def purge(self, keep: int = 100) -> int:
        """Delete all but the `keep` newest scans, returning rows removed."""

        if keep < 0:
            raise ValueError("keep must be non-negative")
        with self._connection:
            cursor = self._connection.execute(
                "DELETE FROM scans WHERE id NOT IN "
                "(SELECT id FROM scans ORDER BY id DESC LIMIT ?)",
                (keep,),
            )
        return int(cursor.rowcount)


    def findings_for(self, scan_id: int) -> list[dict[str, Any]]:
        """Return the stored findings for one scan."""

        rows = self._connection.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
        ).fetchall()
        return [
            {
                **{key: row[key] for key in row.keys() if key != "details"},
                "details": json.loads(row["details"]),
            }
            for row in rows
        ]


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    payload = {key: row[key] for key in row.keys()}
    try:
        payload["lockfiles"] = json.loads(payload["lockfiles"])
    except (TypeError, json.JSONDecodeError):
        payload["lockfiles"] = []
    payload["degraded"] = bool(payload.get("degraded", 0))
    return payload
