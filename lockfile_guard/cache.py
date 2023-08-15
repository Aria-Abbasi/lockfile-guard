"""On-disk response cache with atomic writes and TTL expiry.

Cache entries are JSON documents keyed by `sha256(ecosystem:name@version)` and
sharded by the first two hex characters. Writes go to a temporary file in the
same directory and are moved into place with `os.replace`, so a crash can never
leave a half-written entry that a later run would trust.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from .errors import LockfileGuardError

LOGGER = logging.getLogger("lockfile_guard.cache")


class CacheError(LockfileGuardError):
    """The cache directory cannot be created or used."""

    kind = "cache_error"


@dataclass(frozen=True, slots=True)
class CacheEntry:
    """A decoded cache document."""

    key: str
    fetched_at: float
    vulnerabilities: list[dict[str, Any]]

    @property
    def age_seconds(self) -> float:
        return max(0.0, time.time() - self.fetched_at)


@dataclass(slots=True)
class CacheStats:
    """Counters reported at the end of a scan."""

    hits: int = 0
    misses: int = 0
    writes: int = 0
    corrupt: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "writes": self.writes,
            "corrupt": self.corrupt,
        }


class DiskCache:
    """A TTL cache of OSV query results backed by one JSON file per entry."""

    def __init__(
        self,
        directory: str | Path,
        *,
        ttl_seconds: float = 86_400.0,
        clock: Callable[[], float] | None = None,
        stats: CacheStats | None = None,
    ) -> None:
        self.directory = Path(directory).expanduser()
        self.ttl_seconds = float(ttl_seconds)
        self._clock = clock or time.time
        self.stats = stats if stats is not None else CacheStats()

    def __repr__(self) -> str:
        return f"DiskCache(directory={str(self.directory)!r}, ttl_seconds={self.ttl_seconds!r})"

    def path_for(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / digest[:2] / f"{digest}.json"

    def get(self, key: str) -> CacheEntry | None:
        """Return a fresh entry, or `None` on miss, expiry, or corruption."""

        path = self.path_for(key)
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            self.stats.misses += 1
            return None
        except OSError as exc:
            LOGGER.warning("cache read failed: %s", exc)
            self.stats.misses += 1
            return None
        try:
            payload = json.loads(raw.decode("utf-8"))
            fetched_at = float(payload["fetched_at"])
            vulnerabilities = payload["vulnerabilities"]
            if not isinstance(vulnerabilities, list):
                raise ValueError("vulnerabilities must be a list")
        except (UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
            LOGGER.warning("discarding corrupt cache entry %s: %s", path.name, exc)
            self.stats.corrupt += 1
            self.stats.misses += 1
            return None
        if self._clock() - fetched_at > self.ttl_seconds:
            self.stats.misses += 1
            return None
        self.stats.hits += 1
        return CacheEntry(key=key, fetched_at=fetched_at, vulnerabilities=vulnerabilities)

    def set(self, key: str, vulnerabilities: list[dict[str, Any]]) -> Path:
        """Persist one entry atomically and return its final path."""

        path = self.path_for(key)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "key": key,
                "fetched_at": self._clock(),
                "vulnerabilities": vulnerabilities,
            }
            _atomic_write_json(path, payload)
        except OSError as exc:
            raise CacheError(
                f"cannot write cache entry: {path}",
                context={"path": str(path), "reason": str(exc)},
            ) from exc
        self.stats.writes += 1
        return path

    def purge_expired(self) -> int:
        """Delete expired and unreadable entries, returning the count removed."""

        removed = 0
        now = self._clock()
        for path in self._iter_entry_paths():
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
                fetched_at = float(payload["fetched_at"])
            except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError):
                path.unlink(missing_ok=True)
                removed += 1
                continue
            if now - fetched_at > self.ttl_seconds:
                path.unlink(missing_ok=True)
                removed += 1
        return removed

    def clear(self) -> int:
        """Remove every entry, returning the count removed."""

        removed = 0
        for path in self._iter_entry_paths():
            path.unlink(missing_ok=True)
            removed += 1
        return removed

    def _iter_entry_paths(self) -> Iterator[Path]:
        if not self.directory.is_dir():
            return
        for shard in sorted(self.directory.iterdir()):
            if not shard.is_dir():
                continue
            for entry in sorted(shard.glob("*.json")):
                yield entry


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write `payload` to `path` through a fsynced temporary file."""

    descriptor, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
