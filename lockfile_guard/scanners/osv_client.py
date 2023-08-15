"""Async client for the OSV `/v1/querybatch` endpoint.

Design notes:

* Queries are deduplicated by `ecosystem:name@version`, sorted, and chunked
  (`chunk_size`, hard cap 1000 = OSV's batch limit). Chunks are issued
  concurrently under a semaphore.
* Every chunk is retried on 408/425/429/5xx and transport errors with
  exponential backoff, full jitter, and `Retry-After` support.
* Successful responses are cached on disk (TTL, atomic writes, one file per
  package) so repeated CI runs do not re-query unchanged dependencies. Cache
  hits are filtered by severity at read time, never at write time.
* Failures never abort a scan: a chunk that exhausts its retries marks the
  result degraded, and the CLI turns that into its own exit code.
* The transport is a protocol, so tests inject an in-memory implementation and
  no test touches the network.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

from .. import __version__
from ..cache import DiskCache
from ..errors import OsvTransportError
from ..models import Ecosystem, Package, Severity
from . import cvss

LOGGER = logging.getLogger("lockfile_guard.osv")

DEFAULT_OSV_URL = "https://api.osv.dev/v1/querybatch"
MAX_BATCH_SIZE = 1000
RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


@dataclass(frozen=True, slots=True)
class TransportResponse:
    """A minimal HTTP response returned by a :class:`Transport`."""

    status_code: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OsvTransportError("OSV response body is not valid JSON") from exc


class Transport(Protocol):
    """Structural protocol implemented by the httpx transport and by tests."""

    async def post(
        self, url: str, payload: Mapping[str, Any], headers: Mapping[str, str]
    ) -> TransportResponse: ...


class HttpxTransport:
    """Default transport backed by a single pooled `httpx.AsyncClient`."""

    def __init__(self, timeout: float = 20.0) -> None:
        try:
            import httpx
        except ImportError as exc:
            raise OsvTransportError(
                "httpx is required for network access",
                hint="install httpx or pass --offline to use only the disk cache",
            ) from exc
        self._httpx = httpx
        self._client = httpx.AsyncClient(
            timeout=timeout,
            headers={"user-agent": f"lockfile-guard/{__version__}"},
            follow_redirects=False,
        )

    async def post(
        self, url: str, payload: Mapping[str, Any], headers: Mapping[str, str]
    ) -> TransportResponse:
        try:
            response = await self._client.post(url, json=dict(payload), headers=dict(headers))
        except self._httpx.HTTPError as exc:
            raise OsvTransportError(
                f"transport error talking to OSV: {exc}", context={"url": url}
            ) from exc
        return TransportResponse(
            status_code=response.status_code,
            body=response.content,
            headers={key.lower(): value for key, value in response.headers.items()},
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "HttpxTransport":
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> None:
        await self.aclose()


@dataclass(frozen=True, slots=True)
class OsvVulnerability:
    """One advisory attached to a dependency."""

    id: str
    summary: str
    severity: Severity
    aliases: tuple[str, ...] = ()
    cvss_score: float | None = None
    cvss_vector: str | None = None
    published: str | None = None
    modified: str | None = None
    fixed_versions: tuple[str, ...] = ()
    references: tuple[str, ...] = ()

    @property
    def rule_id(self) -> str:
        return f"vulnerability/{self.id}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "summary": self.summary,
            "severity": self.severity.value,
            "aliases": list(self.aliases),
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "published": self.published,
            "modified": self.modified,
            "fixed_versions": list(self.fixed_versions),
            "references": list(self.references),
        }

    @classmethod
    def from_api(
        cls, payload: Mapping[str, Any], *, ecosystem: Ecosystem, name: str
    ) -> "OsvVulnerability":
        identifier = str(payload.get("id") or "").strip()
        if not identifier:
            raise ValueError("OSV advisory has no id")
        severity, score, vector = _extract_severity(payload)
        summary = payload.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            details = payload.get("details")
            summary = details.strip().splitlines()[0] if isinstance(details, str) and details.strip() else identifier
        aliases = payload.get("aliases")
        references = payload.get("references")
        return cls(
            id=identifier,
            summary=summary.strip(),
            severity=severity,
            aliases=tuple(sorted({str(alias) for alias in aliases if alias})) if isinstance(aliases, list) else (),
            cvss_score=score,
            cvss_vector=vector,
            published=_optional_str(payload.get("published")),
            modified=_optional_str(payload.get("modified")),
            fixed_versions=_fixed_versions(payload, ecosystem=ecosystem, name=name),
            references=tuple(
                sorted(
                    {
                        str(entry.get("url"))
                        for entry in references
                        if isinstance(entry, dict) and entry.get("url")
                    }
                )
            )
            if isinstance(references, list)
            else (),
        )


@dataclass(frozen=True, slots=True)
class OsvQueryResult:
    """Aggregated vulnerability data for one scan."""

    vulnerabilities: Mapping[str, tuple[OsvVulnerability, ...]]
    degraded: bool = False
    errors: tuple[str, ...] = ()
    cache_hits: int = 0
    cache_misses: int = 0
    requests: int = 0
    retries: int = 0
    queries: int = 0

    def for_package(self, package: Package) -> tuple[OsvVulnerability, ...]:
        return self.vulnerabilities.get(package.key, ())

    @property
    def total_advisories(self) -> int:
        return sum(len(items) for items in self.vulnerabilities.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "degraded": self.degraded,
            "errors": list(self.errors),
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "requests": self.requests,
            "retries": self.retries,
            "queries": self.queries,
            "advisories": self.total_advisories,
        }


def _optional_str(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _extract_severity(payload: Mapping[str, Any]) -> tuple[Severity, float | None, str | None]:
    entries = payload.get("severity")
    if isinstance(entries, list):
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            score = entry.get("score")
            score_type = str(entry.get("type") or "").upper()
            if isinstance(score, str) and score.strip():
                if score_type.startswith("CVSS_V4"):
                    continue
                try:
                    parsed = cvss.base_score(score)
                except cvss.CvssError:
                    continue
                return parsed.severity, parsed.score, score.strip()
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                value = float(score)
                return cvss.score_to_severity(value), value, None
    for container in ("database_specific", "ecosystem_specific"):
        specific = payload.get(container)
        if isinstance(specific, dict):
            raw = specific.get("severity")
            if isinstance(raw, str) and raw.strip():
                try:
                    return Severity.parse(raw), None, None
                except ValueError:
                    continue
    return Severity.UNKNOWN, None, None


def _fixed_versions(
    payload: Mapping[str, Any], *, ecosystem: Ecosystem, name: str
) -> tuple[str, ...]:
    fixed: set[str] = set()
    affected_entries = payload.get("affected")
    if not isinstance(affected_entries, list):
        return ()
    for affected in affected_entries:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package")
        if isinstance(package, dict):
            affected_name = package.get("name")
            if isinstance(affected_name, str) and ecosystem.normalize(affected_name) != name:
                continue
        ranges = affected.get("ranges")
        if not isinstance(ranges, list):
            continue
        for entry in ranges:
            if not isinstance(entry, dict):
                continue
            events = entry.get("events")
            if not isinstance(events, list):
                continue
            for event in events:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    fixed.add(event["fixed"].strip())
    return tuple(sorted(fixed))


class OsvClient:
    """Query the OSV batch API with caching, chunking, and retries."""

    def __init__(
        self,
        *,
        transport: Transport | None = None,
        cache: DiskCache | None = None,
        url: str = DEFAULT_OSV_URL,
        chunk_size: int = 250,
        max_retries: int = 4,
        base_backoff: float = 0.5,
        max_backoff: float = 8.0,
        concurrency: int = 4,
        timeout: float = 20.0,
        offline: bool = False,
        sleep: Callable[[float], Any] | None = None,
        jitter: Callable[[], float] | None = None,
    ) -> None:
        if not 1 <= chunk_size <= MAX_BATCH_SIZE:
            raise ValueError(f"chunk_size must be between 1 and {MAX_BATCH_SIZE}")
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        self._transport = transport
        self._cache = cache
        self._url = url
        self._chunk_size = chunk_size
        self._max_retries = max_retries
        self._base_backoff = base_backoff
        self._max_backoff = max_backoff
        self._concurrency = concurrency
        self._timeout = timeout
        self._offline = offline
        self._sleep = sleep or asyncio.sleep
        self._jitter = jitter or random.random
        self._retry_counter = 0
        self._headers = {
            "content-type": "application/json",
            "user-agent": f"lockfile-guard/{__version__}",
        }

    async def scan(
        self,
        packages: Sequence[Package],
        *,
        min_severity: Severity | None = None,
    ) -> OsvQueryResult:
        """Return vulnerability data for every distinct package supplied."""

        unique: dict[str, Package] = {}
        for package in packages:
            unique.setdefault(package.key, package)
        ordered = [unique[key] for key in sorted(unique)]
        if not ordered:
            return OsvQueryResult(vulnerabilities={}, queries=0)

        raw_results: dict[str, list[dict[str, Any]]] = {}
        pending: list[Package] = []
        cache_hits = 0
        for package in ordered:
            entry = self._cache.get(package.key) if self._cache is not None else None
            if entry is not None:
                raw_results[package.key] = [item for item in entry.vulnerabilities if isinstance(item, dict)]
                cache_hits += 1
            else:
                pending.append(package)

        errors: list[str] = []
        requests = 0
        retries = 0
        if pending and self._offline:
            errors.append(
                f"offline mode: {len(pending)} packages have no cached OSV response"
            )
        elif pending:
            chunks = list(_chunked(pending, self._chunk_size))
            payloads = [self._payload(chunk) for chunk in chunks]
            transport = self._transport
            owns_transport = False
            if transport is None:
                transport = HttpxTransport(self._timeout)
                owns_transport = True
            try:
                outcomes = await self._run_chunks(transport, payloads)
            finally:
                if owns_transport and isinstance(transport, HttpxTransport):
                    await transport.aclose()
            for chunk, outcome in zip(chunks, outcomes, strict=True):
                requests += 1
                if isinstance(outcome, OsvTransportError):
                    errors.append(outcome.message)
                    continue
                results = outcome.get("results")
                if not isinstance(results, list) or len(results) != len(chunk):
                    errors.append(
                        "OSV returned "
                        f"{len(results) if isinstance(results, list) else 0} results for {len(chunk)} queries"
                    )
                    continue
                for package, result in zip(chunk, results, strict=True):
                    vulnerabilities = result.get("vulns") if isinstance(result, dict) else None
                    stored = [
                        item for item in (vulnerabilities or []) if isinstance(item, dict)
                    ]
                    raw_results[package.key] = stored
                    if self._cache is not None:
                        self._cache.set(package.key, stored)
            retries = self._retry_counter

        parsed: dict[str, tuple[OsvVulnerability, ...]] = {}
        for package in ordered:
            advisories: list[OsvVulnerability] = []
            for payload in raw_results.get(package.key, []):
                try:
                    advisory = OsvVulnerability.from_api(
                        payload, ecosystem=package.ecosystem, name=package.normalized_name
                    )
                except (TypeError, ValueError) as exc:
                    LOGGER.warning("discarding malformed OSV advisory: %s", exc)
                    continue
                if min_severity is not None and advisory.severity.rank < min_severity.rank:
                    continue
                advisories.append(advisory)
            parsed[package.key] = tuple(
                sorted(advisories, key=lambda advisory: (-advisory.severity.rank, advisory.id))
            )

        return OsvQueryResult(
            vulnerabilities=parsed,
            degraded=bool(errors),
            errors=tuple(errors),
            cache_hits=cache_hits,
            cache_misses=len(pending),
            requests=requests,
            retries=retries,
            queries=len(ordered),
        )

    async def _run_chunks(
        self, transport: Transport, payloads: Sequence[dict[str, Any]]
    ) -> list[dict[str, Any] | OsvTransportError]:
        semaphore = asyncio.Semaphore(self._concurrency)
        self._retry_counter = 0

        async def run(payload: dict[str, Any]) -> dict[str, Any] | OsvTransportError:
            async with semaphore:
                try:
                    return await self._post_with_retries(transport, payload)
                except OsvTransportError as exc:
                    LOGGER.warning("OSV chunk failed: %s", exc)
                    return exc

        return list(await asyncio.gather(*(run(payload) for payload in payloads)))

    async def _post_with_retries(
        self, transport: Transport, payload: dict[str, Any]
    ) -> dict[str, Any]:
        attempt = 0
        while True:
            try:
                response = await transport.post(self._url, payload, self._headers)
            except OsvTransportError as exc:
                if attempt >= self._max_retries:
                    raise exc
                await self._sleep(self._backoff(attempt))
                self._retry_counter += 1
                attempt += 1
                continue
            except Exception as exc:  # transport implementations may raise anything
                wrapped = OsvTransportError(
                    f"transport error talking to OSV: {exc}", context={"url": self._url}
                )
                if attempt >= self._max_retries:
                    raise wrapped from exc
                await self._sleep(self._backoff(attempt))
                self._retry_counter += 1
                attempt += 1
                continue
            if response.status_code == 200:
                decoded = response.json()
                if not isinstance(decoded, dict):
                    raise OsvTransportError("OSV response is not a JSON object")
                return decoded
            if response.status_code in RETRYABLE_STATUS and attempt < self._max_retries:
                delay = self._retry_after(response)
                await self._sleep(delay if delay is not None else self._backoff(attempt))
                self._retry_counter += 1
                attempt += 1
                continue
            raise OsvTransportError(
                f"OSV API returned HTTP {response.status_code}",
                hint=_body_hint(response),
                context={"status": response.status_code, "url": self._url},
            )

    def _backoff(self, attempt: int) -> float:
        exponential = min(self._max_backoff, self._base_backoff * (2**attempt))
        return exponential * (0.5 + 0.5 * self._jitter())

    def _retry_after(self, response: TransportResponse) -> float | None:
        raw = response.headers.get("retry-after")
        if not raw:
            return None
        try:
            seconds = float(raw)
        except ValueError:
            return None
        return max(0.0, min(seconds, self._max_backoff))

    def _payload(self, chunk: Sequence[Package]) -> dict[str, Any]:
        return {
            "queries": [
                {
                    "package": {"name": package.name, "ecosystem": package.ecosystem.value},
                    "version": package.version,
                }
                for package in chunk
            ]
        }


def _body_hint(response: TransportResponse) -> str | None:
    text = response.text.strip()
    if not text:
        return None
    return text[:200]


def _chunked(items: Sequence[Package], size: int) -> Iterable[Sequence[Package]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]
