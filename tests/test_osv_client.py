"""OSV batch client behaviour with an injected transport."""

from __future__ import annotations

import json
from typing import Any, Mapping

import pytest
from lockfile_guard.cache import DiskCache
from lockfile_guard.models import Ecosystem, Package, PackageKind, Severity
from lockfile_guard.scanners.osv_client import (
    OsvClient,
    OsvTransportError,
    TransportResponse,
)


class FakeTransport:
    def __init__(self, responses: list[TransportResponse | Exception]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def post(
        self, url: str, payload: Mapping[str, Any], headers: Mapping[str, str]
    ) -> TransportResponse:
        self.calls.append({"url": url, "payload": dict(payload), "headers": dict(headers)})
        if not self.responses:
            raise AssertionError("unexpected extra OSV request")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _response(vulns_per_query: list[list[dict[str, Any]]], status: int = 200) -> TransportResponse:
    body = {"results": [{"vulns": vulns} for vulns in vulns_per_query]}
    return TransportResponse(status_code=status, body=json.dumps(body).encode(), headers={})


def _vuln(
    vuln_id: str = "GHSA-test-0001",
    *,
    score: str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    fixed: str = "4.17.21",
    name: str = "lodash",
) -> dict[str, Any]:
    return {
        "id": vuln_id,
        "summary": "Prototype pollution in lodash",
        "aliases": ["CVE-2021-23337"],
        "severity": [{"type": "CVSS_V3", "score": score}],
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": name},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.test/advisory"}],
    }


def _package(name: str = "lodash", version: str = "4.17.20") -> Package:
    return Package(
        ecosystem=Ecosystem.NPM, name=name, version=version, kind=PackageKind.DIRECT
    )


@pytest.mark.asyncio
async def test_scan_parses_vulnerability_metadata() -> None:
    transport = FakeTransport([_response([[_vuln()]])])
    client = OsvClient(transport=transport)
    result = await client.scan([_package()])
    key = _package().key
    assert key in result.vulnerabilities
    vuln = result.vulnerabilities[key][0]
    assert vuln.id == "GHSA-test-0001"
    assert vuln.severity is Severity.CRITICAL
    assert vuln.fixed_versions == ("4.17.21",)
    assert "CVE-2021-23337" in vuln.aliases
    assert result.queries == 1
    assert transport.calls[0]["payload"]["queries"][0]["package"]["name"] == "lodash"


@pytest.mark.asyncio
async def test_scan_chunks_large_package_sets() -> None:
    packages = [_package(f"pkg{i}", "1.0.0") for i in range(5)]
    transport = FakeTransport([
        _response([[], []]),
        _response([[], []]),
        _response([[]]),
    ])
    client = OsvClient(transport=transport, chunk_size=2)
    result = await client.scan(packages)
    assert len(transport.calls) == 3
    assert result.queries == 5
    assert all(not vulns for vulns in result.vulnerabilities.values())


@pytest.mark.asyncio
async def test_retries_transient_failures_with_backoff() -> None:
    transport = FakeTransport([
        _response([[]], status=503),
        TransportResponse(status_code=429, body=b"slow down", headers={}),
        _response([[_vuln()]]),
    ])
    async def no_sleep(_delay: float) -> None:
        return None

    client = OsvClient(transport=transport, max_retries=3, sleep=no_sleep, jitter=lambda: 0.0)
    result = await client.scan([_package()])
    assert len(transport.calls) == 3
    assert result.retries >= 2
    assert result.degraded is False
    assert result.vulnerabilities[_package().key][0].id == "GHSA-test-0001"


@pytest.mark.asyncio
async def test_offline_without_cache_degrades_gracefully() -> None:
    client = OsvClient(transport=FakeTransport([]), offline=True)
    result = await client.scan([_package()])
    assert result.degraded is True
    assert result.errors
    assert "offline" in result.errors[0].lower()


@pytest.mark.asyncio
async def test_disk_cache_suppresses_second_request(tmp_path) -> None:
    cache = DiskCache(tmp_path / "cache", ttl_seconds=3600)
    first_transport = FakeTransport([_response([[_vuln()]])])
    first = OsvClient(transport=first_transport, cache=cache)
    await first.scan([_package()])
    assert len(first_transport.calls) == 1

    class Exploding:
        async def post(self, url, payload, headers):
            raise AssertionError("cache hit should avoid the network")

    second = OsvClient(transport=Exploding(), cache=cache)
    result = await second.scan([_package()])
    assert result.cache_hits == 1
    assert result.requests == 0
    assert result.vulnerabilities[_package().key][0].id == "GHSA-test-0001"


@pytest.mark.asyncio
async def test_min_severity_filters_low_advisories() -> None:
    low = _vuln("GHSA-low", score="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    transport = FakeTransport([_response([[low]])])
    client = OsvClient(transport=transport)
    result = await client.scan([_package()], min_severity=Severity.HIGH)
    assert all(not vulns for vulns in result.vulnerabilities.values())


@pytest.mark.asyncio
async def test_transport_errors_are_collected_not_raised() -> None:
    transport = FakeTransport([OsvTransportError("boom") for _ in range(4)])
    async def no_sleep(_delay: float) -> None:
        return None

    client = OsvClient(transport=transport, max_retries=1, sleep=no_sleep, jitter=lambda: 0.0)
    result = await client.scan([_package()])
    assert result.degraded is True
    assert result.errors
    assert "boom" in result.errors[0]
