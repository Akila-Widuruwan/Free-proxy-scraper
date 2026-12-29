#!/usr/bin/env python3
"""
Country-specific live proxy scraper and verifier.

Sources (official JSON APIs behind the public pages):
  - ProxyScrape: https://proxyscrape.com/free-proxy-list
  - Geonode:     https://geonode.com/free-proxy-list
  - Proxmint:    https://proxmint.com/free-proxies

Requires Python 3.11+ and only the Python standard library.

Quick start:
  python proxy_scraper.py --country US --count 10
  python proxy_scraper.py                         # interactive prompts (country, count, scan time)
  python proxy_scraper.py -c GB -n 10 --mode http --max-wait 120
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import datetime as dt
import gzip
import ipaddress
import json
import math
import socket
import ssl
import sys
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable
from urllib.parse import urlencode, urlsplit

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MAX_HEADER_BYTES = 65_536
MAX_API_BODY_BYTES = 32 * 1024 * 1024
MAX_CHECK_BODY_BYTES = 65_536

# ISO 3166-1 alpha-2 official codes.
ISO_ALPHA2 = frozenset(
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BM BN BO BQ BR BS BT BV BW BY BZ "
    "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR "
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO "
    "JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR "
    "MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO "
    "RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW "
    "TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split()
)

# Enabled country codes: the countries that returned verified working proxies
# in the live census, ordered by working yield.
ALLOWED_COUNTRIES: tuple[str, ...] = (
    "US", "GB", "ID", "VN", "MX", "BD", "IN", "UA", "RU", "HK", "JP", "ZA", "BG",
)
ALLOWED_COUNTRY_SET = frozenset(ALLOWED_COUNTRIES)

SUPPORTED_SCHEMES = ("http", "socks4", "socks5")
SOURCE_NAMES = ("proxyscrape", "geonode", "proxmint")


@dataclasses.dataclass
class Candidate:
    scheme: str
    ip: str
    port: int
    sources: set[str] = dataclasses.field(default_factory=set)
    country_codes: set[str] = dataclasses.field(default_factory=set)
    anonymity: str | None = None
    latency_ms: float | None = None
    uptime: float | None = None
    last_checked: float | None = None

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.scheme, self.ip, self.port)

    @property
    def uri(self) -> str:
        return f"{self.scheme}://{self.ip}:{self.port}"

    def merge(self, other: "Candidate") -> None:
        self.sources.update(other.sources)
        self.country_codes.update(other.country_codes)
        if self.latency_ms is None or (
            other.latency_ms is not None and other.latency_ms < self.latency_ms
        ):
            self.latency_ms = other.latency_ms
        if self.uptime is None or (
            other.uptime is not None and other.uptime > self.uptime
        ):
            self.uptime = other.uptime
        if self.last_checked is None or (
            other.last_checked is not None and other.last_checked > self.last_checked
        ):
            self.last_checked = other.last_checked
        if not self.anonymity and other.anonymity:
            self.anonymity = other.anonymity

    def priority(self, target_country: str) -> tuple:
        tagged = 0 if target_country in self.country_codes else 1
        # Prefer multi-source confirmation and most recent provider check timestamps
        # (latency units differ across providers, e.g. Geonode ping vs end-to-end ms).
        latency = self.latency_ms if self.latency_ms is not None else 4000.0
        uptime = self.uptime if self.uptime is not None else 0.0
        last_seen = self.last_checked or 0.0
        return (tagged, -len(self.sources), -last_seen, -uptime, latency)


@dataclasses.dataclass
class CheckOutcome:
    transport_ok: bool = False
    exit_ip: str | None = None
    country_code: str | None = None  # Set when target returned country directly.
    latency_ms: int = 0
    wrong_country: bool = False
    error: str = ""


@dataclasses.dataclass
class ProxyResult:
    uri: str
    scheme: str
    ip: str
    port: int
    country_code: str
    exit_ip: str | None
    latency_ms: int
    country_verified: bool
    anonymity: str | None
    sources: list[str]
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ScraperConfig:
    country: str
    count: int
    mode: str = "https"  # "https" or "http"
    schemes: tuple[str, ...] = SUPPORTED_SCHEMES
    sources: tuple[str, ...] = SOURCE_NAMES
    concurrency: int = 200
    timeout: float = 12.0
    max_wait: float = 60.0
    verify_tls: bool = True  # Strict TLS by default so proxies work in browsers/curl; --insecure-tls relaxes.
    trust_source_country: bool = False
    supplement_global: bool = True
    max_pages: int = 8


@dataclasses.dataclass
class SourceStats:
    name: str
    fetched: int = 0
    pages: int = 0
    error: str | None = None


# ---------------------------------------------------------------------------
# Low-level HTTP helpers (async, hard timeouts, Content-Length/chunked/EOF/gzip)
# ---------------------------------------------------------------------------

async def _read_http_response(
    reader: asyncio.StreamReader,
    timeout: float,
    max_body: int = MAX_API_BODY_BYTES,
) -> tuple[int, dict[str, str], bytes]:
    async def _run() -> tuple[int, dict[str, str], bytes]:
        while True:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            if len(raw_head) > MAX_HEADER_BYTES:
                raise ValueError("HTTP header block too large")
            lines = raw_head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) < 2 or not parts[1].isdigit():
                raise ValueError(f"Bad HTTP status line: {lines[0]!r}")
            status = int(parts[1])
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    key = k.strip().lower()
                    val = v.strip()
                    headers[key] = f"{headers[key]}, {val}" if key in headers else val
            if 100 <= status < 200 and status != 101:
                continue
            break

        body = b""
        if status not in (204, 304):
            if "content-length" in headers:
                length = int(headers["content-length"].split(",")[0].strip())
                if length < 0 or length > max_body:
                    raise ValueError(f"Content-Length {length} exceeds limit {max_body}")
                body = await reader.readexactly(length) if length else b""
            elif "chunked" in headers.get("transfer-encoding", "").lower():
                chunks: list[bytes] = []
                total = 0
                while True:
                    size_line = await reader.readline()
                    if not size_line:
                        raise ValueError("EOF in chunk header")
                    size = int(size_line.strip().split(b";")[0], 16)
                    if size < 0:
                        raise ValueError("Negative chunk size")
                    if size == 0:
                        while True:
                            trailer = await reader.readline()
                            if trailer in (b"\r\n", b"\n", b""):
                                break
                        break
                    total += size
                    if total > max_body:
                        raise ValueError("Chunked body exceeds size limit")
                    chunk = await reader.readexactly(size)
                    await reader.readexactly(2)  # trailing CRLF
                    chunks.append(chunk)
                body = b"".join(chunks)
            else:
                chunks = []
                total = 0
                while True:
                    chunk = await reader.read(min(16384, max_body - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_body:
                        raise ValueError("Body exceeds size limit")
                    chunks.append(chunk)
                body = b"".join(chunks)

        if headers.get("content-encoding", "").lower() == "gzip" and body:
            body = gzip.decompress(body)
        return status, headers, body

    return await asyncio.wait_for(_run(), timeout=max(0.1, timeout))


def _ssl_context(verify: bool = True) -> ssl.SSLContext:
    if verify:
        return ssl.create_default_context()
    return ssl._create_unverified_context()  # noqa: SLF001 - explicit user/config choice


async def http_json(
    method: str,
    url: str,
    payload: Any | None = None,
    timeout: float = 25.0,
) -> Any:
    """Fetch (or POST) JSON directly over HTTP/HTTPS with a hard total timeout."""
    u = urlsplit(url)
    use_tls = u.scheme == "https"
    port = u.port or (443 if use_tls else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    host_header = u.hostname or ""
    if u.port and u.port != (443 if use_tls else 80):
        host_header = f"{u.hostname}:{u.port}"

    data = b""
    headers_extra = ""
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers_extra = f"Content-Length: {len(data)}\r\nContent-Type: application/json\r\n"

    async def _run() -> Any:
        ctx = _ssl_context(True) if use_tls else None
        reader, writer = await asyncio.open_connection(u.hostname, port, ssl=ctx)
        try:
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                f"Accept: application/json\r\n"
                f"Accept-Encoding: identity\r\n"
                f"{headers_extra}"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + data
            writer.write(req)
            await writer.drain()
            status, headers, body = await _read_http_response(reader, timeout)
            if status != 200:
                retry_after = headers.get("x-ttl") or headers.get("retry-after") or ""
                raise RuntimeError(f"HTTP {status} (retry-after={retry_after})")
            return json.loads(body.decode("utf-8-sig"))
        finally:
            writer.close()

    return await asyncio.wait_for(_run(), timeout=timeout)


async def http_json_with_retry(
    url: str,
    attempts: int = 3,
    timeout: float = 20.0,
    method: str = "GET",
    payload: Any | None = None,
) -> Any:
    last_exc: Exception | None = None
    for i in range(attempts):
        try:
            return await http_json(method, url, payload=payload, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - network/JSON errors all retry
            last_exc = exc
            if i + 1 < attempts:
                await asyncio.sleep(0.6 * (i + 1))
    raise RuntimeError(str(last_exc) if last_exc else "request failed")


# ---------------------------------------------------------------------------
# Proxy protocol handshakes (HTTP CONNECT, SOCKS5, SOCKS4 / SOCKS4a)
# ---------------------------------------------------------------------------

async def establish_tunnel(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    scheme: str,
    target_host: str,
    target_port: int,
    timeout: float,
    resolved_ip: str | None = None,
) -> None:
    """Turn an open TCP stream to a proxy into a tunnel to target_host:target_port."""
    timeout = max(0.1, timeout)
    if scheme == "http":
        connect_line = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n".encode("ascii")
        writer.write(
            connect_line
            + f"Host: {target_host}:{target_port}\r\nUser-Agent: {USER_AGENT}\r\n\r\n".encode("ascii")
        )
        await writer.drain()
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        status_line = raw_head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = status_line.split(" ")
        if len(parts) < 2 or not parts[1].isdigit() or int(parts[1]) != 200:
            raise ValueError(f"CONNECT rejected: {status_line}")
        return

    if scheme == "socks5":
        writer.write(b"\x05\x01\x00")  # VER=5, 1 method, NO AUTH
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout)
        if resp != b"\x05\x00":
            raise ValueError(f"SOCKS5 method negotiation failed: {resp.hex()}")
        try:
            addr = ipaddress.ip_address(target_host)
            atyp = 1 if addr.version == 4 else 4
            addr_bytes = addr.packed
        except ValueError:
            encoded = target_host.encode("idna")
            if len(encoded) > 255:
                raise ValueError("SOCKS5 domain name too long")
            atyp = 3
            addr_bytes = bytes([len(encoded)]) + encoded
        writer.write(b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + target_port.to_bytes(2, "big"))
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        if head[0] != 5 or head[1] != 0:
            raise ValueError(f"SOCKS5 CONNECT failed (rep={head[1]})")
        reply_atyp = head[3]
        if reply_atyp == 1:
            bound_len = 4
        elif reply_atyp == 4:
            bound_len = 16
        elif reply_atyp == 3:
            domain_len = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
            bound_len = domain_len
        else:
            raise ValueError(f"SOCKS5 unknown reply ATYP={reply_atyp}")
        await asyncio.wait_for(reader.readexactly(bound_len + 2), timeout)
        return

    if scheme == "socks4":
        ip4 = resolved_ip
        if ip4 is None:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.getaddrinfo(
                    target_host, target_port, family=socket.AF_INET, type=socket.SOCK_STREAM
                ),
                timeout,
            )
            ip4 = infos[0][4][0]
        # SOCKS4 IPv4 request, user-id empty.
        writer.write(b"\x04\x01" + target_port.to_bytes(2, "big") + ipaddress.ip_address(ip4).packed + b"\x00")
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(8), timeout)
        if resp[1] != 0x5A:
            raise ValueError(f"SOCKS4 CONNECT rejected (code={resp[1]})")
        return

    raise ValueError(f"Unsupported proxy scheme: {scheme}")


def _extract_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.split(",")[0].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


# Test targets. Each tuple is (host, port, path, kind).
# Kinds returning country directly avoid a separate geo-IP lookup.
HTTPS_TARGETS: tuple[tuple[str, int, str, str], ...] = (
    ("api.ipify.org", 443, "/?format=json", "ipify"),
    ("ipwho.is", 443, "/?fields=success,country_code,ip", "ipwho"),
)

HTTP_TARGETS: tuple[tuple[str, int, str, str], ...] = (
    ("ip-api.com", 80, "/json/?fields=status,countryCode,query", "ipapi"),
    ("api.ipify.org", 80, "/?format=json", "ipify"),
)


async def check_candidate(
    cand: Candidate,
    config: ScraperConfig,
    ssl_ctx: ssl.SSLContext,
) -> CheckOutcome:
    """Live-test one proxy, bounded by config.timeout across all target fallbacks."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + config.timeout
    targets = HTTPS_TARGETS if config.mode == "https" else HTTP_TARGETS
    last_error = "unknown error"

    for idx, (host, port, path, kind) in enumerate(targets):
        remaining = deadline - loop.time()
        if remaining < 0.4:
            break
        if idx == 0:
            # Give the primary target most of the budget; free proxies can take 5-10s.
            budget = min(remaining, max(5.0, remaining * 0.78))
        else:
            budget = remaining
        writer: asyncio.StreamWriter | None = None
        try:
            attempt_start = loop.time()

            async def _attempt() -> CheckOutcome:
                nonlocal writer
                tcp_budget = min(5.0, max(0.5, budget - (loop.time() - attempt_start)))
                r, w = await asyncio.wait_for(asyncio.open_connection(cand.ip, cand.port), tcp_budget)
                writer = w
                rem = lambda: max(0.3, budget - (loop.time() - attempt_start))
                # Plain HTTP requests go via absolute-URI directly on HTTP proxies (no CONNECT).
                # HTTPS checks and all SOCKS checks establish a tunnel first.
                if not (config.mode == "http" and cand.scheme == "http"):
                    await establish_tunnel(r, w, cand.scheme, host, port, rem())

                if config.mode == "https":
                    await asyncio.wait_for(w.start_tls(ssl_ctx, server_hostname=host), timeout=rem())

                req_target = f"http://{host}{path}" if (config.mode == "http" and cand.scheme == "http") else path
                get_req = (
                    f"GET {req_target} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: {USER_AGENT}\r\n"
                    "Accept: application/json\r\n"
                    "Accept-Encoding: identity\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                w.write(get_req)
                await w.drain()
                status, _headers, body = await _read_http_response(r, rem(), MAX_CHECK_BODY_BYTES)
                if status != 200:
                    raise ValueError(f"HTTP {status}")

                parsed = json.loads(body.decode("utf-8-sig"))
                if not isinstance(parsed, dict):
                    raise ValueError("Expected JSON object")
                latency_ms = max(1, int(round((loop.time() - attempt_start) * 1000)))

                if kind == "ipapi":
                    if parsed.get("status") != "success" or not parsed.get("countryCode"):
                        raise ValueError(f"ip-api status={parsed.get('status')}")
                    exit_ip = _extract_ip(parsed.get("query"))
                    cc = str(parsed["countryCode"]).upper()
                    if cc != config.country and not config.trust_source_country:
                        return CheckOutcome(
                            transport_ok=True, exit_ip=exit_ip, country_code=cc,
                            latency_ms=latency_ms, wrong_country=True,
                        )
                    return CheckOutcome(
                        transport_ok=True, exit_ip=exit_ip, country_code=cc,
                        latency_ms=latency_ms,
                    )

                if kind == "ipwho":
                    if not parsed.get("success") or not parsed.get("country_code"):
                        raise ValueError("ipwho.is lookup failed")
                    exit_ip = _extract_ip(parsed.get("ip"))
                    cc = str(parsed["country_code"]).upper()
                    if cc != config.country and not config.trust_source_country:
                        return CheckOutcome(
                            transport_ok=True, exit_ip=exit_ip, country_code=cc,
                            latency_ms=latency_ms, wrong_country=True,
                        )
                    return CheckOutcome(
                        transport_ok=True, exit_ip=exit_ip, country_code=cc,
                        latency_ms=latency_ms,
                    )

                exit_ip = _extract_ip(parsed.get("ip") or parsed.get("origin"))
                if not exit_ip:
                    raise ValueError("Response did not contain an exit IP")
                return CheckOutcome(transport_ok=True, exit_ip=exit_ip, latency_ms=latency_ms)

            return await asyncio.wait_for(_attempt(), timeout=max(0.2, budget))
        except Exception as exc:  # noqa: BLE001 - any proxy/network error means try next target
            last_error = type(exc).__name__ + (f": {exc}" if str(exc) else "")
        finally:
            if writer is not None:
                writer.close()

    return CheckOutcome(transport_ok=False, error=last_error[:120])


# ---------------------------------------------------------------------------
# Exit IP -> country verification (batch ip-api + ipwho.is fallback, cached)
# ---------------------------------------------------------------------------

class GeoVerifier:
    def __init__(self) -> None:
        self._cache: dict[str, str | None] = {}

    async def resolve(self, ips: Iterable[str]) -> dict[str, str | None]:
        unique = list(dict.fromkeys(ip for ip in ips if ip))
        missing = [ip for ip in unique if ip not in self._cache]

        for i in range(0, len(missing), 100):
            chunk = missing[i : i + 100]
            resolved_here: dict[str, str | None] = {}
            try:
                data = await http_json_with_retry(
                    "http://ip-api.com/batch?fields=status,countryCode,query",
                    attempts=2,
                    timeout=15.0,
                    method="POST",
                    payload=chunk,
                )
                if isinstance(data, list):
                    for entry in data:
                        if isinstance(entry, dict):
                            q = _extract_ip(entry.get("query"))
                            cc = entry.get("countryCode")
                            if q and cc:
                                resolved_here[q] = str(cc).upper()
            except Exception:  # noqa: BLE001 - fall back to ipwho.is below
                resolved_here = {}

            unresolved = [ip for ip in chunk if ip not in resolved_here]
            if unresolved:
                unresolved = unresolved[:200]
                sem = asyncio.Semaphore(10)

                async def _one(ip: str) -> tuple[str, str | None]:
                    async with sem:
                        try:
                            d = await http_json(
                                "GET",
                                f"https://ipwho.is/{ip}?fields=success,country_code",
                                timeout=10.0,
                            )
                            cc = d.get("country_code") if d.get("success") else None
                            return ip, str(cc).upper() if cc else None
                        except Exception:  # noqa: BLE001
                            return ip, None

                for ip, cc in await asyncio.gather(*(_one(ip) for ip in unresolved)):
                    resolved_here[ip] = cc

            for ip in chunk:
                self._cache[ip] = resolved_here.get(ip)

        return {ip: self._cache.get(ip) for ip in unique}


# ---------------------------------------------------------------------------
# Source fetchers: ProxyScrape, Geonode, Proxmint
# ---------------------------------------------------------------------------

def _safe_float(value: Any) -> float | None:
    try:
        f = float(value)
        return f if math.isfinite(f) else None
    except (TypeError, ValueError):
        return None


def _parse_iso_ts(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _make_candidate(
    scheme_raw: Any,
    ip_raw: Any,
    port_raw: Any,
    source: str,
    country_raw: Any = None,
    anonymity: Any = None,
    latency_ms: Any = None,
    uptime: Any = None,
    last_checked: Any = None,
) -> Candidate | None:
    scheme = str(scheme_raw or "").strip().lower()
    if scheme == "https":
        # In these lists "https" means an HTTP proxy supporting HTTPS CONNECT,
        # not TLS wrapped around the proxy connection itself.
        scheme = "http"
    if scheme not in SUPPORTED_SCHEMES:
        return None
    try:
        ip = str(ipaddress.ip_address(str(ip_raw)))
        port = int(port_raw)
    except (ValueError, TypeError):
        return None
    if not (1 <= port <= 65535):
        return None
    cc = str(country_raw).strip().upper() if country_raw else ""
    country_codes = {cc} if len(cc) == 2 and cc.isalpha() else set()
    return Candidate(
        scheme=scheme,
        ip=ip,
        port=port,
        sources={source},
        country_codes=country_codes,
        anonymity=str(anonymity) if anonymity else None,
        latency_ms=_safe_float(latency_ms),
        uptime=_safe_float(uptime),
        last_checked=_safe_float(last_checked),
    )


async def fetch_proxyscrape(
    country: str | None,
    max_pages: int,
) -> tuple[list[Candidate], SourceStats]:
    name = "proxyscrape"
    stats = SourceStats(name=name)
    out: list[Candidate] = []
    limit = 2000
    for page in range(max_pages):
        params: dict[str, Any] = {
            "request": "display_proxies",
            "proxy_format": "protocolipport",
            "format": "json",
            "limit": limit,
            "skip": page * limit,
        }
        if country:
            params["country"] = country
        url = "https://api.proxyscrape.com/v4/free-proxy-list/get?" + urlencode(params)
        data = await http_json_with_retry(url, attempts=3, timeout=25.0)
        if not isinstance(data, dict):
            break
        rows = data.get("proxies") or []
        stats.pages += 1
        for row in rows:
            if not isinstance(row, dict):
                continue
            ip_data = row.get("ip_data") or {}
            c = _make_candidate(
                row.get("protocol"),
                row.get("ip"),
                row.get("port"),
                name,
                country_raw=ip_data.get("countryCode"),
                anonymity=row.get("anonymity"),
                latency_ms=row.get("average_timeout") or row.get("timeout"),
                uptime=row.get("uptime"),
                last_checked=row.get("last_seen"),
            )
            if c:
                out.append(c)
        if not data.get("nextpage") or not rows:
            break
    stats.fetched = len(out)
    return out, stats


async def fetch_geonode(
    country: str | None,
    max_pages: int,
) -> tuple[list[Candidate], SourceStats]:
    name = "geonode"
    stats = SourceStats(name=name)
    out: list[Candidate] = []
    limit = 500
    for page in range(1, max_pages + 1):
        params: dict[str, Any] = {
            "limit": limit,
            "page": page,
            "sort_by": "lastChecked",
            "sort_type": "desc",
        }
        if country:
            params["country"] = country
        url = "https://proxylist.geonode.com/api/proxy-list?" + urlencode(params)
        data = await http_json_with_retry(url, attempts=3, timeout=25.0)
        if not isinstance(data, dict):
            break
        rows = data.get("data") or []
        stats.pages += 1
        for row in rows:
            if not isinstance(row, dict):
                continue
            protocols = row.get("protocols") or []
            for proto in protocols:
                c = _make_candidate(
                    proto,
                    row.get("ip"),
                    row.get("port"),
                    name,
                    country_raw=row.get("country"),
                    anonymity=row.get("anonymityLevel"),
                    latency_ms=row.get("latency"),
                    uptime=row.get("upTime"),
                    last_checked=row.get("lastChecked"),
                )
                if c:
                    out.append(c)
        total = data.get("total")
        if not rows or (isinstance(total, int) and page * limit >= total):
            break
    stats.fetched = len(out)
    return out, stats


async def fetch_proxmint(
    country: str | None,
    max_pages: int,
) -> tuple[list[Candidate], SourceStats]:
    name = "proxmint"
    stats = SourceStats(name=name)
    out: list[Candidate] = []
    limit = 200  # Proxmint clamps pageSize above 200.
    for page in range(1, max_pages + 1):
        params: dict[str, Any] = {"page": page, "pageSize": limit}
        if country:
            params["country"] = country.lower()
        url = "https://proxmint.com/api/free-proxies?" + urlencode(params)
        data = await http_json_with_retry(url, attempts=4, timeout=25.0)
        if not isinstance(data, dict):
            break
        rows = data.get("rows") or []
        stats.pages += 1
        for row in rows:
            if not isinstance(row, dict):
                continue
            c = _make_candidate(
                row.get("protocol"),
                row.get("ip"),
                row.get("port"),
                name,
                country_raw=row.get("countryCode"),
                anonymity=row.get("anonymity"),
                latency_ms=row.get("latencyMs"),
                uptime=row.get("uptimePct"),
                last_checked=_parse_iso_ts(row.get("lastCheckedAt")),
            )
            if c:
                out.append(c)
        total = data.get("total")
        if not rows or (isinstance(total, int) and page * limit >= total):
            break
    stats.fetched = len(out)
    return out, stats


FETCHERS: dict[str, Callable[[str | None, int], Awaitable[tuple[list[Candidate], SourceStats]]]] = {
    "proxyscrape": fetch_proxyscrape,
    "geonode": fetch_geonode,
    "proxmint": fetch_proxmint,
}


async def collect_from_sources(
    source_names: tuple[str, ...],
    country: str | None,
    max_pages: int,
) -> tuple[dict[tuple[str, str, int], Candidate], list[SourceStats]]:
    results = await asyncio.gather(
        *(FETCHERS[name](country, max_pages) for name in source_names),
        return_exceptions=True,
    )
    merged: dict[tuple[str, str, int], Candidate] = {}
    stats_list: list[SourceStats] = []
    for name, res in zip(source_names, results):
        if isinstance(res, BaseException):
            stats_list.append(SourceStats(name=name, error=f"{type(res).__name__}: {res}"[:140]))
            continue
        items, st = res
        stats_list.append(st)
        for c in items:
            existing = merged.get(c.key)
            if existing:
                existing.merge(c)
            else:
                merged[c.key] = c
    return merged, stats_list


def merge_pool(
    dest: dict[tuple[str, str, int], Candidate],
    incoming: dict[tuple[str, str, int], Candidate],
    schemes_filter: tuple[str, ...],
) -> int:
    added = 0
    for key, cand in incoming.items():
        if cand.scheme not in schemes_filter:
            continue
        existing = dest.get(key)
        if existing:
            existing.merge(cand)
        else:
            dest[key] = cand
            added += 1
    return added


# ---------------------------------------------------------------------------
# Orchestration: multi-round, real-time verification, early stop at exact N
# ---------------------------------------------------------------------------

class ProxyScraper:
    def __init__(self, config: ScraperConfig, log: Callable[[str], None] | None = None) -> None:
        self.config = config
        self.log = log or (lambda msg: None)
        self.geo = GeoVerifier()
        self.pool: dict[tuple[str, str, int], Candidate] = {}
        self.verified: dict[tuple[str, str, int], ProxyResult] = {}
        self.wrong_country_keys: set[tuple[str, str, int]] = set()
        self.used_endpoints: set[tuple[str, int]] = set()
        self.attempts: dict[tuple[str, str, int], int] = {}
        self.checked_total = 0
        self.transport_ok_total = 0
        self.country_mismatch_total = 0

    async def _fetch_round(self, country: str | None) -> tuple[dict[tuple[str, str, int], Candidate], list[SourceStats]]:
        return await collect_from_sources(self.config.sources, country, self.config.max_pages)

    def _make_result(self, cand: Candidate, outcome: CheckOutcome, cc: str, verified_flag: bool) -> ProxyResult:
        checked_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        return ProxyResult(
            uri=cand.uri,
            scheme=cand.scheme,
            ip=cand.ip,
            port=cand.port,
            country_code=cc,
            exit_ip=outcome.exit_ip,
            latency_ms=outcome.latency_ms,
            country_verified=verified_flag,
            anonymity=cand.anonymity,
            sources=sorted(cand.sources),
            checked_at=checked_at,
        )

    def _record_result(self, key: tuple[str, str, int], res: ProxyResult) -> bool:
        if key in self.verified or len(self.verified) >= self.config.count:
            return False
        # Avoid returning the same ip:port twice even if listed under two protocols.
        endpoint = (res.ip, res.port)
        if endpoint in self.used_endpoints:
            return False
        self.used_endpoints.add(endpoint)
        self.verified[key] = res
        self.log(f"  [OK {len(self.verified)}/{self.config.count}] {res.uri}  ({res.latency_ms} ms)")
        return True

    async def _run_wave(self, keys: list[tuple[str, str, int]], deadline: float) -> None:
        cfg = self.config
        work_q: asyncio.Queue[tuple[str, str, int]] = asyncio.Queue()
        out_q: asyncio.Queue[tuple[tuple[str, str, int], CheckOutcome]] = asyncio.Queue()
        for k in keys:
            work_q.put_nowait(k)

        ssl_ctx = _ssl_context(cfg.verify_tls)
        stop_event = asyncio.Event()

        async def worker() -> None:
            while not stop_event.is_set():
                try:
                    key = work_q.get_nowait()
                except asyncio.QueueEmpty:
                    return
                cand = self.pool[key]
                self.attempts[key] = self.attempts.get(key, 0) + 1
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0.2:
                    out_q.put_nowait((key, CheckOutcome(False, error="budget exhausted")))
                    return
                timeout_cfg = dataclasses.replace(cfg, timeout=min(cfg.timeout, remaining))
                try:
                    outcome = await check_candidate(cand, timeout_cfg, ssl_ctx)
                except Exception as exc:  # noqa: BLE001
                    outcome = CheckOutcome(False, error=str(exc)[:100])
                out_q.put_nowait((key, outcome))

        pending_geo: dict[str, list[tuple[tuple[str, str, int], CheckOutcome]]] = {}
        n_workers = max(1, min(cfg.concurrency, len(keys)))

        def handle_outcome(key: tuple[str, str, int], outcome: CheckOutcome) -> None:
            self.checked_total += 1
            if not outcome.transport_ok or key not in self.pool:
                return
            self.transport_ok_total += 1
            cand = self.pool[key]
            if outcome.country_code == cfg.country:
                self._record_result(key, self._make_result(cand, outcome, cfg.country, True))
            elif outcome.country_code or outcome.wrong_country:
                # Exit country is known and differs from the requested country.
                if not cfg.trust_source_country:
                    self.country_mismatch_total += 1
                    self.wrong_country_keys.add(key)
                    return
                self._record_result(key, self._make_result(cand, outcome, cfg.country, False))
            elif cfg.trust_source_country and cfg.country in cand.country_codes:
                self._record_result(key, self._make_result(cand, outcome, cfg.country, False))
            elif outcome.exit_ip:
                pending_geo.setdefault(outcome.exit_ip, []).append((key, outcome))
            if len(self.verified) >= cfg.count:
                stop_event.set()

        async def flush_geo() -> None:
            if not pending_geo:
                return
            batch = list(pending_geo.keys())[:100]
            countries = await self.geo.resolve(batch)
            # Pop only after geo.resolve returned so timed-out batches are retried.
            for ip in batch:
                pairs = pending_geo.pop(ip, [])
                cc = countries.get(ip)
                for key, outcome in pairs:
                    if key in self.verified or key in self.wrong_country_keys:
                        continue
                    if cc and (cc == cfg.country or (cfg.trust_source_country and cfg.country in self.pool[key].country_codes)):
                        self._record_result(
                            key,
                            self._make_result(self.pool[key], outcome, cfg.country, cc == cfg.country),
                        )
                    elif cc:
                        # Confirmed different country: do not recheck this round.
                        self.country_mismatch_total += 1
                        self.wrong_country_keys.add(key)
                    # cc is None means geo lookup failed; leave key eligible for retry.
                    if len(self.verified) >= cfg.count:
                        stop_event.set()
                        return

        workers = [asyncio.create_task(worker()) for _ in range(n_workers)]
        last_geo_flush = 0.0
        try:
            loop = asyncio.get_running_loop()
            while True:
                if stop_event.is_set():
                    break
                remaining = deadline - loop.time()
                if remaining <= 0.05:
                    stop_event.set()
                    break
                all_done = all(w.done() for w in workers)
                if all_done and out_q.empty():
                    break
                try:
                    item = await asyncio.wait_for(out_q.get(), timeout=min(0.5, max(0.05, remaining)))
                    handle_outcome(*item)
                except asyncio.TimeoutError:
                    pass
                while not out_q.empty() and not stop_event.is_set():
                    handle_outcome(*out_q.get_nowait())
                if not stop_event.is_set() and pending_geo:
                    now = loop.time()
                    enough = len(pending_geo) >= 60
                    finished = all(w.done() for w in workers) and out_q.empty()
                    if enough or finished or (now - last_geo_flush) >= 2.0:
                        last_geo_flush = now
                        try:
                            await asyncio.wait_for(flush_geo(), timeout=min(20.0, max(1.0, remaining)))
                        except asyncio.TimeoutError:
                            pass  # Items stay in pending_geo for a later flush.

            # Drain all remaining geo lookups before leaving the wave.
            while not stop_event.is_set() and pending_geo and loop.time() < deadline - 0.1:
                try:
                    await asyncio.wait_for(flush_geo(), timeout=min(15.0, max(0.5, deadline - loop.time())))
                except asyncio.TimeoutError:
                    break
        finally:
            stop_event.set()
            for w in workers:
                if not w.done():
                    w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

    async def run(self) -> list[ProxyResult]:
        cfg = self.config
        loop = asyncio.get_running_loop()

        self.log(f"Fetching {cfg.country} candidates from: {', '.join(cfg.sources)} ...")
        initial, stats_list = await self._fetch_round(cfg.country)
        added = merge_pool(self.pool, initial, cfg.schemes)
        for st in stats_list:
            if st.error:
                self.log(f"  Source {st.name}: ERROR ({st.error})")
            else:
                self.log(f"  Source {st.name}: {st.fetched} entries collected ({st.pages} page(s))")
        self.log(f"Unique protocol candidates for {cfg.country}: {added}")

        start = loop.time()
        deadline = start + cfg.max_wait  # Full scan budget starts once candidates are fetched.
        supplement_fetched = False
        round_no = 0
        while len(self.verified) < cfg.count and loop.time() < deadline - 0.2:
            round_no += 1
            now = loop.time()
            todo = [
                k for k in self.pool
                if k not in self.verified and k not in self.wrong_country_keys
            ]
            todo.sort(
                key=lambda k: (
                    self.attempts.get(k, 0) > 0,
                    self.attempts.get(k, 0),
                    self.pool[k].priority(cfg.country),
                )
            )
            if todo:
                self.log(
                    f"Round {round_no}: checking {len(todo)} candidate(s) "
                    f"(already verified {len(self.verified)}/{cfg.count}, elapsed {now - start:.1f}s)..."
                )
                await self._run_wave(todo, deadline)
            if len(self.verified) >= cfg.count or loop.time() >= deadline - 0.5:
                break

            # Pull fresh lists (and a global supplement on the first refill) concurrently.
            self.log("Refreshing source lists and looking for fresh candidates...")
            want_global = cfg.supplement_global and not supplement_fetched and len(self.verified) < cfg.count
            remaining = max(2.0, deadline - loop.time())
            fetch_timeout = min(45.0, remaining)
            try:
                if want_global:
                    supplement_fetched = True
                    self.log("Also fetching global lists as a supplement (exit IP country still verified)...")
                    (fresh, _), (global_cands, _) = await asyncio.wait_for(
                        asyncio.gather(self._fetch_round(cfg.country), self._fetch_round(None)),
                        timeout=fetch_timeout,
                    )
                else:
                    fresh, _ = await asyncio.wait_for(self._fetch_round(cfg.country), timeout=fetch_timeout)
                    global_cands = {}
            except asyncio.TimeoutError:
                self.log("Source refresh timed out; continuing with candidates already collected.")
                fresh, global_cands = {}, {}

            new_added = merge_pool(self.pool, fresh, cfg.schemes)
            if global_cands:
                new_added += merge_pool(self.pool, global_cands, cfg.schemes)
                self.log(f"Global supplement added {len(global_cands)} listed entries (merged).")

            if new_added == 0:
                remaining = deadline - loop.time()
                if remaining <= 1:
                    break
                pause = min(3.0, remaining)
                self.log(f"No new candidates in refresh; pausing {pause:.1f}s before rechecking...")
                await asyncio.sleep(pause)

        results = sorted(self.verified.values(), key=lambda r: r.latency_ms)
        return results[: cfg.count]


# ---------------------------------------------------------------------------
# CLI and output
# ---------------------------------------------------------------------------

def validate_country(raw: str) -> str:
    allowed = ", ".join(ALLOWED_COUNTRIES)
    cc = raw.strip().upper()
    if len(cc) != 2 or not cc.isalpha() or cc not in ISO_ALPHA2:
        raise ValueError(f"Invalid ISO 3166-1 alpha-2 country code: {raw!r}. Allowed countries: {allowed}")
    if cc not in ALLOWED_COUNTRY_SET:
        raise ValueError(f"Country {cc} is not enabled in this tool. Allowed countries: {allowed}")
    return cc


def parse_csv_choices(raw: str, allowed: tuple[str, ...], label: str) -> tuple[str, ...]:
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    bad = [p for p in parts if p not in allowed]
    if bad or not parts:
        raise ValueError(f"Invalid {label} {bad or raw}; allowed values: {', '.join(allowed)}")
    return tuple(dict.fromkeys(parts))


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Scrape and live-verify country-specific proxies from ProxyScrape, Geonode, and Proxmint.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument(
        "-c",
        "--country",
        help=f"ISO 3166-1 alpha-2 country code. Allowed: {', '.join(ALLOWED_COUNTRIES)}. Prompted if omitted.",
    )
    p.add_argument("-n", "--count", type=int, help="Number of working proxies wanted. Prompted if omitted.")
    p.add_argument("--mode", choices=("https", "http"), default="https", help="https = test HTTPS CONNECT + TLS; http = test plain HTTP.")
    p.add_argument("--schemes", default=",".join(SUPPORTED_SCHEMES), help="Comma-separated proxy transports to accept: http,socks4,socks5.")
    p.add_argument("--sources", default=",".join(SOURCE_NAMES), help="Comma-separated sources to use: proxyscrape,geonode,proxmint.")
    p.add_argument("--concurrency", type=int, default=200, help="Maximum simultaneous proxy checks.")
    p.add_argument("--timeout", type=float, default=12.0, help="Per-proxy timeout in seconds across all test targets.")
    p.add_argument(
        "--max-wait",
        type=float,
        default=argparse.SUPPRESS,
        help="Total scan time budget in seconds for reaching the requested count (default: 60). "
        "Prompted interactively when omitted in an interactive run.",
    )
    tls_group = p.add_mutually_exclusive_group()
    tls_group.add_argument("--verify-tls", dest="verify_tls", action="store_true", default=True, help="Require valid TLS certificate chains during HTTPS checks (default).")
    tls_group.add_argument("--insecure-tls", "--relaxed-tls", dest="verify_tls", action="store_false", help="Allow self-signed/MITM certificates during HTTPS checks (higher pass rate, but browsers/curl may warn).")
    p.add_argument("--trust-source-country", action="store_true", help="Trust provider country tags instead of verifying actual exit IP country.")
    p.add_argument("--no-supplement", action="store_true", help="Only use country-filtered provider lists (do not supplement with global lists).")
    p.add_argument("--max-pages", type=int, default=8, help="Maximum pages per provider per refresh.")
    p.add_argument("--format", choices=("uri", "json", "table"), default="uri", help="Format printed to stdout.")
    p.add_argument("-o", "--output", help="Output .txt file path (default: proxies_<CC>_<N>.txt in current directory).")
    p.add_argument("--no-save", action="store_true", help="Do not write output files to disk.")
    return p


def format_table(results: list[ProxyResult]) -> str:
    if not results:
        return "No working proxies found."
    headers = ["#", "Proxy", "Country", "Latency", "Exit IP", "Sources"]
    rows = [
        [str(i), r.uri, r.country_code, f"{r.latency_ms} ms", r.exit_ip or "-", ",".join(r.sources)]
        for i, r in enumerate(results, 1)
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    out = [
        "| " + " | ".join(headers[i].ljust(widths[i]) for i in range(len(headers))) + " |",
        "| " + " | ".join("-" * widths[i] for i in range(len(headers))) + " |",
    ]
    for row in rows:
        out.append("| " + " | ".join(row[i].ljust(widths[i]) for i in range(len(headers))) + " |")
    return "\n".join(out)


def save_results(results: list[ProxyResult], country: str, count: int, output: str | None) -> tuple[Path | None, Path | None]:
    txt_path = Path(output) if output else Path.cwd() / f"proxies_{country}_{count}.txt"
    txt_path.parent.mkdir(parents=True, exist_ok=True)
    txt_path.write_text("".join(f"{r.uri}\n" for r in results), encoding="utf-8")
    json_path = txt_path.with_suffix(".json")
    json_path.write_text(
        json.dumps([r.to_dict() for r in results], indent=2) + "\n",
        encoding="utf-8",
    )
    return txt_path, json_path


def _ask_stderr(prompt_text: str) -> str:
    print(prompt_text, end="", file=sys.stderr, flush=True)
    return input()


def _prompt_scan_time(default: float = 60.0) -> float:
    """Ask for the total scan time budget in seconds; blank line or EOF keeps the default."""
    while True:
        try:
            raw = _ask_stderr(
                f"Scan time in seconds (total time budget, default {default:.0f}): "
            ).strip()
        except EOFError:
            return default
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            value = 0.0
        if value <= 0:
            print("Please enter a positive number of seconds.", file=sys.stderr)
            continue
        if value > 3600:
            print("Please enter at most 3600 seconds.", file=sys.stderr)
            continue
        return value


def _prompt_inputs(args: argparse.Namespace) -> tuple[str, int, float]:
    interactive = False
    country_raw = args.country
    if not country_raw:
        interactive = True
        try:
            country_raw = _ask_stderr(f"Country code [{', '.join(ALLOWED_COUNTRIES)}]: ").strip()
        except EOFError:
            raise ValueError("No country code provided (input ended).") from None
    country = validate_country(country_raw)

    count = args.count
    while count is None:
        interactive = True
        try:
            raw = _ask_stderr("How many working proxies do you want? ").strip()
        except EOFError:
            raise ValueError("No proxy count provided (input ended).") from None
        try:
            count = int(raw)
            if count < 1:
                count = None
        except ValueError:
            count = None
        if count is None:
            print("Please enter a positive integer.", file=sys.stderr)
    if count < 1 or count > 10000:
        raise ValueError("--count must be between 1 and 10000")

    max_wait = getattr(args, "max_wait", None)
    if max_wait is None:
        max_wait = _prompt_scan_time() if interactive else 60.0
    if max_wait <= 0 or max_wait > 3600:
        raise ValueError("Scan time (--max-wait) must be greater than 0 and at most 3600 seconds")
    return country, count, max_wait


async def amain(args: argparse.Namespace) -> int:
    err = lambda msg: print(msg, file=sys.stderr, flush=True)
    country, count, max_wait = _prompt_inputs(args)
    schemes = parse_csv_choices(args.schemes, SUPPORTED_SCHEMES, "--schemes")
    sources = parse_csv_choices(args.sources, SOURCE_NAMES, "--sources")
    if args.concurrency < 1 or args.concurrency > 5000:
        raise ValueError("--concurrency must be between 1 and 5000")
    if args.timeout <= 0 or max_wait <= 0 or args.max_pages < 1:
        raise ValueError("--timeout, scan time (--max-wait), and --max-pages must be positive")

    cfg = ScraperConfig(
        country=country,
        count=count,
        mode=args.mode,
        schemes=schemes,
        sources=sources,
        concurrency=args.concurrency,
        timeout=args.timeout,
        max_wait=max_wait,
        verify_tls=args.verify_tls,
        trust_source_country=args.trust_source_country,
        supplement_global=not args.no_supplement,
        max_pages=args.max_pages,
    )

    err(f"Scanning {country} for {count} working proxies (scan time {max_wait:g}s, mode={cfg.mode}).")
    scraper = ProxyScraper(cfg, log=err)
    t0 = time.perf_counter()
    results = await scraper.run()
    elapsed = time.perf_counter() - t0

    if args.format == "json":
        print(json.dumps([r.to_dict() for r in results], indent=2))
    elif args.format == "table":
        print(format_table(results))
    else:
        for r in results:
            print(r.uri)

    if not args.no_save:
        txt_path, json_path = save_results(results, country, count, args.output)
        err(f"Saved {len(results)} proxy line(s) to {txt_path} and metadata to {json_path}")

    err(
        f"Summary: {len(results)}/{count} working {country} proxies verified in {elapsed:.1f}s "
        f"(mode={cfg.mode}, checked={scraper.checked_total}, transport_ok={scraper.transport_ok_total}, "
        f"country_mismatch={scraper.country_mismatch_total})."
    )
    if len(results) < count:
        err(
            f"WARNING: Only {len(results)} proxies passed live country verification within {cfg.max_wait:.0f}s. "
            "No dead or wrong-country proxies were added to pad the result. "
            "Try a larger --max-wait, --mode http, or --trust-source-country."
        )
        return 2 if results else 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(amain(args))
    except KeyboardInterrupt:
        print("\nInterrupted by user.", file=sys.stderr)
        return 130
    except ValueError as exc:
        parser.error(str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
