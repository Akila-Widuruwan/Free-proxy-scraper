"""Offline unit tests for proxy_scraper.py (mock local proxies; no internet needed)."""

from __future__ import annotations

import asyncio
import json
import unittest
from unittest import mock

import proxy_scraper as ps


def http_response(payload: dict, chunked: bool = False) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    if chunked:
        chunks = b""
        for i in range(0, len(body), 7):
            part = body[i : i + 7]
            chunks += f"{len(part):X}\r\n".encode() + part + b"\r\n"
        chunks += b"0\r\n\r\n"
        return (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + chunks
        )
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n".encode()
        + b"Connection: close\r\n\r\n"
        + body
    )


class ProxyHarness:
    """Clean mock harness: one server per (scheme, exit_cc) pair."""

    def __init__(self) -> None:
        self.servers: list[tuple[asyncio.AbstractServer, str, str]] = []

    async def add(self, scheme: str, exit_cc: str) -> ps.Candidate:
        async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter):
            try:
                if scheme == "http":
                    await r.readuntil(b"\r\n\r\n")
                    body = {"status": "success", "countryCode": exit_cc, "query": "203.0.113.9"}
                    w.write(http_response(body, chunked=True))
                elif scheme == "socks5":
                    ver, nmethods = await r.readexactly(2)
                    assert ver == 5
                    await r.readexactly(nmethods)
                    w.write(b"\x05\x00")
                    head = await r.readexactly(4)
                    atyp = head[3]
                    if atyp == 1:
                        await r.readexactly(4)
                    elif atyp == 4:
                        await r.readexactly(16)
                    else:
                        ln = (await r.readexactly(1))[0]
                        await r.readexactly(ln)
                    await r.readexactly(2)
                    w.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                    await r.readuntil(b"\r\n\r\n")
                    body = {"status": "success", "countryCode": exit_cc, "query": "203.0.113.9"}
                    w.write(http_response(body))
                elif scheme == "socks4":
                    hdr = await r.readexactly(8)
                    assert hdr[:2] == b"\x04\x01"
                    while (await r.readexactly(1)) != b"\x00":
                        pass
                    w.write(b"\x00\x5a\x00\x50\x00\x00\x00\x00")
                    await r.readuntil(b"\r\n\r\n")
                    body = {"status": "success", "countryCode": exit_cc, "query": "203.0.113.9"}
                    w.write(http_response(body))
                await w.drain()
            except Exception:
                pass
            finally:
                w.close()

        srv = await asyncio.start_server(handler, "127.0.0.1", 0)
        self.servers.append((srv, scheme, exit_cc))
        port = srv.sockets[0].getsockname()[1]
        c = ps.Candidate(scheme=scheme, ip="127.0.0.1", port=port, sources={"mock"}, country_codes={"US"}, latency_ms=10)
        return c

    async def close(self) -> None:
        for srv, _, _ in self.servers:
            srv.close()
            await srv.wait_closed()


class ValidationTests(unittest.TestCase):
    def test_country_validation(self):
        self.assertEqual(ps.validate_country("us"), "US")
        self.assertEqual(ps.validate_country(" gb "), "GB")
        for bad in ("XX", "USA", "U1", "", "ZZ"):
            with self.assertRaises(ValueError):
                ps.validate_country(bad)
        # Valid ISO codes that are not in the enabled country list must be rejected.
        for disabled in ("DE", "FR", "BR", "PH", "NL"):
            with self.assertRaises(ValueError):
                ps.validate_country(disabled)

    def test_allowed_countries_list(self):
        self.assertEqual(
            ps.ALLOWED_COUNTRIES,
            ("US", "GB", "ID", "VN", "MX", "BD", "IN", "UA", "RU", "HK", "JP", "ZA", "BG"),
        )
        for cc in ps.ALLOWED_COUNTRIES:
            self.assertEqual(ps.validate_country(cc.lower()), cc)

    def test_prompt_scan_time_interactive(self):
        args = ps.build_arg_parser().parse_args([])
        with mock.patch.object(ps, "_ask_stderr", side_effect=["gb", "5", "45"]):
            self.assertEqual(ps._prompt_inputs(args), ("GB", 5, 45.0))

    def test_prompt_scan_time_blank_uses_default(self):
        args = ps.build_arg_parser().parse_args([])
        with mock.patch.object(ps, "_ask_stderr", side_effect=["US", "2", ""]):
            self.assertEqual(ps._prompt_inputs(args), ("US", 2, 60.0))

    def test_prompt_scan_time_invalid_reprompts(self):
        args = ps.build_arg_parser().parse_args([])
        with mock.patch.object(ps, "_ask_stderr", side_effect=["JP", "1", "abc", "-5", "30"]):
            self.assertEqual(ps._prompt_inputs(args), ("JP", 1, 30.0))

    def test_scan_time_defaults_when_non_interactive(self):
        args = ps.build_arg_parser().parse_args(["-c", "US", "-n", "3"])
        self.assertEqual(ps._prompt_inputs(args), ("US", 3, 60.0))
        args = ps.build_arg_parser().parse_args(["-c", "US", "-n", "3", "--max-wait", "90"])
        self.assertEqual(ps._prompt_inputs(args), ("US", 3, 90.0))

    def test_scan_time_bounds(self):
        args = ps.build_arg_parser().parse_args(["-c", "US", "-n", "1", "--max-wait", "0"])
        with self.assertRaises(ValueError):
            ps._prompt_inputs(args)
        args = ps.build_arg_parser().parse_args(["-c", "US", "-n", "1", "--max-wait", "3601"])
        with self.assertRaises(ValueError):
            ps._prompt_inputs(args)

    def test_cli_rejects_disabled_country(self):
        with self.assertRaises(SystemExit) as cm:
            ps.main(["-c", "DE", "-n", "1", "--no-save"])
        self.assertEqual(cm.exception.code, 2)

    def test_candidate_sanitization_and_https_mapping(self):
        c = ps._make_candidate("https", "1.2.3.4", "8080", "geonode", "us")
        self.assertIsNotNone(c)
        self.assertEqual(c.scheme, "http")
        self.assertEqual(c.country_codes, {"US"})
        self.assertIsNone(ps._make_candidate("http", "999.2.3.4", 8080, "geonode"))
        self.assertIsNone(ps._make_candidate("http", "1.2.3.4", 70000, "geonode"))
        self.assertIsNone(ps._make_candidate("http", "1.2.3.4\r\nHost: x", 80, "geonode"))
        self.assertIsNone(ps._make_candidate("ftp", "1.2.3.4", 21, "geonode"))

    def test_csv_choices(self):
        self.assertEqual(ps.parse_csv_choices("http,socks5", ps.SUPPORTED_SCHEMES, "--schemes"), ("http", "socks5"))
        with self.assertRaises(ValueError):
            ps.parse_csv_choices("http,ftp", ps.SUPPORTED_SCHEMES, "--schemes")


class HandshakeAndParserTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.harness = ProxyHarness()
        self.ctx = ps._ssl_context(False)
        patcher = mock.patch.object(
            ps,
            "HTTP_TARGETS",
            (("127.0.0.1", 80, "/json", "ipapi"),),
        )
        self.addCleanup(patcher.stop)
        patcher.start()

    async def asyncTearDown(self):
        await self.harness.close()

    async def test_http_socks5_socks4_proxies_pass_for_right_country(self):
        cfg = ps.ScraperConfig(country="US", count=3, mode="http", timeout=4.0)
        for scheme in ("http", "socks5", "socks4"):
            cand = await self.harness.add(scheme, "US")
            outcome = await ps.check_candidate(cand, cfg, self.ctx)
            self.assertTrue(outcome.transport_ok, f"{scheme}: {outcome.error}")
            self.assertEqual(outcome.country_code, "US")
            self.assertFalse(outcome.wrong_country)

    async def test_wrong_exit_country_flagged(self):
        cfg = ps.ScraperConfig(country="US", count=1, mode="http", timeout=4.0)
        cand = await self.harness.add("http", "DE")
        outcome = await ps.check_candidate(cand, cfg, self.ctx)
        self.assertTrue(outcome.transport_ok)
        self.assertTrue(outcome.wrong_country)
        self.assertEqual(outcome.country_code, "DE")

    async def test_orchestrator_returns_exact_count_and_excludes_wrong_country(self):
        cfg = ps.ScraperConfig(
            country="US", count=3, mode="http", timeout=4.0, max_wait=8.0, supplement_global=False
        )
        scraper = ps.ProxyScraper(cfg)
        good = [await self.harness.add("http", "US") for _ in range(4)]
        bad = await self.harness.add("socks5", "DE")
        candidates = good + [bad]
        fetched = {c.key: c for c in candidates}

        async def fake_fetch(country):
            return fetched, [ps.SourceStats(name="mock", fetched=len(candidates))]

        scraper._fetch_round = fake_fetch  # type: ignore[method-assign]
        results = await scraper.run()
        self.assertEqual(len(results), 3)
        self.assertEqual(len({(r.ip, r.port) for r in results}), 3)
        self.assertTrue(all(r.country_code == "US" and r.country_verified for r in results))


class GeoAndFormatTests(unittest.IsolatedAsyncioTestCase):
    async def test_geo_verifier_caches_and_batches(self):
        calls = []

        async def fake_http(url, *args, **kwargs):
            payload = kwargs.get("payload")
            calls.append(payload)
            return [{"status": "success", "countryCode": "JP", "query": ip} for ip in payload]

        with mock.patch.object(ps, "http_json_with_retry", side_effect=fake_http):
            gv = ps.GeoVerifier()
            res = await gv.resolve(["1.1.1.1", "2.2.2.2"])
            self.assertEqual(res, {"1.1.1.1": "JP", "2.2.2.2": "JP"})
            res2 = await gv.resolve(["1.1.1.1"])
            self.assertEqual(res2, {"1.1.1.1": "JP"})
            self.assertEqual(len(calls), 1)  # second resolve came from cache

    def test_format_table_and_save(self):
        import tempfile
        from pathlib import Path

        r = ps.ProxyResult(
            uri="http://1.2.3.4:8080", scheme="http", ip="1.2.3.4", port=8080,
            country_code="US", exit_ip="1.2.3.4", latency_ms=321, country_verified=True,
            anonymity="elite", sources=["proxmint"], checked_at="2026-12-25T00:00:00+00:00",
        )
        table = ps.format_table([r])
        self.assertIn("http://1.2.3.4:8080", table)
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out.txt"
            ps.save_results([r], "US", 1, str(out))
            self.assertEqual(out.read_text().strip(), "http://1.2.3.4:8080")
            meta = json.loads(out.with_suffix(".json").read_text())
            self.assertEqual(meta[0]["country_code"], "US")


if __name__ == "__main__":
    unittest.main()
