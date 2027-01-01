"""Offline unit tests for SSRF-safe HTTP remote context fetching (ctxpack.http_fetch)."""

from __future__ import annotations

import gzip
import json
import socket
import threading
import time
import unittest
import xml.etree.ElementTree as ET
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from unittest.mock import patch

from ctxpack.http_fetch import (
    FetchedResource,
    HttpFetchError,
    HttpFetchLimits,
    fetch_url_context,
    html_to_markdown,
    normalize_source_url,
    pack_urls,
    parse_header_specs,
    sanitize_display_url,
    validate_url_target,
)

RouteHandler = Callable[[BaseHTTPRequestHandler], None]


class _EphemeralHttpServer:
    """Context-managed offline ThreadingHTTPServer bound to 127.0.0.1 on an ephemeral port."""

    def __init__(self, routes: dict[str, RouteHandler]) -> None:
        self._routes = routes
        self.requests_log: list[dict[str, Any]] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                path_only = self.path.split("?", 1)[0]
                outer.requests_log.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                    }
                )
                route = outer._routes.get(path_only) or outer._routes.get("*")
                if route is None:
                    body = b"Not Found"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                try:
                    route(self)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    # Expected when client aborts mid-stream on max_response_bytes
                    pass

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self.port: int = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> _EphemeralHttpServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


def _send_bytes(
    handler: BaseHTTPRequestHandler,
    payload: bytes,
    *,
    status: int = 200,
    content_type: str = "text/plain; charset=utf-8",
    extra_headers: dict[str, str] | None = None,
) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(payload)))
    if extra_headers:
        for hk, hv in extra_headers.items():
            handler.send_header(hk, hv)
    handler.end_headers()
    handler.wfile.write(payload)


class HttpFetchSafetyAndLimitsTests(unittest.TestCase):
    def test_limits_defaults_and_validation(self) -> None:
        limits = HttpFetchLimits()
        self.assertEqual(limits.max_response_bytes, 2_097_152)
        self.assertEqual(limits.timeout_sec, 15.0)
        self.assertEqual(limits.max_redirects, 4)
        self.assertFalse(limits.allow_private_net)
        self.assertEqual(limits.allowed_schemes, ("https", "http"))
        self.assertEqual(limits.max_urls, 16)
        self.assertIn("ctxpack/1.2", limits.user_agent)

        with self.assertRaises(ValueError):
            HttpFetchLimits(max_response_bytes=0)
        with self.assertRaises(ValueError):
            HttpFetchLimits(timeout_sec=0.0)
        with self.assertRaises(ValueError):
            HttpFetchLimits(max_redirects=-1)
        with self.assertRaises(ValueError):
            HttpFetchLimits(max_urls=0)

    def test_blocks_non_http_schemes(self) -> None:
        forbidden = [
            "file:///etc/passwd",
            "ftp://example.com/archive.tar.gz",
            "gopher://127.0.0.1:70/_GET",
            "javascript:alert(1)",
            "data:text/plain;base64,SGVsbG8=",
            "dict://127.0.0.1:2628/info",
            "example.com/missing-scheme",
        ]
        for bad_url in forbidden:
            with self.subTest(url=bad_url):
                with self.assertRaises(HttpFetchError) as ctx:
                    validate_url_target(bad_url)
                self.assertEqual(ctx.exception.reason, "scheme_blocked")

    def test_blocks_missing_hostname_and_control_chars(self) -> None:
        for bad_url in ("http:///etc/passwd", "https://", "", "http://example.com/a\r\nX-Evil: 1"):
            with self.subTest(url=bad_url):
                with self.assertRaises(HttpFetchError) as ctx:
                    validate_url_target(bad_url)
                self.assertEqual(ctx.exception.reason, "invalid_url")

    def test_blocks_embedded_url_credentials_without_leaking_password(self) -> None:
        cred_url = "https://admin:SuperSecretPass99!@api.example.com/v1/data"
        with self.assertRaises(HttpFetchError) as ctx:
            validate_url_target(cred_url)
        self.assertEqual(ctx.exception.reason, "ssrf_blocked")
        self.assertNotIn("SuperSecretPass99!", str(ctx.exception))
        self.assertNotIn("SuperSecretPass99!", ctx.exception.url)

    def test_blocks_loopback_ipv4_ipv6_and_localhost(self) -> None:
        targets = [
            "http://127.0.0.1:8080/health",
            "http://127.0.1.55/admin",
            "http://[::1]:8000/status",
            "http://localhost:3000/internal",
            "http://api.localhost/v1",
        ]
        for url in targets:
            with self.subTest(url=url):
                with self.assertRaises(HttpFetchError) as ctx:
                    fetch_url_context(url)
                self.assertEqual(ctx.exception.reason, "ssrf_blocked")

    def test_blocks_cloud_metadata_link_local_addresses(self) -> None:
        targets = [
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "http://169.254.170.2/v2/credentials",
            "http://[fe80::1]/",
            "http://metadata.google.internal/computeMetadata/v1/",
        ]
        for url in targets:
            with self.subTest(url=url):
                with self.assertRaises(HttpFetchError) as ctx:
                    validate_url_target(url)
                self.assertEqual(ctx.exception.reason, "ssrf_blocked")

    def test_blocks_private_rfc1918_ula_cgnat_multicast_and_unspecified(self) -> None:
        targets = [
            "http://10.0.0.1/secret",
            "http://172.16.0.10/secret",
            "http://172.31.255.254/secret",
            "http://192.168.1.1/router",
            "http://100.64.0.1/cgnat",
            "http://100.100.100.200/latest/meta-data/",
            "http://0.0.0.0:8000/",
            "http://224.0.0.1/",
            "http://240.0.0.1/",
            "http://[fc00::1]/",
            "http://[fd12:3456:789a::1]/",
            "http://[::]/",
            "http://[ff02::1]/",
        ]
        for url in targets:
            with self.subTest(url=url):
                with self.assertRaises(HttpFetchError) as ctx:
                    validate_url_target(url)
                self.assertEqual(ctx.exception.reason, "ssrf_blocked")

    def test_blocks_ipv4_mapped_ipv6_loopback_private_and_imds(self) -> None:
        blocked_mapped = [
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:192.168.0.1]/",
        ]
        for url in blocked_mapped:
            with self.subTest(url=url):
                with self.assertRaises(HttpFetchError) as ctx:
                    validate_url_target(url)
                self.assertEqual(ctx.exception.reason, "ssrf_blocked")

        # Public IPv4-mapped IPv6 and public global IPs are permitted
        ips = validate_url_target("https://[::ffff:93.184.216.34]/openapi.json")
        self.assertEqual(len(ips), 1)
        pub_ips = validate_url_target(
            "https://api.example.com/openapi.json",
            resolver=lambda host, port: ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
        )
        self.assertEqual(pub_ips, ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])

    def test_blocks_multi_record_dns_when_any_resolved_ip_is_private(self) -> None:
        def poisoned_resolver(host: str, port: int) -> list[str]:
            return ["93.184.216.34", "169.254.169.254"]

        with self.assertRaises(HttpFetchError) as ctx:
            validate_url_target("https://dual.example.com/spec.json", resolver=poisoned_resolver)
        self.assertEqual(ctx.exception.reason, "ssrf_blocked")

    def test_blocks_6to4_and_nat64_embedded_private_ipv6(self) -> None:
        # 2002:7f00:0001::1 embeds 127.0.0.1 via 6to4; 64:ff9b::a9fe:a9fe embeds 169.254.169.254 via NAT64
        for target in ("http://[2002:7f00:0001::1]/", "http://[64:ff9b::a9fe:a9fe]/"):
            with self.subTest(url=target):
                with self.assertRaises(HttpFetchError) as ctx:
                    validate_url_target(target)
                self.assertEqual(ctx.exception.reason, "ssrf_blocked")

    def test_blocks_scoped_ipv6_zone_identifier(self) -> None:
        with self.assertRaises(HttpFetchError) as ctx:
            validate_url_target("http://[fe80::1%25eth0]/status")
        self.assertEqual(ctx.exception.reason, "ssrf_blocked")

    def test_resolver_empty_invalid_ip_and_dns_errors_handled(self) -> None:
        with self.assertRaises(HttpFetchError) as empty_ctx:
            validate_url_target("https://empty.example.com/", resolver=lambda h, p: [])
        self.assertEqual(empty_ctx.exception.reason, "ssrf_blocked")

        with self.assertRaises(HttpFetchError) as bad_ip_ctx:
            validate_url_target("https://badip.example.com/", resolver=lambda h, p: ["not-an-ip"])
        self.assertEqual(bad_ip_ctx.exception.reason, "ssrf_blocked")

        def failing_resolver(host: str, port: int) -> list[str]:
            raise socket.gaierror("NXDOMAIN")

        with self.assertRaises(HttpFetchError) as dns_ctx:
            validate_url_target("https://nxdomain.example.com/", resolver=failing_resolver)
        self.assertEqual(dns_ctx.exception.reason, "http_error")

    def test_https_only_allowed_schemes_policy_blocks_plain_http(self) -> None:
        strict_https = HttpFetchLimits(allowed_schemes=("https",), allow_private_net=True)
        with self.assertRaises(HttpFetchError) as ctx:
            validate_url_target("http://127.0.0.1:8080/api", limits=strict_https)
        self.assertEqual(ctx.exception.reason, "scheme_blocked")

    def test_blocks_open_redirect_from_public_host_to_imds_when_private_net_disabled(self) -> None:
        routes: dict[str, RouteHandler] = {
            "/open-redir": lambda h: _send_bytes(
                h,
                b"",
                status=302,
                extra_headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            ),
            "/file-redir": lambda h: _send_bytes(
                h,
                b"",
                status=302,
                extra_headers={"Location": "file:///etc/passwd"},
            ),
        }
        with _EphemeralHttpServer(routes) as srv:
            real_create_conn = socket.create_connection

            def fake_resolver(host: str, port: int) -> list[str]:
                if host == "public.example.com":
                    return ["93.184.216.34"]
                return [host]

            def routed_create_conn(
                address: tuple[str, int],
                timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
                source_address: Any = None,
            ) -> socket.socket:
                host, port = address
                if host == "93.184.216.34" and port == srv.port:
                    return real_create_conn(("127.0.0.1", srv.port), timeout, source_address)
                raise AssertionError(f"Unexpected outbound socket attempt to {address}")

            with patch("socket.create_connection", side_effect=routed_create_conn):
                with self.assertRaises(HttpFetchError) as imds_ctx:
                    fetch_url_context(
                        f"http://public.example.com:{srv.port}/open-redir",
                        limits=HttpFetchLimits(allow_private_net=False),
                        resolver=fake_resolver,
                    )
                self.assertEqual(imds_ctx.exception.reason, "ssrf_blocked")

                with self.assertRaises(HttpFetchError) as file_ctx:
                    fetch_url_context(
                        f"http://public.example.com:{srv.port}/file-redir",
                        limits=HttpFetchLimits(allow_private_net=False),
                        resolver=fake_resolver,
                    )
                self.assertEqual(file_ctx.exception.reason, "scheme_blocked")


class HttpRedirectAndHeaderSecurityTests(unittest.TestCase):
    def test_cross_host_redirect_strips_authorization_and_cookie_headers(self) -> None:
        with _EphemeralHttpServer(
            {"/dest": lambda h: _send_bytes(h, b"ok = True\n", content_type="text/x-python")}
        ) as srv_b:
            with _EphemeralHttpServer(
                {
                    "/bounce": lambda h: _send_bytes(
                        h,
                        b"",
                        status=302,
                        extra_headers={"Location": f"{srv_b.base_url}/dest"},
                    ),
                    "/same-hop": lambda h: _send_bytes(
                        h,
                        b"",
                        status=302,
                        extra_headers={"Location": "/same-dest"},
                    ),
                    "/same-dest": lambda h: _send_bytes(h, b"same = 1\n"),
                }
            ) as srv_a:
                limits = HttpFetchLimits(allow_private_net=True)
                auth_headers = {
                    "Authorization": "Bearer secret-hop-token",
                    "Cookie": "sid=topsecretcookie",
                    "X-Custom-Trace": "keep-me",
                }

                res = fetch_url_context(
                    f"{srv_a.base_url}/bounce",
                    limits=limits,
                    headers=auth_headers,
                    redact=False,
                )
                self.assertEqual(res.final_url, f"{srv_b.base_url}/dest")
                self.assertEqual(res.content, "ok = True\n")

                # Server A received Authorization & Cookie; cross-origin Server B did NOT
                self.assertIn("authorization", srv_a.requests_log[0]["headers"])
                self.assertIn("cookie", srv_a.requests_log[0]["headers"])
                b_hdrs = srv_b.requests_log[0]["headers"]
                self.assertNotIn("authorization", b_hdrs)
                self.assertNotIn("cookie", b_hdrs)
                self.assertEqual(b_hdrs.get("x-custom-trace"), "keep-me")

                # Same-origin redirect preserves Authorization
                fetch_url_context(
                    f"{srv_a.base_url}/same-hop",
                    limits=limits,
                    headers=auth_headers,
                    redact=False,
                )
                same_dest_hdrs = srv_a.requests_log[-1]["headers"]
                self.assertEqual(same_dest_hdrs.get("authorization"), "Bearer secret-hop-token")

    def test_max_redirects_cap_enforced(self) -> None:
        routes: dict[str, RouteHandler] = {
            "/r1": lambda h: _send_bytes(h, b"", status=302, extra_headers={"Location": "/r2"}),
            "/r2": lambda h: _send_bytes(h, b"", status=302, extra_headers={"Location": "/r3"}),
            "/r3": lambda h: _send_bytes(h, b"", status=302, extra_headers={"Location": "/done"}),
            "/done": lambda h: _send_bytes(h, b"arrived\n"),
        }
        with _EphemeralHttpServer(routes) as srv:
            with self.assertRaises(HttpFetchError) as ctx:
                fetch_url_context(
                    f"{srv.base_url}/r1",
                    limits=HttpFetchLimits(allow_private_net=True, max_redirects=2),
                )
            self.assertEqual(ctx.exception.reason, "too_many_redirects")
            self.assertEqual(ctx.exception.status_code, 302)

            ok = fetch_url_context(
                f"{srv.base_url}/r1",
                limits=HttpFetchLimits(allow_private_net=True, max_redirects=3),
            )
            self.assertEqual(ok.content, "arrived\n")
            self.assertTrue(ok.final_url.endswith("/done"))

    def test_parse_header_specs_and_header_crlf_injection_rejected(self) -> None:
        parsed = parse_header_specs(["Authorization: Bearer tok", "X-Env: staging"])
        self.assertEqual(parsed, {"Authorization": "Bearer tok", "X-Env": "staging"})

        with self.assertRaises(ValueError):
            parse_header_specs(["MalformedHeaderWithoutColon"])
        with self.assertRaises(ValueError):
            parse_header_specs(["X-Bad: val\r\nInjected: yes"])

        with self.assertRaises(HttpFetchError) as ctx:
            fetch_url_context(
                "http://127.0.0.1:9/test",
                limits=HttpFetchLimits(allow_private_net=True),
                headers={"X-Evil": "ok\r\nBcc: attacker"},
            )
        self.assertEqual(ctx.exception.reason, "invalid_url")


class HttpStreamingCompressionAndTransportTests(unittest.TestCase):
    def test_streaming_max_response_bytes_aborts_early_without_content_length(self) -> None:
        chunks_written = 0

        def stream_huge(handler: BaseHTTPRequestHandler) -> None:
            nonlocal chunks_written
            handler.send_response(200)
            handler.send_header("Content-Type", "text/plain; charset=utf-8")
            handler.send_header("Connection", "close")
            handler.end_headers()
            block = b"x" * 8192
            for _ in range(64):
                handler.wfile.write(block)
                handler.wfile.flush()
                chunks_written += 1

        def declared_huge(handler: BaseHTTPRequestHandler) -> None:
            handler.send_response(200)
            handler.send_header("Content-Type", "text/plain; charset=utf-8")
            handler.send_header("Content-Length", "99999999")
            handler.end_headers()
            handler.wfile.write(b"tiny")

        with _EphemeralHttpServer({"/stream": stream_huge, "/declared": declared_huge}) as srv:
            limits = HttpFetchLimits(allow_private_net=True, max_response_bytes=20_000)
            with self.assertRaises(HttpFetchError) as stream_ctx:
                fetch_url_context(f"{srv.base_url}/stream", limits=limits)
            self.assertEqual(stream_ctx.exception.reason, "max_bytes_exceeded")

            with self.assertRaises(HttpFetchError) as decl_ctx:
                fetch_url_context(f"{srv.base_url}/declared", limits=limits)
            self.assertEqual(decl_ctx.exception.reason, "max_bytes_exceeded")

    def test_transparent_gzip_and_deflate_decompression(self) -> None:
        sample = "def greet(name: str) -> str:\n    return f'hello {name}'\n" * 20
        gz_bytes = gzip.compress(sample.encode("utf-8"))
        zlib_bytes = zlib.compress(sample.encode("utf-8"))
        raw_deflate_obj = zlib.compressobj(level=6, wbits=-zlib.MAX_WBITS)
        raw_deflate_bytes = raw_deflate_obj.compress(sample.encode("utf-8")) + raw_deflate_obj.flush()

        routes: dict[str, RouteHandler] = {
            "/mod.py": lambda h: _send_bytes(
                h,
                gz_bytes,
                content_type="text/x-python",
                extra_headers={"Content-Encoding": "gzip"},
            ),
            "/zlib.py": lambda h: _send_bytes(
                h,
                zlib_bytes,
                content_type="text/x-python",
                extra_headers={"Content-Encoding": "deflate"},
            ),
            "/raw_deflate.py": lambda h: _send_bytes(
                h,
                raw_deflate_bytes,
                content_type="text/x-python",
                extra_headers={"Content-Encoding": "deflate"},
            ),
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True)
            for path in ("/mod.py", "/zlib.py", "/raw_deflate.py"):
                with self.subTest(path=path):
                    res = fetch_url_context(f"{srv.base_url}{path}", limits=limits)
                    self.assertEqual(res.content, sample)
                    self.assertEqual(res.language, "Python")
                    self.assertEqual(res.raw_bytes, len(sample.encode("utf-8")))

    def test_gzip_and_deflate_decompression_bomb_cutoff(self) -> None:
        # 2 MB of repeated text compresses down to ~2 KB on the wire
        uncompressed_bomb = (b"A" * 2_097_152)
        gz_bomb = gzip.compress(uncompressed_bomb)
        deflate_bomb = zlib.compress(uncompressed_bomb)
        self.assertLess(len(gz_bomb), 8192)

        routes: dict[str, RouteHandler] = {
            "/gz-bomb.txt": lambda h: _send_bytes(
                h,
                gz_bomb,
                extra_headers={"Content-Encoding": "gzip"},
            ),
            "/deflate-bomb.txt": lambda h: _send_bytes(
                h,
                deflate_bomb,
                extra_headers={"Content-Encoding": "deflate"},
            ),
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True, max_response_bytes=32_768)
            for path in ("/gz-bomb.txt", "/deflate-bomb.txt"):
                with self.subTest(path=path):
                    with self.assertRaises(HttpFetchError) as ctx:
                        fetch_url_context(f"{srv.base_url}{path}", limits=limits)
                    self.assertEqual(ctx.exception.reason, "max_bytes_exceeded")

    def test_rejects_binary_content_types_and_nul_byte_bodies(self) -> None:
        routes: dict[str, RouteHandler] = {
            "/logo.png": lambda h: _send_bytes(h, b"\x89PNG\r\n\x1a\n", content_type="image/png"),
            "/doc.pdf": lambda h: _send_bytes(h, b"%PDF-1.7", content_type="application/pdf"),
            "/raw.bin": lambda h: _send_bytes(
                h, b"\x01\x02\x03", content_type="application/octet-stream"
            ),
            "/sneaky.txt": lambda h: _send_bytes(
                h, b"looks like text\x00with embedded nul", content_type="text/plain"
            ),
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True)
            for path in ("/logo.png", "/doc.pdf", "/raw.bin", "/sneaky.txt"):
                with self.subTest(path=path):
                    with self.assertRaises(HttpFetchError) as ctx:
                        fetch_url_context(f"{srv.base_url}{path}", limits=limits)
                    self.assertEqual(ctx.exception.reason, "binary_payload")

    def test_http_4xx_5xx_errors_and_socket_timeout_mapped_cleanly(self) -> None:
        def slow_handler(handler: BaseHTTPRequestHandler) -> None:
            time.sleep(0.45)
            _send_bytes(handler, b"too late\n")

        routes: dict[str, RouteHandler] = {
            "/missing": lambda h: _send_bytes(h, b"not here", status=404),
            "/boom": lambda h: _send_bytes(h, b"unavailable", status=503),
            "/slow": slow_handler,
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True, timeout_sec=0.12)

            with self.assertRaises(HttpFetchError) as e404:
                fetch_url_context(f"{srv.base_url}/missing", limits=limits)
            self.assertEqual(e404.exception.reason, "http_error")
            self.assertEqual(e404.exception.status_code, 404)

            with self.assertRaises(HttpFetchError) as e503:
                fetch_url_context(f"{srv.base_url}/boom", limits=limits)
            self.assertEqual(e503.exception.reason, "http_error")
            self.assertEqual(e503.exception.status_code, 503)

            with self.assertRaises(HttpFetchError) as etimeout:
                fetch_url_context(f"{srv.base_url}/slow", limits=limits)
            self.assertEqual(etimeout.exception.reason, "timeout")


class ContentNormalizationAndCleaningTests(unittest.TestCase):
    def test_github_blob_url_normalizer(self) -> None:
        self.assertEqual(
            normalize_source_url(
                "https://github.com/RoyceKB0/ctxpack/blob/main/src/ctxpack/packer.py"
            ),
            "https://raw.githubusercontent.com/RoyceKB0/ctxpack/main/src/ctxpack/packer.py",
        )
        self.assertEqual(
            normalize_source_url(
                "https://www.github.com/org/service/blob/feature/v2/api/openapi.json?plain=1#L12-L40"
            ),
            "https://raw.githubusercontent.com/org/service/feature/v2/api/openapi.json",
        )
        # Non-blob GitHub URLs and arbitrary URLs remain untouched
        pr_url = "https://github.com/RoyceKB0/ctxpack/pull/12"
        self.assertEqual(normalize_source_url(pr_url), pr_url)
        other_url = "https://api.example.com/github.com/blob/main/a.py"
        self.assertEqual(normalize_source_url(other_url), other_url)

    def test_html_to_markdown_strips_noise_and_preserves_code_headings_lists_tables_links(
        self,
    ) -> None:
        raw_html = """<!DOCTYPE html>
<html>
  <head>
    <title>Browser Tab Noise</title>
    <style>body { font-family: sans-serif; }</style>
    <script>const secret = "ignore_script()"; if (1 < 2) console.log(1);</script>
  </head>
  <body>
    <nav><ul><li><a href="/login">Nav Login</a></li></ul></nav>
    <svg viewBox="0 0 10 10"><text>SVG Icon Noise</text></svg>
    <main>
      <h1>Remote Fetcher Guide</h1>
      <h2>Quick Start</h2>
      <p>Run <code>ctxpack fetch</code> against any <a href="https://example.com/openapi.json">OpenAPI 3.1</a> endpoint or <a href="javascript:alert(1)">Safe Anchor</a>.</p>
      <ul>
        <li>Enforces <strong>2 MB</strong> streaming byte cap</li>
        <li>Blocks cloud metadata SSRF</li>
      </ul>
      <pre><code class="language-python">from ctxpack.http_fetch import fetch_url_context

res = fetch_url_context("https://example.com/openapi.json")
print(res.tokens)
</code></pre>
      <table>
        <thead>
          <tr><th>Option</th><th>Default</th></tr>
        </thead>
        <tbody>
          <tr><td><code>max_redirects</code></td><td>4</td></tr>
          <tr><td><code>allow_private_net</code></td><td>False</td></tr>
        </tbody>
      </table>
    </main>
    <noscript>Enable JS</noscript>
    <footer>Copyright 2027 Noise Footer</footer>
  </body>
</html>"""

        md = html_to_markdown(raw_html)
        self.assertNotIn("Browser Tab Noise", md)
        self.assertNotIn("font-family", md)
        self.assertNotIn("ignore_script", md)
        self.assertNotIn("Nav Login", md)
        self.assertNotIn("SVG Icon Noise", md)
        self.assertNotIn("Enable JS", md)
        self.assertNotIn("Copyright 2027", md)
        self.assertNotIn("javascript:alert", md)

        self.assertIn("# Remote Fetcher Guide", md)
        self.assertIn("## Quick Start", md)
        self.assertIn("`ctxpack fetch`", md)
        self.assertIn("[OpenAPI 3.1](https://example.com/openapi.json)", md)
        self.assertIn("Safe Anchor", md)
        self.assertIn("- Enforces **2 MB** streaming byte cap", md)
        self.assertIn("```python\nfrom ctxpack.http_fetch import fetch_url_context", md)
        self.assertIn("| Option | Default |", md)
        self.assertIn("| `max_redirects` | 4 |", md)

    def test_fetch_html_endpoint_converts_to_markdown_scanned_file(self) -> None:
        page = (
            "<html><nav>Skip</nav><body><h1>API Docs</h1>"
            "<pre><code class='lang-bash'>ctxpack fetch https://example.com</code></pre>"
            "<footer>Foot</footer></body></html>"
        ).encode("utf-8")
        with _EphemeralHttpServer(
            {"/docs/guide.html": lambda h: _send_bytes(h, page, content_type="text/html")}
        ) as srv:
            res = fetch_url_context(
                f"{srv.base_url}/docs/guide.html",
                limits=HttpFetchLimits(allow_private_net=True),
            )
            self.assertEqual(res.language, "Markdown")
            self.assertTrue(res.virtual_path.endswith("docs/guide.md"))
            self.assertIn("# API Docs", res.content)
            self.assertIn("```bash", res.content)
            self.assertNotIn("Skip", res.content)
            self.assertNotIn("Foot", res.content)

            sf = res.to_scanned_file()
            self.assertEqual(sf.rel_path, res.virtual_path)
            self.assertEqual(sf.language, "Markdown")
            self.assertGreater(sf.line_count, 1)

    def test_json_and_plus_json_compaction_and_deep_bomb_resilience(self) -> None:
        bloated_payload = {
            "openapi": "3.1.0",
            "info": {"title": "Payments API", "version": "1.2.0"},
            "embedding": [round(i * 0.001, 4) for i in range(256)],
            "records": [{"id": idx, "name": f"item_{idx}"} for idx in range(80)],
        }
        raw_json = json.dumps(bloated_payload).encode("utf-8")
        deep_bomb = ("[" * 1200 + "1" + "]" * 1200).encode("utf-8")

        routes: dict[str, RouteHandler] = {
            "/openapi.json": lambda h: _send_bytes(
                h, raw_json, content_type="application/json; charset=utf-8"
            ),
            "/problem": lambda h: _send_bytes(
                h,
                b'{"type":"about:blank","title":"Rate Limit","status":429}',
                content_type="application/problem+json",
            ),
            "/bomb.json": lambda h: _send_bytes(h, deep_bomb, content_type="application/json"),
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True)
            compacted = fetch_url_context(
                f"{srv.base_url}/openapi.json", limits=limits, compact_json=True
            )
            uncompacted = fetch_url_context(
                f"{srv.base_url}/openapi.json", limits=limits, compact_json=False
            )
            self.assertEqual(compacted.language, "JSON")
            self.assertLess(compacted.tokens, uncompacted.tokens // 2)
            parsed_compacted = json.loads(compacted.content)
            self.assertEqual(parsed_compacted["openapi"], "3.1.0")

            prob = fetch_url_context(f"{srv.base_url}/problem", limits=limits)
            self.assertEqual(prob.language, "JSON")
            self.assertTrue(prob.virtual_path.endswith(".json"))
            self.assertEqual(json.loads(prob.content)["status"], 429)

            # Deep bracket bomb never raises RecursionError
            bomb_res = fetch_url_context(f"{srv.base_url}/bomb.json", limits=limits)
            self.assertTrue(bomb_res.content)

            # Built-in stdlib fallback also compacts cleanly if ctxpack.json_limits is absent
            with patch.dict("sys.modules", {"ctxpack.json_limits": None}):
                fallback_res = fetch_url_context(
                    f"{srv.base_url}/openapi.json", limits=limits, compact_json=True
                )
                self.assertLess(fallback_res.tokens, uncompacted.tokens // 2)
                self.assertEqual(json.loads(fallback_res.content)["openapi"], "3.1.0")

    def test_secret_redaction_and_url_query_token_masking(self) -> None:
        gh_tok = "ghp_" + ("A1b2C3d4E5" * 4)
        body = json.dumps(
            {
                "github_token": gh_tok,
                "webhook": "https://hooks.example.com/notify?api_key=live_key_99887766&mode=fast",
            }
        ).encode("utf-8")

        with _EphemeralHttpServer(
            {"/config.json": lambda h: _send_bytes(h, body, content_type="application/json")}
        ) as srv:
            raw_url = (
                f"{srv.base_url}/config.json?page=1&api_key=url_secret_12345"
                "&token=tok_987654321&sig=hmac_sig_abcdef"
            )
            res = fetch_url_context(
                raw_url,
                limits=HttpFetchLimits(allow_private_net=True),
                redact=True,
            )
            self.assertNotIn("url_secret_12345", res.url)
            self.assertNotIn("tok_987654321", res.url)
            self.assertNotIn("hmac_sig_abcdef", res.url)
            self.assertNotIn("url_secret_12345", res.final_url)
            self.assertIn("page=1", res.url)
            self.assertIn("api_key=[REDACTED]", res.url)

            self.assertNotIn(gh_tok, res.content)
            self.assertNotIn("live_key_99887766", res.content)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", res.content)
            self.assertGreaterEqual(res.redaction_count, 5)

        self.assertEqual(
            sanitize_display_url("https://api.example.com/v1?limit=10&token=my_tok_123"),
            "https://api.example.com/v1?limit=10&token=[REDACTED]",
        )

    def test_virtual_path_matches_https_host_path_convention(self) -> None:
        real_create_conn = socket.create_connection

        with _EphemeralHttpServer(
            {
                "/openapi.json": lambda h: _send_bytes(
                    h, b'{"openapi":"3.1.0"}', content_type="application/json"
                ),
                "/": lambda h: _send_bytes(
                    h, b"<html><body><h1>Home</h1></body></html>", content_type="text/html"
                ),
            }
        ) as srv:
            def fake_resolver(host: str, port: int) -> list[str]:
                return ["93.184.216.34"]

            def routed_conn(
                address: tuple[str, int],
                timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
                source_address: Any = None,
            ) -> socket.socket:
                return real_create_conn(("127.0.0.1", srv.port), timeout, source_address)

            with patch("socket.create_connection", side_effect=routed_conn):
                spec = fetch_url_context(
                    f"http://api.example.com:{srv.port}/openapi.json",
                    resolver=fake_resolver,
                )
                self.assertEqual(spec.virtual_path, "http/api.example.com/openapi.json")
                self.assertEqual(spec.language, "JSON")

                home = fetch_url_context(
                    f"http://docs.example.com:{srv.port}/",
                    resolver=fake_resolver,
                )
                self.assertEqual(home.virtual_path, "http/docs.example.com/index.md")
                self.assertEqual(home.language, "Markdown")

    def test_jsonl_ndjson_compaction_and_record_cap(self) -> None:
        records = "\n".join(json.dumps({"seq": i, "msg": f"event_{i}"}) for i in range(45))
        with _EphemeralHttpServer(
            {
                "/events.jsonl": lambda h: _send_bytes(
                    h, records.encode("utf-8"), content_type="application/x-ndjson"
                )
            }
        ) as srv:
            res = fetch_url_context(
                f"{srv.base_url}/events.jsonl",
                limits=HttpFetchLimits(allow_private_net=True),
                compact_json=True,
            )
            self.assertEqual(res.language, "JSON")
            lines = [ln for ln in res.content.splitlines() if ln.strip()]
            self.assertLessEqual(len(lines), 22)
            for ln in lines:
                self.assertIsInstance(json.loads(ln), dict)

    def test_wide_json_object_compaction_retains_priority_openapi_keys(self) -> None:
        wide_obj: dict[str, Any] = {f"extra_field_{i:03d}": i for i in range(140)}
        wide_obj["openapi"] = "3.1.0"
        wide_obj["paths"] = {"/ping": {"get": {}}}
        wide_obj["components"] = {"schemas": {}}
        with _EphemeralHttpServer(
            {
                "/wide.json": lambda h: _send_bytes(
                    h, json.dumps(wide_obj).encode("utf-8"), content_type="application/json"
                )
            }
        ) as srv:
            res = fetch_url_context(
                f"{srv.base_url}/wide.json",
                limits=HttpFetchLimits(allow_private_net=True),
                compact_json=True,
            )
            parsed = json.loads(res.content)
            self.assertEqual(parsed["openapi"], "3.1.0")
            self.assertIn("paths", parsed)
            self.assertIn("components", parsed)

    def test_html_to_markdown_ordered_lists_nested_lists_and_backtick_fences(self) -> None:
        snippet = (
            "<ol><li>First step<ul><li>Nested <code>`tick`</code> note</li></ul></li>"
            "<li>Second step</li></ol>"
            "<pre><code>```markdown\ninner fence\n```</code></pre>"
        )
        md = html_to_markdown(snippet)
        self.assertIn("1. First step", md)
        self.assertIn("  - Nested `` `tick` `` note", md)
        self.assertIn("2. Second step", md)
        self.assertIn("````", md)

    def test_redact_disabled_preserves_raw_content_and_query_params(self) -> None:
        gh_tok = "ghp_" + ("M4n5B6v7C8" * 4)
        with _EphemeralHttpServer(
            {"/raw.txt": lambda h: _send_bytes(h, f"TOK={gh_tok}\n".encode("utf-8"))}
        ) as srv:
            res = fetch_url_context(
                f"{srv.base_url}/raw.txt?api_key=keep_raw_key",
                limits=HttpFetchLimits(allow_private_net=True),
                redact=False,
            )
            self.assertEqual(res.redaction_count, 0)
            self.assertIn(gh_tok, res.content)
            self.assertIn("api_key=keep_raw_key", res.url)

    def test_custom_user_agent_and_headers_sent_to_server(self) -> None:
        with _EphemeralHttpServer(
            {"/echo": lambda h: _send_bytes(h, b"pong\n")}
        ) as srv:
            limits = HttpFetchLimits(allow_private_net=True, user_agent="custom-agent/9.9")
            res = fetch_url_context(
                f"{srv.base_url}/echo",
                limits=limits,
                headers={"X-Project": "ctxpack"},
            )
            self.assertIsInstance(res, FetchedResource)
            logged = srv.requests_log[0]["headers"]
            self.assertEqual(logged.get("user-agent"), "custom-agent/9.9")
            self.assertEqual(logged.get("x-project"), "ctxpack")


class PackUrlsIntegrationTests(unittest.TestCase):
    def _make_python_source(self, cls_name: str, methods: int = 8) -> bytes:
        lines = [f"class {cls_name}:"]
        for i in range(methods):
            lines.extend(
                [
                    f"    def process_batch_{i}(self, items: list[int]) -> int:",
                    f'        """Process batch {i} deterministically."""',
                    "        total = 0",
                    "        for idx, val in enumerate(items):",
                    f"            total += (val + idx) * {i + 2}",
                    "        return total",
                    "",
                ]
            )
        return "\n".join(lines).encode("utf-8")

    def test_pack_urls_budget_fitting_auto_skeleton_and_formats(self) -> None:
        gh_tok = "ghp_" + ("Z9y8X7w6V5" * 4)
        routes: dict[str, RouteHandler] = {
            "/guide.html": lambda h: _send_bytes(
                h,
                (
                    f"<html><body><h1>Service Overview</h1>"
                    f"<p>Token sample: {gh_tok}</p></body></html>"
                ).encode("utf-8"),
                content_type="text/html",
            ),
            "/service_a.py": lambda h: _send_bytes(
                h, self._make_python_source("AlphaEngine", 8), content_type="text/x-python"
            ),
            "/service_b.py": lambda h: _send_bytes(
                h, self._make_python_source("BetaEngine", 8), content_type="text/x-python"
            ),
            "/openapi.json": lambda h: _send_bytes(
                h,
                json.dumps(
                    {
                        "openapi": "3.1.0",
                        "paths": {"/health": {"get": {"summary": "Health check"}}},
                    }
                ).encode("utf-8"),
                content_type="application/json",
            ),
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True)
            urls = [
                f"{srv.base_url}/guide.html?api_key=query_secret_abc",
                f"{srv.base_url}/openapi.json",
                f"{srv.base_url}/service_a.py",
                f"{srv.base_url}/service_b.py",
            ]

            unbounded = pack_urls(urls, limits=limits)
            self.assertEqual(len(unbounded.entries), 4)
            self.assertNotIn(gh_tok, unbounded.rendered)
            self.assertNotIn("query_secret_abc", unbounded.rendered)
            self.assertGreaterEqual(unbounded.redaction_count, 2)

            tight_budget = max(350, int(unbounded.total_tokens * 0.62))
            fitted = pack_urls(
                urls,
                budget=tight_budget,
                limits=limits,
                auto_skeleton=True,
                output_format="markdown",
            )
            self.assertLessEqual(fitted.total_tokens, tight_budget)
            self.assertGreater(len(fitted.entries), 0)

            xml_bundle = pack_urls(urls[:2], limits=limits, output_format="xml")
            xml_root = ET.fromstring(xml_bundle.rendered)
            self.assertEqual(xml_root.tag, "repository_context")

            json_bundle = pack_urls(urls[:2], limits=limits, output_format="json")
            parsed_bundle = json.loads(json_bundle.rendered)
            self.assertEqual(parsed_bundle["metadata"]["files_included"], 2)

    def test_pack_urls_deduplicates_identical_virtual_paths_and_enforces_max_urls(self) -> None:
        routes: dict[str, RouteHandler] = {
            "/items": lambda h: _send_bytes(
                h,
                json.dumps({"path": h.path}).encode("utf-8"),
                content_type="application/json",
            )
        }
        with _EphemeralHttpServer(routes) as srv:
            limits = HttpFetchLimits(allow_private_net=True, max_urls=2)
            res = pack_urls(
                [f"{srv.base_url}/items?page=1", f"{srv.base_url}/items?page=2"],
                limits=limits,
            )
            self.assertEqual(len(res.entries), 2)
            self.assertNotEqual(res.entries[0].rel_path, res.entries[1].rel_path)

            with self.assertRaises(HttpFetchError) as ctx:
                pack_urls(
                    [
                        f"{srv.base_url}/items?page=1",
                        f"{srv.base_url}/items?page=2",
                        f"{srv.base_url}/items?page=3",
                    ],
                    limits=limits,
                )
            self.assertEqual(ctx.exception.reason, "too_many_urls")

        empty = pack_urls([])
        self.assertEqual(len(empty.entries), 0)
        with self.assertRaises(ValueError):
            pack_urls([], budget=0)


if __name__ == "__main__":
    unittest.main()
