"""Hardened, SSRF-safe zero-dependency HTTP remote context fetcher for ctxpack."""

from __future__ import annotations

import html.parser
import http.client
import ipaddress
import json
import re
import socket
import string
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence

from ctxpack.packer import BundleFormat, PackOptions, PackResult, format_bundle, pack_files
from ctxpack.redactor import redact_secrets
from ctxpack.scanner import ScannedFile, detect_language, is_binary_bytes
from ctxpack.tokenizer import estimate_file_tokens

HostResolver = Callable[[str, int], Sequence[str]]

_STREAM_CHUNK_BYTES = 16_384
_FALLBACK_MAX_JSON_DEPTH = 64

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_THIS_NET = ipaddress.ip_network("0.0.0.0/8")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")

_BLOCKED_LOCAL_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)

_BINARY_MIME_PREFIXES: tuple[str, ...] = (
    "image/",
    "audio/",
    "video/",
    "font/",
)

_BINARY_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/x-zip-compressed",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-bzip2",
        "application/x-xz",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/wasm",
        "application/java-archive",
        "application/x-executable",
        "application/x-msdownload",
        "application/x-sharedlib",
        "application/vnd.sqlite3",
        "application/x-sqlite3",
        "application/protobuf",
        "application/x-protobuf",
        "application/grpc",
        "application/avro",
        "application/parquet",
    }
)

_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "api-key",
        "api_token",
        "apitoken",
        "token",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "refresh_token",
        "id_token",
        "secret",
        "secret_key",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "key",
        "private_key",
        "sig",
        "signature",
        "auth",
        "authorization",
        "bearer",
        "jwt",
        "credential",
        "credentials",
        "x-amz-signature",
        "x-amz-security-token",
        "x-amz-credential",
        "x-goog-signature",
        "x-goog-credential",
    }
)

_SENSITIVE_QUERY_SUFFIXES: tuple[str, ...] = (
    "_key",
    "-key",
    "_token",
    "-token",
    "_secret",
    "-secret",
    "_password",
    "-password",
    "_passwd",
    "_sig",
    "-sig",
    "_signature",
    "-signature",
)

_CROSS_ORIGIN_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
    }
)

_GITHUB_BLOB_PATH_RE = re.compile(
    r"^/(?P<owner>[^/]+)/(?P<repo>[^/]+)/blob/(?P<rest>[^/]+/.+)$"
)
_INLINE_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_SAFE_PATH_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]+")
_BACKTICK_RUN_RE = re.compile(r"`+")
_LANG_CLASS_RE = re.compile(
    r"(?:language-|lang-|highlight-source-|brush:\s*)([A-Za-z0-9_+#.-]+)",
    re.IGNORECASE,
)

_LANGUAGE_BY_MIME: dict[str, str] = {
    "application/json": "JSON",
    "text/json": "JSON",
    "application/jsonl": "JSON",
    "application/ndjson": "JSON",
    "application/x-ndjson": "JSON",
    "text/html": "Markdown",
    "application/xhtml+xml": "Markdown",
    "text/markdown": "Markdown",
    "text/x-markdown": "Markdown",
    "application/xml": "XML",
    "text/xml": "XML",
    "application/yaml": "YAML",
    "application/x-yaml": "YAML",
    "text/yaml": "YAML",
    "text/x-yaml": "YAML",
    "application/toml": "TOML",
    "text/css": "CSS",
    "application/javascript": "JavaScript",
    "text/javascript": "JavaScript",
    "application/typescript": "TypeScript",
    "application/sql": "SQL",
    "application/graphql": "GraphQL",
    "text/x-python": "Python",
    "application/x-sh": "Shell",
    "text/x-shellscript": "Shell",
}

_EXTENSION_BY_LANGUAGE: dict[str, str] = {
    "JSON": ".json",
    "Markdown": ".md",
    "XML": ".xml",
    "YAML": ".yaml",
    "TOML": ".toml",
    "CSS": ".css",
    "JavaScript": ".js",
    "TypeScript": ".ts",
    "SQL": ".sql",
    "GraphQL": ".graphql",
    "Python": ".py",
    "Shell": ".sh",
}

_PRIORITY_JSON_KEYS: tuple[str, ...] = (
    "openapi",
    "swagger",
    "info",
    "id",
    "name",
    "type",
    "title",
    "version",
    "status",
    "error",
    "message",
    "description",
    "schema",
    "paths",
    "components",
    "properties",
    "required",
    "items",
)


@dataclass(slots=True, frozen=True)
class HttpFetchLimits:
    """Safety and resource limits for outbound HTTP context fetching."""

    max_response_bytes: int = 2_097_152
    timeout_sec: float = 15.0
    max_redirects: int = 4
    allow_private_net: bool = False
    allowed_schemes: tuple[str, ...] = ("https", "http")
    max_urls: int = 16
    user_agent: str = "ctxpack/1.2 (+https://github.com/RoyceKB0/ctxpack)"

    def __post_init__(self) -> None:
        if self.max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive integer")
        if self.timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive")
        if self.max_redirects < 0:
            raise ValueError("max_redirects must be >= 0")
        if self.max_urls <= 0:
            raise ValueError("max_urls must be a positive integer")


class HttpFetchError(ValueError):
    """Structured error raised when an HTTP context fetch fails safety or transport limits."""

    def __init__(
        self,
        message: str,
        *,
        url: str = "",
        reason: str = "http_error",
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.url = url
        self.reason = reason
        self.status_code = status_code


@dataclass(slots=True)
class FetchedResource:
    """A remote HTTP document fetched, sanitized, and normalized for context packing."""

    url: str
    final_url: str
    virtual_path: str
    content_type: str
    language: str
    content: str
    raw_bytes: int
    tokens: int
    status_code: int
    redaction_count: int

    def to_scanned_file(self, *, mtime: float | None = None) -> ScannedFile:
        """Convert this fetched remote resource into a ScannedFile compatible with pack_files."""
        encoded_len = len(self.content.encode("utf-8"))
        return ScannedFile(
            path=Path(self.virtual_path),
            rel_path=self.virtual_path,
            language=self.language,
            content=self.content,
            size_bytes=encoded_len,
            mtime=time.time() if mtime is None else mtime,
            line_count=_count_lines(self.content),
        )


def _count_lines(content: str) -> int:
    if not content:
        return 0
    lines = content.count("\n")
    if not content.endswith("\n"):
        lines += 1
    return lines


def _is_sensitive_query_param(key: str, value: str) -> bool:
    lower_key = key.strip().lower()
    if lower_key in _SENSITIVE_QUERY_KEYS or lower_key.endswith(_SENSITIVE_QUERY_SUFFIXES):
        return bool(value) and not value.startswith("[REDACTED")
    if value and len(value) >= 12:
        if redact_secrets(value, file_path="<url>").total_count > 0:
            return True
    return False


def _sanitize_url_with_count(url: str) -> tuple[str, int]:
    """Mask sensitive query parameters and embedded credentials in a URL, returning (sanitized, count)."""
    if not url:
        return url, 0

    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url, 0

    masked_count = 0
    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{host_part}"
        masked_count += 1

    query = parts.query
    if query:
        new_segments: list[str] = []
        changed = False
        for segment in query.split("&"):
            if "=" not in segment:
                new_segments.append(segment)
                continue
            raw_k, raw_v = segment.split("=", 1)
            decoded_k = urllib.parse.unquote_plus(raw_k)
            decoded_v = urllib.parse.unquote_plus(raw_v)
            if _is_sensitive_query_param(decoded_k, decoded_v):
                new_segments.append(f"{raw_k}=[REDACTED]")
                masked_count += 1
                changed = True
            else:
                new_segments.append(segment)
        if changed:
            query = "&".join(new_segments)

    if masked_count == 0:
        return url, 0

    rebuilt = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return rebuilt, masked_count


def sanitize_display_url(url: str) -> str:
    """Return a display-safe URL with query-string tokens, keys, signatures, and userinfo masked."""
    sanitized, _ = _sanitize_url_with_count(url)
    return sanitized


def _mask_inline_urls_in_text(text: str) -> tuple[str, int]:
    """Mask sensitive query parameters inside HTTP/HTTPS URLs appearing in body text."""
    if "http://" not in text and "https://" not in text:
        return text, 0
    if "?" not in text and "@" not in text:
        return text, 0

    total_masked = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal total_masked
        raw_url = match.group(0)
        # Preserve trailing punctuation that often follows inline URLs in prose or JSON
        trailing = ""
        while raw_url and raw_url[-1] in ".,;:!":
            trailing = raw_url[-1] + trailing
            raw_url = raw_url[:-1]
        cleaned, cnt = _sanitize_url_with_count(raw_url)
        total_masked += cnt
        return cleaned + trailing

    updated = _INLINE_URL_RE.sub(_replace, text)
    return updated, total_masked


def normalize_source_url(url: str) -> str:
    """Normalize known code-hosting web URLs (such as GitHub /blob/) into raw content URLs."""
    cleaned = url.strip()
    if not cleaned:
        return cleaned

    try:
        parts = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned

    scheme_lower = parts.scheme.lower()
    host_lower = (parts.hostname or "").lower()
    if (
        scheme_lower in ("http", "https")
        and host_lower in ("github.com", "www.github.com")
        and parts.username is None
        and parts.password is None
    ):
        try:
            port = parts.port
        except ValueError:
            return cleaned
        if port in (None, 80, 443):
            blob_match = _GITHUB_BLOB_PATH_RE.match(parts.path)
            if blob_match is not None:
                owner = blob_match.group("owner")
                repo = blob_match.group("repo")
                rest = blob_match.group("rest")
                if not rest.endswith("/"):
                    kept_query_parts: list[str] = []
                    if parts.query:
                        for seg in parts.query.split("&"):
                            key = seg.split("=", 1)[0].lower()
                            if key not in ("raw", "plain"):
                                kept_query_parts.append(seg)
                    raw_path = f"/{owner}/{repo}/{rest}"
                    raw_query = "&".join(kept_query_parts)
                    return urllib.parse.urlunsplit(
                        ("https", "raw.githubusercontent.com", raw_path, raw_query, "")
                    )

    return cleaned


def parse_header_specs(header_specs: Sequence[str]) -> dict[str, str]:
    """Parse CLI-style 'Header-Name: value' strings into a validated headers dictionary."""
    parsed: dict[str, str] = {}
    for spec in header_specs:
        if "\r" in spec or "\n" in spec or "\x00" in spec:
            raise ValueError("HTTP header specification must not contain control characters")
        if ":" not in spec:
            raise ValueError(f"Invalid HTTP header format (expected 'Key: Value'): {spec!r}")
        name, val = spec.split(":", 1)
        clean_name = name.strip()
        clean_val = val.strip()
        if not clean_name or any(ch.isspace() for ch in clean_name):
            raise ValueError(f"Invalid HTTP header name: {clean_name!r}")
        parsed[clean_name] = clean_val
    return parsed


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IPv4 or IPv6 address is non-public or unsafe for SSRF."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_blocked_ip(addr.ipv4_mapped)
        if addr.sixtofour is not None and _is_blocked_ip(addr.sixtofour):
            return True
        if addr.teredo is not None:
            server_ip, client_ip = addr.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
        if addr in _NAT64_NET:
            embedded_v4 = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            if _is_blocked_ip(embedded_v4):
                return True

    if (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return True

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT_NET or addr in _THIS_NET:
            return True

    return False


def _default_host_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ip_str = sockaddr[0].split("%", 1)[0]
            if ip_str not in ips:
                ips.append(ip_str)
    return ips


def _effective_port(parts: urllib.parse.SplitResult) -> int:
    port = parts.port
    if port is not None:
        return port
    return 443 if parts.scheme.lower() == "https" else 80


def validate_url_target(
    url: str,
    limits: HttpFetchLimits | None = None,
    *,
    allow_private_net: bool | None = None,
    allowed_schemes: Sequence[str] | None = None,
    resolver: HostResolver | None = None,
) -> list[str]:
    """Validate URL scheme, authority, and every resolved IPv4/IPv6 address against SSRF rules.

    Returns the validated list of resolved IP address strings for DNS-pinned socket connections.
    """
    eff_limits = limits or HttpFetchLimits()
    eff_allow_private = (
        eff_limits.allow_private_net if allow_private_net is None else allow_private_net
    )
    raw_schemes = eff_limits.allowed_schemes if allowed_schemes is None else allowed_schemes
    eff_schemes = tuple(s.lower() for s in raw_schemes)

    safe_url = sanitize_display_url(url)

    if not url or not url.strip():
        raise HttpFetchError("URL must not be empty", url=safe_url, reason="invalid_url")

    if any(ord(ch) < 33 or ord(ch) == 127 for ch in url):
        raise HttpFetchError(
            f"URL contains illegal whitespace or control characters: {safe_url}",
            url=safe_url,
            reason="invalid_url",
        )

    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise HttpFetchError(
            f"Malformed URL {safe_url}: {exc}",
            url=safe_url,
            reason="invalid_url",
        ) from exc

    scheme = parts.scheme.lower()
    if not scheme or scheme not in eff_schemes or scheme not in ("http", "https"):
        raise HttpFetchError(
            f"Blocked URL scheme {scheme or '<empty>'!r} for {safe_url}; "
            f"allowed schemes: {', '.join(eff_schemes)}",
            url=safe_url,
            reason="scheme_blocked",
        )

    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise HttpFetchError(
            f"Embedded URL credentials are blocked for SSRF safety: {safe_url}",
            url=safe_url,
            reason="ssrf_blocked",
        )

    raw_host = parts.hostname
    if not raw_host:
        raise HttpFetchError(
            f"URL is missing a valid hostname: {safe_url}",
            url=safe_url,
            reason="invalid_url",
        )

    try:
        port = _effective_port(parts)
    except ValueError as exc:
        raise HttpFetchError(
            f"Invalid port in URL {safe_url}: {exc}",
            url=safe_url,
            reason="invalid_url",
        ) from exc

    if port <= 0 or port > 65535:
        raise HttpFetchError(
            f"Port {port} out of valid range (1..65535) in {safe_url}",
            url=safe_url,
            reason="invalid_url",
        )

    host_no_zone = raw_host.split("%", 1)[0]
    if "%" in raw_host and not eff_allow_private:
        raise HttpFetchError(
            f"Scoped link-local IPv6 zone address blocked for SSRF safety: {safe_url}",
            url=safe_url,
            reason="ssrf_blocked",
        )

    # Check literal IP addresses first so literal SSRF targets fail deterministically offline
    # even on machines without dual-stack IPv6 interfaces configured.
    literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal_ip = ipaddress.ip_address(host_no_zone)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not eff_allow_private and _is_blocked_ip(literal_ip):
            raise HttpFetchError(
                f"SSRF protection blocked non-public IP target {literal_ip} for {safe_url}",
                url=safe_url,
                reason="ssrf_blocked",
            )
        if resolver is None:
            return [str(literal_ip)]

    host_lower = host_no_zone.lower().rstrip(".")
    if not eff_allow_private and (
        host_lower in _BLOCKED_LOCAL_HOSTNAMES or host_lower.endswith(".localhost")
    ):
        raise HttpFetchError(
            f"SSRF protection blocked local/internal hostname {raw_host!r} for {safe_url}",
            url=safe_url,
            reason="ssrf_blocked",
        )

    active_resolver = resolver or _default_host_resolver
    try:
        resolved = list(active_resolver(host_no_zone, port))
    except socket.timeout as exc:
        raise HttpFetchError(
            f"DNS resolution timed out for {raw_host!r} ({safe_url})",
            url=safe_url,
            reason="timeout",
        ) from exc
    except OSError as exc:
        raise HttpFetchError(
            f"Failed to resolve host {raw_host!r} for {safe_url}: {exc}",
            url=safe_url,
            reason="http_error",
        ) from exc

    if not resolved:
        raise HttpFetchError(
            f"Host {raw_host!r} resolved to zero IP addresses for {safe_url}",
            url=safe_url,
            reason="ssrf_blocked" if not eff_allow_private else "http_error",
        )

    validated_ips: list[str] = []
    for raw_ip in resolved:
        ip_clean = str(raw_ip).strip().split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_clean)
        except ValueError as exc:
            raise HttpFetchError(
                f"Resolver returned invalid IP address {raw_ip!r} for {safe_url}",
                url=safe_url,
                reason="ssrf_blocked",
            ) from exc

        if not eff_allow_private and _is_blocked_ip(ip_obj):
            raise HttpFetchError(
                f"SSRF protection blocked non-public resolved IP {ip_obj} "
                f"for host {raw_host!r} ({safe_url})",
                url=safe_url,
                reason="ssrf_blocked",
            )
        normalized_ip = str(ip_obj)
        if normalized_ip not in validated_ips:
            validated_ips.append(normalized_ip)

    return validated_ips


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    return scheme, host, _effective_port(parts)


class _PinnedConnectionMixin:
    """Provides DNS-pinned socket creation so validated hosts cannot DNS-rebind on connect."""

    def __init__(self, pinned_ips: dict[tuple[str, int], list[str]]) -> None:
        self._pinned_ips = pinned_ips

    def _create_pinned_socket(
        self,
        address: tuple[str, int],
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        host, port = address
        key = (host.strip("[]").split("%", 1)[0].lower().rstrip("."), int(port))
        candidates = self._pinned_ips.get(key) or [host]
        last_err: OSError | None = None
        for ip_target in candidates:
            try:
                return socket.create_connection((ip_target, port), timeout, source_address)
            except OSError as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
        raise OSError(f"Unable to connect to {host}:{port}")


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    """HTTPHandler that pins outbound sockets to the IPs approved by validate_url_target."""

    def __init__(self, pinned_ips: dict[tuple[str, int], list[str]]) -> None:
        super().__init__()
        self._mixin = _PinnedConnectionMixin(pinned_ips)

    def _make_conn(self, host: str, **kwargs: Any) -> http.client.HTTPConnection:
        conn = http.client.HTTPConnection(host, **kwargs)
        conn._create_connection = self._mixin._create_pinned_socket  # type: ignore[attr-defined]
        return conn

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._make_conn, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler that pins TCP sockets to validated IPs while preserving TLS SNI hostname."""

    def __init__(self, pinned_ips: dict[tuple[str, int], list[str]]) -> None:
        super().__init__()
        self._mixin = _PinnedConnectionMixin(pinned_ips)

    def _make_conn(self, host: str, **kwargs: Any) -> http.client.HTTPSConnection:
        conn = http.client.HTTPSConnection(host, **kwargs)
        conn._create_connection = self._mixin._create_pinned_socket  # type: ignore[attr-defined]
        return conn

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._make_conn, req, context=self._context)  # type: ignore[attr-defined]


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that re-validates every hop against SSRF rules and strips cross-host secrets."""

    def __init__(
        self,
        *,
        initial_url: str,
        limits: HttpFetchLimits,
        resolver: HostResolver | None,
        pinned_ips: dict[tuple[str, int], list[str]],
    ) -> None:
        super().__init__()
        self.limits = limits
        self.resolver = resolver
        self.pinned_ips = pinned_ips
        self.hop_count = 0
        self.final_url = initial_url

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Mapping[str, str],
    ) -> Any:
        raw_location: str | None = None
        for k, v in headers.items():
            if k.lower() in ("location", "uri"):
                raw_location = v
                break
        if raw_location is None:
            return None

        # Close redirect socket immediately without reading unbounded redirect bodies
        try:
            fp.close()
        except Exception:
            pass

        if "\r" in raw_location or "\n" in raw_location or "\x00" in raw_location:
            safe_cur = sanitize_display_url(req.full_url)
            raise HttpFetchError(
                f"Redirect Location header contains control characters from {safe_cur}",
                url=safe_cur,
                reason="invalid_url",
                status_code=code,
            )

        self.hop_count += 1
        if self.hop_count > self.limits.max_redirects:
            safe_cur = sanitize_display_url(req.full_url)
            raise HttpFetchError(
                f"Exceeded max_redirects ({self.limits.max_redirects}) while fetching {safe_cur}",
                url=safe_cur,
                reason="too_many_redirects",
                status_code=code,
            )

        encoded_loc = urllib.parse.quote(
            raw_location.strip(),
            encoding="iso-8859-1",
            safe=string.punctuation,
        )
        next_url = normalize_source_url(urllib.parse.urljoin(req.full_url, encoded_loc))

        validated_ips = validate_url_target(
            next_url,
            limits=self.limits,
            resolver=self.resolver,
        )
        next_parts = urllib.parse.urlsplit(next_url)
        next_host_key = (
            (next_parts.hostname or "").split("%", 1)[0].lower().rstrip("."),
            _effective_port(next_parts),
        )
        self.pinned_ips[next_host_key] = validated_ips

        cross_origin = _origin_tuple(req.full_url) != _origin_tuple(next_url)

        combined_headers: dict[str, str] = {}
        for hdr_source in (req.unredirected_hdrs, req.headers):
            for hk, hv in hdr_source.items():
                lower_hk = hk.lower()
                if lower_hk in ("content-length", "content-type", "host"):
                    continue
                if cross_origin and lower_hk in _CROSS_ORIGIN_SENSITIVE_HEADERS:
                    continue
                combined_headers[hk] = hv

        method = req.get_method()
        next_method = "HEAD" if method == "HEAD" else "GET"
        new_req = urllib.request.Request(
            next_url,
            headers=combined_headers,
            method=next_method,
        )
        self.final_url = next_url
        return self.parent.open(new_req, timeout=self.limits.timeout_sec)

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def _parse_content_type(raw_header: str) -> tuple[str, str | None]:
    """Parse a Content-Type header into (lowercase_mime, optional_charset)."""
    if not raw_header:
        return "", None
    segments = [seg.strip() for seg in raw_header.split(";") if seg.strip()]
    if not segments:
        return "", None
    mime = segments[0].lower()
    charset: str | None = None
    for param in segments[1:]:
        if "=" in param:
            pk, pv = param.split("=", 1)
            if pk.strip().lower() == "charset":
                charset = pv.strip().strip("\"'") or None
                break
    return mime, charset


def _is_binary_mime(mime: str) -> bool:
    if not mime:
        return False
    if mime in _BINARY_MIME_TYPES:
        return True
    if mime.startswith(_BINARY_MIME_PREFIXES):
        return True
    return False


def _read_bounded_response_bytes(
    resp: Any,
    *,
    max_bytes: int,
    content_encoding: str,
    content_length_hdr: str | None,
    safe_url: str,
    status_code: int,
) -> tuple[bytes, int]:
    """Stream response in 16 KB chunks with hard wire-byte and decompression-bomb limits."""
    enc = content_encoding.strip().lower()

    if content_length_hdr:
        try:
            declared_len = int(content_length_hdr.strip())
        except ValueError:
            declared_len = -1
        if declared_len > max_bytes:
            raise HttpFetchError(
                f"Response Content-Length ({declared_len} bytes) exceeds "
                f"max_response_bytes ({max_bytes}) for {safe_url}",
                url=safe_url,
                reason="max_bytes_exceeded",
                status_code=status_code,
            )

    if enc in ("", "identity"):
        chunks: list[bytes] = []
        wire_total = 0
        while True:
            chunk = resp.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            wire_total += len(chunk)
            if wire_total > max_bytes:
                raise HttpFetchError(
                    f"Response body exceeded max_response_bytes ({max_bytes}) for {safe_url}",
                    url=safe_url,
                    reason="max_bytes_exceeded",
                    status_code=status_code,
                )
            chunks.append(chunk)
        return b"".join(chunks), wire_total

    if enc in ("gzip", "x-gzip", "deflate"):
        is_gzip = enc in ("gzip", "x-gzip")
        decomp: Any = (
            zlib.decompressobj(16 + zlib.MAX_WBITS)
            if is_gzip
            else zlib.decompressobj(zlib.MAX_WBITS)
        )
        first_deflate_chunk = not is_gzip
        out_chunks: list[bytes] = []
        wire_total = 0
        out_total = 0

        try:
            while True:
                chunk = resp.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                wire_total += len(chunk)
                if wire_total > max_bytes:
                    raise HttpFetchError(
                        f"Compressed response exceeded max_response_bytes ({max_bytes}) "
                        f"for {safe_url}",
                        url=safe_url,
                        reason="max_bytes_exceeded",
                        status_code=status_code,
                    )

                allowance = (max_bytes - out_total) + 1
                try:
                    part = decomp.decompress(chunk, allowance)
                except zlib.error:
                    if first_deflate_chunk:
                        # Fallback for raw RFC 1951 deflate streams without zlib header
                        decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                        part = decomp.decompress(chunk, allowance)
                    else:
                        raise
                first_deflate_chunk = False

                out_total += len(part)
                if out_total > max_bytes:
                    raise HttpFetchError(
                        f"Decompressed {enc} stream exceeded max_response_bytes ({max_bytes}) "
                        f"for {safe_url}",
                        url=safe_url,
                        reason="max_bytes_exceeded",
                        status_code=status_code,
                    )
                if part:
                    out_chunks.append(part)

                while decomp.unconsumed_tail:
                    allowance = (max_bytes - out_total) + 1
                    part = decomp.decompress(decomp.unconsumed_tail, allowance)
                    out_total += len(part)
                    if out_total > max_bytes:
                        raise HttpFetchError(
                            f"Decompressed {enc} stream exceeded max_response_bytes ({max_bytes}) "
                            f"for {safe_url}",
                            url=safe_url,
                            reason="max_bytes_exceeded",
                            status_code=status_code,
                        )
                    if part:
                        out_chunks.append(part)

            tail = decomp.flush()
            out_total += len(tail)
            if out_total > max_bytes:
                raise HttpFetchError(
                    f"Decompressed {enc} stream exceeded max_response_bytes ({max_bytes}) "
                    f"for {safe_url}",
                    url=safe_url,
                    reason="max_bytes_exceeded",
                    status_code=status_code,
                )
            if tail:
                out_chunks.append(tail)
        except zlib.error as exc:
            raise HttpFetchError(
                f"Invalid {enc} compressed response from {safe_url}: {exc}",
                url=safe_url,
                reason="http_error",
                status_code=status_code,
            ) from exc

        return b"".join(out_chunks), out_total

    raise HttpFetchError(
        f"Unsupported Content-Encoding {content_encoding!r} from {safe_url}",
        url=safe_url,
        reason="http_error",
        status_code=status_code,
    )


def _decode_text_payload(
    payload: bytes,
    *,
    declared_charset: str | None,
    safe_url: str,
    status_code: int,
) -> str:
    """Reject binary payloads (including NUL bytes) and decode response bytes into normalized LF text."""
    if b"\x00" in payload or is_binary_bytes(payload):
        raise HttpFetchError(
            f"Binary payload rejected (NUL or control bytes detected) from {safe_url}",
            url=safe_url,
            reason="binary_payload",
            status_code=status_code,
        )

    candidates: list[str] = []
    if declared_charset:
        candidates.append(declared_charset)
    for fallback in ("utf-8", "utf-8-sig"):
        if fallback not in candidates:
            candidates.append(fallback)

    text: str | None = None
    for enc in candidates:
        try:
            text = payload.decode(enc)
            break
        except (LookupError, UnicodeDecodeError):
            continue

    if text is None:
        raise HttpFetchError(
            f"Binary or non-UTF8 undecodable payload rejected from {safe_url}",
            url=safe_url,
            reason="binary_payload",
            status_code=status_code,
        )

    return text.replace("\r\n", "\n").replace("\r", "\n")


# ---------------------------------------------------------------------------
# HTML-to-Markdown Converter
# ---------------------------------------------------------------------------

_SUPPRESSED_HTML_TAGS: frozenset[str] = frozenset(
    {"script", "style", "noscript", "svg", "nav", "footer", "head", "template"}
)

_BLOCK_HTML_TAGS: frozenset[str] = frozenset(
    {
        "p",
        "div",
        "section",
        "article",
        "main",
        "header",
        "aside",
        "figure",
        "figcaption",
        "details",
        "summary",
        "dl",
        "dt",
        "dd",
    }
)


def _extract_code_lang(attrs: Sequence[tuple[str, str | None]]) -> str:
    for key, val in attrs:
        if not val:
            continue
        k_low = key.lower()
        if k_low in ("data-lang", "data-language", "lang"):
            cleaned = re.sub(r"[^A-Za-z0-9_+#.-]", "", val.strip())
            if cleaned:
                return cleaned.lower()
        if k_low == "class":
            m = _LANG_CLASS_RE.search(val)
            if m:
                return m.group(1).lower()
    return ""


def _inline_code_span(code_text: str) -> str:
    cleaned = code_text.replace("\n", " ").strip()
    if not cleaned:
        return ""
    max_ticks = 0
    for m in _BACKTICK_RUN_RE.finditer(cleaned):
        max_ticks = max(max_ticks, len(m.group(0)))
    ticks = "`" * (max_ticks + 1)
    if cleaned.startswith("`") or cleaned.endswith("`"):
        return f"{ticks} {cleaned} {ticks}"
    return f"{ticks}{cleaned}{ticks}"


def _fenced_code_block(code_text: str, lang: str) -> str:
    max_ticks = 2
    for m in _BACKTICK_RUN_RE.finditer(code_text):
        max_ticks = max(max_ticks, len(m.group(0)))
    fence = "`" * max(3, max_ticks + 1)
    body = code_text.strip("\n")
    if not body and not code_text.strip():
        return ""
    return f"{fence}{lang}\n{body}\n{fence}"


def _collapse_inline_ws(text: str) -> str:
    return re.sub(r"[ \t\n]+", " ", text)


class _HtmlToMarkdownParser(html.parser.HTMLParser):
    """Zero-dependency HTML5-to-Markdown structural extractor."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.suppressed_stack: list[str] = []

        self.in_pre = False
        self.pre_lang = ""
        self.pre_buf: list[str] = []

        self.in_code = False
        self.code_buf: list[str] = []

        self.heading_level = 0
        self.heading_buf: list[str] = []

        self.in_link = False
        self.link_href = ""
        self.link_buf: list[str] = []

        self.in_table = False
        self.table_rows: list[list[str]] = []
        self.current_row: list[str] | None = None
        self.in_cell = False
        self.cell_buf: list[str] = []

        self.list_stack: list[tuple[str, int]] = []
        self.blockquote_depth = 0

    def _active_inline_buf(self) -> list[str]:
        if self.in_link:
            return self.link_buf
        if self.in_cell:
            return self.cell_buf
        if self.heading_level > 0:
            return self.heading_buf
        return self.out

    def _parent_buf_for_link(self) -> list[str]:
        if self.in_cell:
            return self.cell_buf
        if self.heading_level > 0:
            return self.heading_buf
        return self.out

    @staticmethod
    def _buf_at_line_start(buf: list[str]) -> bool:
        if not buf:
            return True
        last = buf[-1]
        if not last:
            return True
        if last.endswith(("\n", " ", "\t")):
            return True
        return False

    def _append_inline_text(self, raw: str) -> None:
        if not raw:
            return
        collapsed = _collapse_inline_ws(raw)
        if not collapsed:
            return
        buf = self._active_inline_buf()
        if collapsed == " ":
            if not self._buf_at_line_start(buf):
                buf.append(" ")
            return
        if collapsed.startswith(" ") and self._buf_at_line_start(buf):
            collapsed = collapsed.lstrip(" ")
        if collapsed:
            buf.append(collapsed)

    def _ensure_blank_line(self) -> None:
        if not self.out:
            return
        joined_tail = "".join(self.out[-4:])
        stripped = joined_tail.rstrip(" \t")
        if stripped.endswith("\n\n"):
            return
        if stripped.endswith("\n"):
            self.out.append("\n")
        else:
            self.out.append("\n\n")

    def _ensure_newline(self) -> None:
        if not self.out:
            return
        joined_tail = "".join(self.out[-3:])
        if not joined_tail.rstrip(" \t").endswith("\n"):
            self.out.append("\n")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()

        if self.suppressed_stack:
            if t in _SUPPRESSED_HTML_TAGS:
                self.suppressed_stack.append(t)
            return

        if t in _SUPPRESSED_HTML_TAGS:
            self.suppressed_stack.append(t)
            return

        if self.in_pre:
            if t == "code" and not self.pre_lang:
                self.pre_lang = _extract_code_lang(attrs)
            elif t == "br":
                self.pre_buf.append("\n")
            return

        if t == "pre":
            if not self.in_cell:
                self._ensure_blank_line()
            self.in_pre = True
            self.pre_lang = _extract_code_lang(attrs)
            self.pre_buf = []
            return

        if t == "code":
            self.in_code = True
            self.code_buf = []
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6") and not self.in_cell:
            self._ensure_blank_line()
            self.heading_level = int(t[1])
            self.heading_buf = []
            return

        if t == "a":
            href = ""
            for k, v in attrs:
                if k.lower() == "href" and v is not None:
                    href = v.strip()
                    break
            self.in_link = True
            self.link_href = href
            self.link_buf = []
            return

        if t in ("strong", "b"):
            self._active_inline_buf().append("**")
            return

        if t in ("em", "i"):
            self._active_inline_buf().append("*")
            return

        if t == "br":
            if self.in_cell or self.heading_level > 0:
                self._active_inline_buf().append(" ")
            else:
                self.out.append("\n")
            return

        if t == "hr" and not self.in_cell:
            self._ensure_blank_line()
            self.out.append("---\n\n")
            return

        if t == "blockquote" and not self.in_cell:
            self._ensure_blank_line()
            self.blockquote_depth += 1
            self.out.append("> " * self.blockquote_depth)
            return

        if t in ("ul", "ol") and not self.in_cell:
            if not self.list_stack:
                self._ensure_blank_line()
            else:
                self._ensure_newline()
            self.list_stack.append((t, 0))
            return

        if t == "li":
            if self.in_cell:
                if self.cell_buf and not self._buf_at_line_start(self.cell_buf):
                    self.cell_buf.append("; ")
                return
            self._ensure_newline()
            if self.list_stack:
                kind, idx = self.list_stack[-1]
                idx += 1
                self.list_stack[-1] = (kind, idx)
                indent = "  " * (len(self.list_stack) - 1)
                marker = f"{idx}. " if kind == "ol" else "- "
            else:
                indent = ""
                marker = "- "
            self.out.append(f"{indent}{marker}")
            return

        if t == "table" and not self.in_table:
            self._ensure_blank_line()
            self.in_table = True
            self.table_rows = []
            self.current_row = None
            return

        if t == "tr" and self.in_table:
            self.current_row = []
            return

        if t in ("th", "td") and self.in_table:
            if self.current_row is None:
                self.current_row = []
            self.in_cell = True
            self.cell_buf = []
            return

        if t in _BLOCK_HTML_TAGS and not self.in_cell:
            if self.list_stack:
                self._ensure_newline()
            else:
                self._ensure_blank_line()

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()

        if self.suppressed_stack:
            if t in _SUPPRESSED_HTML_TAGS and t in self.suppressed_stack:
                while self.suppressed_stack:
                    popped = self.suppressed_stack.pop()
                    if popped == t:
                        break
            return

        if self.in_pre:
            if t == "pre":
                raw_code = "".join(self.pre_buf)
                self.in_pre = False
                if self.in_cell:
                    span = _inline_code_span(raw_code)
                    if span:
                        self.cell_buf.append(span)
                else:
                    block = _fenced_code_block(raw_code, self.pre_lang)
                    if block:
                        self._ensure_blank_line()
                        self.out.append(block)
                        self.out.append("\n\n")
                self.pre_buf = []
                self.pre_lang = ""
            return

        if self.in_code and t == "code":
            raw_inline = "".join(self.code_buf)
            self.in_code = False
            self.code_buf = []
            span = _inline_code_span(raw_inline)
            if span:
                self._active_inline_buf().append(span)
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6") and self.heading_level > 0:
            title = _collapse_inline_ws("".join(self.heading_buf)).strip()
            lvl = self.heading_level
            self.heading_level = 0
            self.heading_buf = []
            if title:
                self._ensure_blank_line()
                self.out.append(f"{'#' * lvl} {title}\n\n")
            return

        if t == "a" and self.in_link:
            label = _collapse_inline_ws("".join(self.link_buf)).strip()
            href = self.link_href
            self.in_link = False
            self.link_href = ""
            self.link_buf = []
            target_buf = self._parent_buf_for_link()
            lower_href = href.lower()
            is_unsafe_href = lower_href.startswith(("javascript:", "vbscript:", "data:"))
            if href and not is_unsafe_href:
                disp = label or href
                target_buf.append(f"[{disp}]({href})")
            elif label:
                target_buf.append(label)
            return

        if t in ("strong", "b"):
            self._active_inline_buf().append("**")
            return

        if t in ("em", "i"):
            self._active_inline_buf().append("*")
            return

        if t == "blockquote" and self.blockquote_depth > 0:
            self.blockquote_depth -= 1
            self._ensure_blank_line()
            return

        if t in ("ul", "ol") and self.list_stack:
            self.list_stack.pop()
            if not self.list_stack:
                self._ensure_blank_line()
            else:
                self._ensure_newline()
            return

        if t == "li" and not self.in_cell:
            self._ensure_newline()
            return

        if t in ("th", "td") and self.in_cell:
            cell_text = _collapse_inline_ws("".join(self.cell_buf)).strip()
            cell_text = cell_text.replace("|", r"\|")
            self.in_cell = False
            self.cell_buf = []
            if self.current_row is not None:
                self.current_row.append(cell_text)
            return

        if t == "tr" and self.in_table:
            if self.current_row is not None and any(c for c in self.current_row):
                self.table_rows.append(self.current_row)
            self.current_row = None
            return

        if t == "table" and self.in_table:
            self.in_table = False
            rendered_table = _format_markdown_table(self.table_rows)
            self.table_rows = []
            self.current_row = None
            if rendered_table:
                self._ensure_blank_line()
                self.out.append(rendered_table)
                self.out.append("\n\n")
            return

        if t in _BLOCK_HTML_TAGS and not self.in_cell:
            if self.list_stack:
                self._ensure_newline()
            else:
                self._ensure_blank_line()

    def handle_data(self, data: str) -> None:
        if self.suppressed_stack:
            return
        if self.in_pre:
            self.pre_buf.append(data)
            return
        if self.in_code:
            self.code_buf.append(data)
            return
        self._append_inline_text(data)


def _format_markdown_table(rows: Sequence[Sequence[str]]) -> str:
    if not rows:
        return ""
    col_count = max(len(r) for r in rows)
    if col_count == 0:
        return ""
    padded_rows = [list(r) + [""] * (col_count - len(r)) for r in rows]
    lines: list[str] = [
        "| " + " | ".join(padded_rows[0]) + " |",
        "| " + " | ".join(["---"] * col_count) + " |",
    ]
    for row in padded_rows[1:]:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def html_to_markdown(html_text: str) -> str:
    """Convert an HTML document into clean, noise-stripped Markdown using stdlib HTMLParser."""
    if not html_text or not html_text.strip():
        return ""

    parser = _HtmlToMarkdownParser()
    parser.feed(html_text)
    parser.close()

    raw_md = "".join(parser.out).replace("\r\n", "\n").replace("\r", "\n")

    # Trim trailing horizontal spaces outside fenced code blocks and collapse excess blank lines
    cleaned_lines: list[str] = []
    in_fence = False
    fence_marker = ""
    blank_streak = 0

    for line in raw_md.split("\n"):
        stripped_leading = line.lstrip(" ")
        if not in_fence and stripped_leading.startswith("```"):
            ticks_len = len(stripped_leading) - len(stripped_leading.lstrip("`"))
            in_fence = True
            fence_marker = "`" * ticks_len
            blank_streak = 0
            cleaned_lines.append(line.rstrip())
            continue
        if in_fence:
            if stripped_leading.rstrip() == fence_marker:
                in_fence = False
                fence_marker = ""
                cleaned_lines.append(stripped_leading.rstrip())
            else:
                cleaned_lines.append(line)
            continue

        rstripped = line.rstrip(" \t")
        if not rstripped:
            blank_streak += 1
            if blank_streak <= 1 and cleaned_lines:
                cleaned_lines.append("")
        else:
            blank_streak = 0
            cleaned_lines.append(rstripped)

    while cleaned_lines and not cleaned_lines[-1]:
        cleaned_lines.pop()

    if not cleaned_lines:
        return ""
    return "\n".join(cleaned_lines) + "\n"


# ---------------------------------------------------------------------------
# JSON Depth Guard & Optional json_limits Integration + Built-in Fallback
# ---------------------------------------------------------------------------


def _scan_json_nesting_depth(text: str, max_depth: int = _FALLBACK_MAX_JSON_DEPTH) -> bool:
    """Iteratively verify JSON bracket depth <= max_depth so json.loads never hits RecursionError."""
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    return False
            elif ch in ("}", "]"):
                depth = max(0, depth - 1)
    return True


def _fallback_compact_json_node(
    node: Any,
    *,
    depth: int = 0,
    max_depth: int = 20,
    max_array_items: int = 10,
    max_keys: int = 100,
    max_str_chars: int = 400,
    vector_min_len: int = 24,
) -> Any:
    """Stdlib schema-preserving JSON compactor fallback when ctxpack.json_limits is absent."""
    if node is None or isinstance(node, (bool, int, float)):
        return node

    if isinstance(node, str):
        if len(node) > max_str_chars:
            omitted_chars = len(node) - max_str_chars
            return f"{node[:max_str_chars]}... [+{omitted_chars} chars truncated]"
        return node

    if depth >= max_depth:
        if isinstance(node, list):
            return {"__ctxpack_max_depth__": f"array[{len(node)}]"}
        if isinstance(node, dict):
            return {"__ctxpack_max_depth__": f"object[{len(node)}]"}
        return str(node)

    if isinstance(node, list):
        if len(node) >= vector_min_len and all(
            isinstance(x, (int, float)) and not isinstance(x, bool) for x in node
        ):
            head = [round(float(x), 6) if isinstance(x, float) else x for x in node[:4]]
            return {
                "__ctxpack_vector__": f"float[{len(node)}]",
                "min": round(float(min(node)), 6),
                "max": round(float(max(node)), 6),
                "head": head,
            }

        if len(node) > max_array_items:
            keep_head = max(1, max_array_items - 1)
            compacted_items = [
                _fallback_compact_json_node(
                    item,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_array_items=max_array_items,
                    max_keys=max_keys,
                    max_str_chars=max_str_chars,
                    vector_min_len=vector_min_len,
                )
                for item in node[:keep_head]
            ]
            omitted = len(node) - (keep_head + 1)
            compacted_items.append({"__ctxpack_truncated_items__": omitted})
            compacted_items.append(
                _fallback_compact_json_node(
                    node[-1],
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_array_items=max_array_items,
                    max_keys=max_keys,
                    max_str_chars=max_str_chars,
                    vector_min_len=vector_min_len,
                )
            )
            return compacted_items

        return [
            _fallback_compact_json_node(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                max_array_items=max_array_items,
                max_keys=max_keys,
                max_str_chars=max_str_chars,
                vector_min_len=vector_min_len,
            )
            for item in node
        ]

    if isinstance(node, dict):
        keys = list(node.keys())
        if len(keys) > max_keys:
            prio_set = set(_PRIORITY_JSON_KEYS)
            prioritized = [k for k in _PRIORITY_JSON_KEYS if k in node]
            prioritized.extend(k for k in keys if k not in prio_set)
            kept_keys = prioritized[:max_keys]
            omitted_keys = len(keys) - len(kept_keys)
            out_dict = {
                str(k): _fallback_compact_json_node(
                    node[k],
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_array_items=max_array_items,
                    max_keys=max_keys,
                    max_str_chars=max_str_chars,
                    vector_min_len=vector_min_len,
                )
                for k in kept_keys
            }
            out_dict["__ctxpack_truncated_keys__"] = omitted_keys
            return out_dict

        return {
            str(k): _fallback_compact_json_node(
                v,
                depth=depth + 1,
                max_depth=max_depth,
                max_array_items=max_array_items,
                max_keys=max_keys,
                max_str_chars=max_str_chars,
                vector_min_len=vector_min_len,
            )
            for k, v in node.items()
        }

    return node


def _process_json_payload(text: str, *, compact: bool, is_jsonl: bool) -> str:
    """Pretty-print or schema-compact a JSON/JSONL payload safely without risking RecursionError."""
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return text

    if compact:
        try:
            from ctxpack.json_limits import compact_json_text as _jl_compact
        except Exception:
            _jl_compact = None

        if _jl_compact is not None:
            try:
                res = _jl_compact(stripped, is_jsonl=is_jsonl, redact=False, indent=2)
                content = str(res.content)
                return content if content.endswith("\n") else content + "\n"
            except ValueError:
                # If deep-nested bomb or malformed JSON triggered JsonLimitExceededError,
                # check nesting depth before attempting any stdlib parse.
                if not _scan_json_nesting_depth(stripped):
                    return "[ctxpack: JSON payload exceeded maximum safe nesting depth]\n"
                return text if text.endswith("\n") else text + "\n"

    if not _scan_json_nesting_depth(stripped):
        return "[ctxpack: JSON payload exceeded maximum safe nesting depth]\n"

    if is_jsonl:
        out_records: list[str] = []
        raw_lines = [ln for ln in stripped.splitlines() if ln.strip()]
        max_records = 20 if compact else len(raw_lines)
        for line in raw_lines[:max_records]:
            try:
                parsed_line = json.loads(line)
            except json.JSONDecodeError:
                return text if text.endswith("\n") else text + "\n"
            if compact:
                parsed_line = _fallback_compact_json_node(parsed_line)
            out_records.append(json.dumps(parsed_line, ensure_ascii=False))
        if compact and len(raw_lines) > max_records:
            out_records.append(
                json.dumps({"__ctxpack_truncated_records__": len(raw_lines) - max_records})
            )
        return "\n".join(out_records) + "\n"

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return text if text.endswith("\n") else text + "\n"

    if compact:
        parsed = _fallback_compact_json_node(parsed)

    return json.dumps(parsed, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Virtual Path & Content Classification
# ---------------------------------------------------------------------------


def _is_json_response(mime: str, url_path: str) -> tuple[bool, bool]:
    """Return (is_json, is_jsonl) from Content-Type MIME and URL path."""
    lower_path = url_path.lower()
    if mime in ("application/jsonl", "application/ndjson", "application/x-ndjson") or lower_path.endswith(
        (".jsonl", ".ndjson")
    ):
        return True, True
    if mime in ("application/json", "text/json") or mime.endswith("+json"):
        return True, False
    if mime in ("", "text/plain") and lower_path.endswith((".json", ".jsonc")):
        return True, False
    return False, False


def _is_html_response(mime: str, url_path: str, text_head: str) -> bool:
    if mime in ("text/html", "application/xhtml+xml"):
        return True
    if mime in ("", "text/plain") and url_path.lower().endswith((".html", ".htm")):
        sample = text_head.lstrip()[:256].lower()
        if sample.startswith(("<!doctype html", "<html", "<head", "<body")):
            return True
    return False


def _build_virtual_path_and_language(
    final_url: str,
    *,
    mime: str,
    converted_html: bool,
    is_json: bool,
    is_jsonl: bool,
) -> tuple[str, str]:
    """Construct a clean POSIX virtual_path (e.g. 'https/api.example.com/openapi.json') and language."""
    parts = urllib.parse.urlsplit(final_url)
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "remote").lower().strip("[]").replace(":", "_")

    raw_segments = [
        urllib.parse.unquote(seg)
        for seg in parts.path.split("/")
        if seg and seg not in (".", "..")
    ]
    safe_segments = [
        _SAFE_PATH_CHAR_RE.sub("_", seg).strip("_") or "item" for seg in raw_segments
    ]
    if not safe_segments or parts.path.endswith("/"):
        safe_segments.append("index")

    leaf = safe_segments[-1]
    has_ext = "." in leaf and not leaf.startswith(".")

    if converted_html:
        if leaf.lower().endswith((".html", ".htm")):
            dot = leaf.rfind(".")
            safe_segments[-1] = leaf[:dot] + ".md"
        elif not leaf.lower().endswith(".md"):
            safe_segments[-1] = leaf + ".md"
        vpath = f"{scheme}/{host}/" + "/".join(safe_segments)
        return vpath, "Markdown"

    if is_json:
        target_ext = ".jsonl" if is_jsonl else ".json"
        if not leaf.lower().endswith((".json", ".jsonc", ".jsonl", ".ndjson")):
            safe_segments[-1] = leaf + target_ext
        vpath = f"{scheme}/{host}/" + "/".join(safe_segments)
        return vpath, "JSON"

    inferred_lang = detect_language("/".join(safe_segments))
    if inferred_lang == "Text":
        if mime in _LANGUAGE_BY_MIME:
            inferred_lang = _LANGUAGE_BY_MIME[mime]
        elif mime.endswith("+xml"):
            inferred_lang = "XML"

    if not has_ext and inferred_lang in _EXTENSION_BY_LANGUAGE:
        safe_segments[-1] = leaf + _EXTENSION_BY_LANGUAGE[inferred_lang]

    vpath = f"{scheme}/{host}/" + "/".join(safe_segments)
    return vpath, inferred_lang


# ---------------------------------------------------------------------------
# Public Fetch & Pack APIs
# ---------------------------------------------------------------------------


def _fetch_url_context_internal(
    url: str,
    *,
    limits: HttpFetchLimits | None = None,
    headers: Mapping[str, str] | None = None,
    compact_json: bool = True,
    redact_content: bool = True,
    mask_urls: bool = True,
    resolver: HostResolver | None = None,
) -> tuple[FetchedResource, int]:
    """Internal fetch implementation returning (FetchedResource, url_query_redactions)."""
    eff_limits = limits or HttpFetchLimits()
    raw_input_url = url.strip()
    safe_input_url, input_url_masks = _sanitize_url_with_count(raw_input_url)

    normalized_url = normalize_source_url(raw_input_url)
    initial_ips = validate_url_target(
        normalized_url,
        limits=eff_limits,
        resolver=resolver,
    )

    init_parts = urllib.parse.urlsplit(normalized_url)
    pinned_ips: dict[tuple[str, int], list[str]] = {
        (
            (init_parts.hostname or "").split("%", 1)[0].lower().rstrip("."),
            _effective_port(init_parts),
        ): initial_ips
    }

    req_headers: dict[str, str] = {
        "User-Agent": eff_limits.user_agent,
        "Accept": "text/markdown, text/plain, application/json, text/html;q=0.9, */*;q=0.5",
        "Accept-Encoding": "gzip, deflate",
    }
    if headers:
        lower_existing = {k.lower(): k for k in req_headers}
        for hk, hv in headers.items():
            if "\r" in hk or "\n" in hk or "\x00" in hk or "\r" in hv or "\n" in hv or "\x00" in hv:
                raise HttpFetchError(
                    f"HTTP request header contains illegal control characters for {safe_input_url}",
                    url=safe_input_url,
                    reason="invalid_url",
                )
            clean_hk = hk.strip()
            if not clean_hk:
                raise HttpFetchError(
                    f"HTTP request header name must not be empty for {safe_input_url}",
                    url=safe_input_url,
                    reason="invalid_url",
                )
            prev_key = lower_existing.get(clean_hk.lower())
            if prev_key is not None and prev_key != clean_hk:
                del req_headers[prev_key]
            req_headers[clean_hk] = hv
            lower_existing[clean_hk.lower()] = clean_hk

    redirect_handler = _SafeRedirectHandler(
        initial_url=normalized_url,
        limits=eff_limits,
        resolver=resolver,
        pinned_ips=pinned_ips,
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(pinned_ips),
        _PinnedHTTPSHandler(pinned_ips),
        redirect_handler,
    )
    request = urllib.request.Request(normalized_url, headers=req_headers, method="GET")

    try:
        resp = opener.open(request, timeout=eff_limits.timeout_sec)
    except HttpFetchError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        err_url = sanitize_display_url(redirect_handler.final_url or normalized_url)
        raise HttpFetchError(
            f"HTTP {exc.code} {exc.reason} while fetching {err_url}",
            url=err_url,
            reason="http_error",
            status_code=int(exc.code),
        ) from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, HttpFetchError):
            raise exc.reason from exc
        err_url = sanitize_display_url(redirect_handler.final_url or normalized_url)
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            raise HttpFetchError(
                f"Timed out after {eff_limits.timeout_sec}s while fetching {err_url}",
                url=err_url,
                reason="timeout",
            ) from exc
        raise HttpFetchError(
            f"Network error while fetching {err_url}: {exc.reason}",
            url=err_url,
            reason="http_error",
        ) from exc
    except (TimeoutError, socket.timeout) as exc:
        err_url = sanitize_display_url(redirect_handler.final_url or normalized_url)
        raise HttpFetchError(
            f"Timed out after {eff_limits.timeout_sec}s while fetching {err_url}",
            url=err_url,
            reason="timeout",
        ) from exc
    except OSError as exc:
        err_url = sanitize_display_url(redirect_handler.final_url or normalized_url)
        raise HttpFetchError(
            f"Transport error while fetching {err_url}: {exc}",
            url=err_url,
            reason="http_error",
        ) from exc

    with resp:
        status_code = int(getattr(resp, "status", None) or resp.getcode() or 200)
        actual_final_url = redirect_handler.final_url or getattr(resp, "url", normalized_url)
        safe_final_url, final_url_masks = _sanitize_url_with_count(actual_final_url)

        resp_headers = resp.headers
        raw_ct = resp_headers.get("Content-Type", "") or ""
        mime, declared_charset = _parse_content_type(raw_ct)

        if _is_binary_mime(mime):
            raise HttpFetchError(
                f"Binary Content-Type {mime!r} rejected from {safe_final_url}",
                url=safe_final_url,
                reason="binary_payload",
                status_code=status_code,
            )

        content_encoding = resp_headers.get("Content-Encoding", "") or ""
        content_length_hdr = resp_headers.get("Content-Length")

        payload_bytes, raw_byte_count = _read_bounded_response_bytes(
            resp,
            max_bytes=eff_limits.max_response_bytes,
            content_encoding=content_encoding,
            content_length_hdr=content_length_hdr,
            safe_url=safe_final_url,
            status_code=status_code,
        )

    decoded_text = _decode_text_payload(
        payload_bytes,
        declared_charset=declared_charset,
        safe_url=safe_final_url,
        status_code=status_code,
    )

    final_path = urllib.parse.urlsplit(actual_final_url).path
    is_json, is_jsonl = _is_json_response(mime, final_path)
    is_html = False if is_json else _is_html_response(mime, final_path, decoded_text[:512])

    if is_html:
        transformed = html_to_markdown(decoded_text)
    elif is_json:
        transformed = _process_json_payload(
            decoded_text,
            compact=compact_json,
            is_jsonl=is_jsonl,
        )
    else:
        transformed = decoded_text

    virtual_path, language = _build_virtual_path_and_language(
        actual_final_url,
        mime=mime,
        converted_html=is_html,
        is_json=is_json,
        is_jsonl=is_jsonl,
    )

    url_mask_count = max(input_url_masks, final_url_masks) if mask_urls else 0
    inline_url_masks = 0
    content_redactions = 0

    if mask_urls:
        transformed, inline_url_masks = _mask_inline_urls_in_text(transformed)

    if redact_content:
        red = redact_secrets(transformed, file_path=virtual_path)
        transformed = red.text
        content_redactions = red.total_count

    total_redactions = content_redactions + url_mask_count + inline_url_masks
    tok_count = estimate_file_tokens(virtual_path, transformed, language)

    display_in_url = safe_input_url if mask_urls else raw_input_url
    display_final_url = safe_final_url if mask_urls else actual_final_url

    resource = FetchedResource(
        url=display_in_url,
        final_url=display_final_url,
        virtual_path=virtual_path,
        content_type=mime or "text/plain",
        language=language,
        content=transformed,
        raw_bytes=raw_byte_count,
        tokens=tok_count,
        status_code=status_code,
        redaction_count=total_redactions,
    )
    return resource, (url_mask_count + inline_url_masks)


def fetch_url_context(
    url: str,
    *,
    limits: HttpFetchLimits | None = None,
    headers: dict[str, str] | None = None,
    compact_json: bool = True,
    redact: bool = True,
    resolver: HostResolver | None = None,
) -> FetchedResource:
    """Fetch a single remote URL with SSRF, redirect, streaming byte-cap, and secret-redaction guards."""
    resource, _ = _fetch_url_context_internal(
        url,
        limits=limits,
        headers=headers,
        compact_json=compact_json,
        redact_content=redact,
        mask_urls=redact,
        resolver=resolver,
    )
    return resource


def _deduplicate_virtual_path(vpath: str, used: set[str]) -> str:
    if vpath not in used:
        used.add(vpath)
        return vpath
    dot_idx = vpath.rfind(".")
    slash_idx = vpath.rfind("/")
    if dot_idx > slash_idx:
        stem = vpath[:dot_idx]
        ext = vpath[dot_idx:]
    else:
        stem = vpath
        ext = ""
    counter = 2
    while True:
        candidate = f"{stem}_{counter}{ext}"
        if candidate not in used:
            used.add(candidate)
            return candidate
        counter += 1


def pack_urls(
    urls: Sequence[str],
    *,
    budget: int | None = None,
    limits: HttpFetchLimits | None = None,
    headers: dict[str, str] | None = None,
    auto_skeleton: bool = True,
    redact: bool = True,
    output_format: Literal["markdown", "xml", "json"] = "markdown",
    resolver: HostResolver | None = None,
) -> PackResult:
    """Fetch up to limits.max_urls remote URLs and pack them into a token-budgeted context bundle."""
    if budget is not None and budget <= 0:
        raise ValueError("Token budget must be a positive integer")

    eff_limits = limits or HttpFetchLimits()
    if len(urls) > eff_limits.max_urls:
        first_safe = sanitize_display_url(urls[0]) if urls else ""
        raise HttpFetchError(
            f"Requested {len(urls)} URLs, exceeding max_urls limit ({eff_limits.max_urls})",
            url=first_safe,
            reason="too_many_urls",
        )

    fmt: BundleFormat = output_format
    if not urls:
        return pack_files(
            [],
            root_name="remote-context",
            options=PackOptions(
                budget=budget,
                auto_skeleton=auto_skeleton,
                redact=redact,
                output_format=fmt,
            ),
        )

    scanned_files: list[ScannedFile] = []
    extra_url_masks_by_path: dict[str, int] = {}
    used_paths: set[str] = set()
    base_ts = time.time()

    for idx, target_url in enumerate(urls):
        # Defer redact_secrets to pack_files so PackResult.redactions_by_kind and entry
        # telemetry stay 100% accurate, while still masking URL query secrets here.
        res, url_masks = _fetch_url_context_internal(
            target_url,
            limits=eff_limits,
            headers=headers,
            compact_json=True,
            redact_content=False,
            mask_urls=redact,
            resolver=resolver,
        )
        unique_vpath = _deduplicate_virtual_path(res.virtual_path, used_paths)
        res.virtual_path = unique_vpath
        # Preserve caller URL order subtly via descending mtime tie-break
        scanned_files.append(res.to_scanned_file(mtime=base_ts - (idx * 0.01)))
        if url_masks > 0:
            extra_url_masks_by_path[unique_vpath] = url_masks

    result = pack_files(
        scanned_files,
        root_name="remote-context",
        options=PackOptions(
            budget=budget,
            auto_skeleton=auto_skeleton,
            redact=redact,
            output_format=fmt,
        ),
    )

    if extra_url_masks_by_path:
        included_extra = 0
        for entry in result.entries:
            add_cnt = extra_url_masks_by_path.get(entry.rel_path, 0)
            if add_cnt > 0:
                entry.redaction_count += add_cnt
                included_extra += add_cnt
        total_extra = sum(extra_url_masks_by_path.values())
        if total_extra > 0:
            result.redactions_by_kind["URL_QUERY_SECRET"] = (
                result.redactions_by_kind.get("URL_QUERY_SECRET", 0) + total_extra
            )
            result.redaction_count += included_extra if budget is not None else total_extra
            result.rendered = format_bundle(
                result.root_name,
                result.entries,
                result.omitted_files,
                output_format=result.output_format,
                budget=result.budget,
                redaction_count=sum(e.redaction_count for e in result.entries),
                redactions_by_kind=result.redactions_by_kind,
                repo_map=result.repo_map,
            )

    return result
