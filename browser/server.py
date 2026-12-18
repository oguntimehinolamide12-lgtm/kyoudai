"""Kyoudai Browser v2 server.

Python standard library only. Serves the browser shell from /browser/,
exposes search / read / suggest / framecheck APIs, and provides an
in-memory agent-cursor command queue for external drivers.

Outbound fetches are guarded by _egress_guard and DNS pinning via
_pinned_fetch. Failures never fall back: policy failures raise
EgressDenied and pinned connect/TLS failures also fail closed
(recorded in PIN_FAILURES). There is no legacy-opener fallback.

Auth note: the /api/agent-cursor and /api/read endpoints are
intentionally unauthenticated in this pass — the server binds
loopback only (HOST below). Adding token auth is out of scope here.
"""

import gzip
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
PORT = 7613

BROWSER_DIR = Path(__file__).resolve().parent
ROOT_DIR = BROWSER_DIR.parent

MAX_READ_BYTES = 50 * 1024 * 1024
AGENT_CURSOR_CAP = 50

# Pinned-connect/TLS failures are recorded here and fail closed (the
# fetch raises); no legacy opener is ever used as a fallback.
PIN_FAILURES = []
# Kept (always empty) for import compatibility with older callers/tests:
# the legacy fallback that used to append here has been removed.
PIN_FALLBACKS = []

_AGENT_LOCK = threading.Lock()
_AGENT_SEQ = 0
_AGENT_COMMANDS = []

_DDG_LOCK = threading.Lock()
_DDG_COOKIE = ""
_DDG_COOKIE_AT = 0.0

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip",
    "Connection": "close",
}

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}
_BLOCK_TAGS = {
    "address", "article", "aside", "blockquote", "dd", "div", "dl",
    "dt", "fieldset", "figcaption", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li",
    "main", "nav", "ol", "p", "pre", "section", "table", "tr", "ul",
}
_SKIP_TAGS = {"script", "style", "noscript", "template", "svg"}


class EgressDenied(ValueError):
    """Raised when a URL is not allowed by the egress policy."""


# ---------------------------------------------------------------------------
# Egress policy and DNS pinning
# ---------------------------------------------------------------------------

_EXPLICIT_NONPUBLIC_NETS = []
for _cidr in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "255.255.255.255/32",
    "::/128", "::1/128", "64:ff9b:1::/48", "100::/64",
    "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
):
    try:
        _EXPLICIT_NONPUBLIC_NETS.append(ipaddress.ip_network(_cidr))
    except ValueError:
        pass


def _is_public_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip().strip("[]"))
    except (ValueError, AttributeError):
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        # v4-mapped addresses are denied outright.
        if ip.ipv4_mapped is not None:
            return False
    for net in _EXPLICIT_NONPUBLIC_NETS:
        if ip.version == net.version and ip in net:
            return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False
    return True


def _is_denied_hostname(hostname):
    host = str(hostname or "").strip().lower().rstrip(".")
    if not host:
        return True
    if host == "localhost":
        return True
    if host.endswith(".localhost"):
        return True
    if host.endswith(".local"):
        return True
    if host.endswith(".internal"):
        return True
    return False


def _resolve_all(hostname, port):
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise EgressDenied(
            "egress denied: unresolved host %s (%s)" % (hostname, exc)
        ) from exc
    ips = []
    for info in infos:
        try:
            sockaddr = info[4]
            ip = str(sockaddr[0])
        except Exception:
            continue
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise EgressDenied("egress denied: unresolved host %s" % hostname)
    return ips


def _resolve_public(hostname, port=None):
    """Return the first public IP for hostname.

    Raises EgressDenied on denied hostnames, unresolved hosts, and
    when every resolution is non-public.
    """
    if _is_denied_hostname(hostname):
        raise EgressDenied(
            "egress denied: host %s is not a public host" % hostname
        )
    if port is None:
        port = 443
    # IP literal fast path.
    try:
        ip = ipaddress.ip_address(str(hostname).strip().strip("[]"))
        if _is_public_ip(str(ip)):
            return str(ip)
        raise EgressDenied(
            "egress denied: %s is a non-public address" % hostname
        )
    except EgressDenied:
        raise
    except ValueError:
        pass
    ips = _resolve_all(hostname, port)
    for ip in ips:
        if _is_public_ip(ip):
            return ip
    raise EgressDenied(
        "egress denied: %s resolves only to non-public addresses (%s)"
        % (hostname, ", ".join(ips))
    )


def _egress_guard(url):
    """Deny non-public targets before any outbound fetch.

    Raises EgressDenied for non-http(s) schemes, denied hostnames
    (localhost / .local / .internal), unresolved hosts, and any
    resolution that is private, loopback, link-local, multicast,
    reserved, CGNAT, ULA, or v4-mapped.
    """
    if url is None or not str(url).strip():
        raise EgressDenied("egress denied: missing url")
    parsed = urllib.parse.urlparse(str(url).strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise EgressDenied(
            "egress denied: unsupported scheme %r" % (parsed.scheme or "")
        )
    hostname = parsed.hostname
    if not hostname:
        raise EgressDenied("egress denied: missing host in url %s" % url)
    if _is_denied_hostname(hostname):
        raise EgressDenied(
            "egress denied: host %s is not a public host" % hostname
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise EgressDenied(
            "egress denied: invalid port in url %s" % url
        ) from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    # IP literals do not need DNS.
    try:
        literal = ipaddress.ip_address(hostname.strip().strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public_ip(str(literal)):
            raise EgressDenied(
                "egress denied: %s is a non-public address" % hostname
            )
        return None
    ips = _resolve_all(hostname, port)
    for ip in ips:
        if not _is_public_ip(ip):
            raise EgressDenied(
                "egress denied: %s resolves to non-public address %s"
                % (hostname, ip)
            )
    return None


def _combine_headers(pairs):
    combined = {}
    for key, value in pairs:
        lower_key = str(key).lower()
        if lower_key in combined:
            if lower_key == "set-cookie":
                combined[lower_key] = combined[lower_key] + "\n" + str(value)
            else:
                combined[lower_key] = combined[lower_key] + ", " + str(value)
        else:
            combined[lower_key] = str(value)
    return combined


def _decode_gzip_if_needed(headers, body):
    encoding = str(headers.get("content-encoding", "")).lower()
    if "gzip" in encoding and body:
        try:
            import io
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz:
                out = gz.read(50 * 1024 * 1024 + 1)
            if len(out) > 50 * 1024 * 1024:
                raise ValueError("gzip body exceeds 50MiB decompressed cap")
            return out
        except ValueError:
            raise
        except Exception:
            return body
    return body


def _pinned_fetch(url, headers=None, timeout=20, method="GET", body=None):
    """Fetch url pinned to a resolved public IP.

    Connects to the IP from _resolve_public with SNI and certificate
    verification against the original hostname. Redirects (<=6) are
    followed manually, re-resolving and re-checking egress on every
    hop. Only http/https are allowed. Policy failures (egress,
    unresolved) raise EgressDenied; connect/TLS errors also fail
    closed (recorded in PIN_FAILURES, then RuntimeError) — there is
    no legacy-opener fallback that could bypass DNS pinning.

    Returns (status, headers_dict_lowercase, body_bytes, final_url).
    """
    request_headers = dict(DEFAULT_HEADERS)
    if headers:
        request_headers.update(headers)
    current = str(url)
    for hop in range(7):
        _egress_guard(current)
        parsed = urllib.parse.urlparse(current)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise EgressDenied(
                "egress denied: unsupported scheme %r" % (parsed.scheme or "")
            )
        hostname = parsed.hostname
        if not hostname:
            raise EgressDenied("egress denied: missing host in url %s" % current)
        try:
            port = parsed.port
        except ValueError as exc:
            raise EgressDenied(
                "egress denied: invalid port in url %s" % current
            ) from exc
        is_https = scheme == "https"
        if port is None:
            port = 443 if is_https else 80
        ip = _resolve_public(hostname, port)

        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        host_display = hostname
        if ":" in host_display and not host_display.startswith("["):
            host_display = "[" + host_display + "]"
        host_header = host_display
        if not ((is_https and port == 443) or (not is_https and port == 80)):
            host_header = "%s:%d" % (host_display, port)

        lines = [
            "%s %s HTTP/1.1" % (method.upper(), target),
            "Host: %s" % host_header,
        ]
        for key, value in request_headers.items():
            if key.lower() in ("host", "connection"):
                continue
            lines.append("%s: %s" % (key, value))
        if body is not None:
            lines.append("Content-Length: %d" % len(body))
        lines.append("Connection: close")
        raw_request = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace") + (body or b"")

        sock = None
        try:
            raw_sock = socket.create_connection((ip, port), timeout=timeout)
            sock = raw_sock
            raw_sock.settimeout(timeout)
            if is_https:
                context = ssl.create_default_context()
                sock = context.wrap_socket(raw_sock, server_hostname=hostname)
                sock.settimeout(timeout)
            sock.sendall(raw_request)
            response = http.client.HTTPResponse(sock, method=method.upper())
            response.begin()
            status = response.status
            headers_out = _combine_headers(response.getheaders())
            body = response.read(MAX_READ_BYTES + 1)
            try:
                response.close()
            except Exception:
                pass
        except EgressDenied:
            raise
        except Exception as exc:
            PIN_FAILURES.append(
                {"url": current, "error": str(exc), "reason": str(exc)}
            )
            raise RuntimeError(
                "pinned fetch failed for %s: %s" % (current, exc)) from exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        body = _decode_gzip_if_needed(headers_out, body)
        location = headers_out.get("location", "")
        if status in _REDIRECT_STATUSES and location:
            if hop >= 6:
                return status, headers_out, body, current
            # Follow redirects the way a browser navigation does, so the
            # next hop carries the previous URL as its Referer.
            if method.upper() == "POST" and status in (301, 302, 303):
                method = "GET"
                body = None
                for _hk in list(request_headers):
                    if _hk.lower() in ("content-length", "content-type"):
                        request_headers.pop(_hk, None)
            request_headers["Referer"] = current
            current = urllib.parse.urljoin(current, location)
            continue
        return status, headers_out, body, current
    raise RuntimeError("too many redirects while fetching %s" % url)


# ---------------------------------------------------------------------------
# Page state for agent actions: forms/fields/cookies keyed by final URL.
# The pilot fills fields and clicks submit/link refs here; the server
# assembles and submits static HTML forms exactly like a browser would
# for non-JS pages. Credential/payment fields are hard-denied.
# ---------------------------------------------------------------------------
_PAGE_STATE = {}
_DENY_FIELD_RE = re.compile(r"pass|pwd|card|cvv|cvc|ccnum|expiry", re.I)


def _cookie_pairs(headers_out):
    raw = str(headers_out.get("set-cookie", "") or "")
    pairs = {}
    for line in raw.split("\n"):
        kv = line.split(";", 1)[0].strip()
        if "=" in kv:
            k, v = kv.split("=", 1)
            if k.strip():
                pairs[k.strip()] = v.strip()
    return pairs


def _jar_store(jar, url, headers_out):
    if jar is None:
        jar = {}
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    pairs = _cookie_pairs(headers_out)
    if host and pairs:
        jar.setdefault(host, {}).update(pairs)
    return jar


def _jar_header(jar, url):
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    host_jar = (jar or {}).get(host) or {}
    return "; ".join("%s=%s" % (k, v) for k, v in host_jar.items())


def _store_page_state(final_url, parser, jar):
    fields = {}
    for f in parser.fields:
        fields[f["ref"]] = f
    links = {}
    for e in parser.interactive:
        if e.get("kind") == "link" and e.get("ref"):
            links[e["ref"]] = e.get("href", "")
    _PAGE_STATE[final_url] = {
        "url": final_url,
        "forms": parser.forms,
        "fields": fields,
        "links": links,
        "values": {},
        "cookies": jar or {},
    }
    while len(_PAGE_STATE) > 12:
        _PAGE_STATE.pop(next(iter(_PAGE_STATE)))
    return _PAGE_STATE[final_url]


def _field_denied(field):
    """(code, reason) when the agent must never fill/submit this field."""
    ftype = str(field.get("type") or "").lower()
    ac = str(field.get("autocomplete") or "").lower()
    name = str(field.get("name") or "")
    if ftype == "password":
        return "PERMISSION_DENIED", "password fields are never filled by the agent"
    if ac.startswith("cc-") or ac in ("cc-number", "cc-csc", "cc-exp"):
        return "PERMISSION_DENIED", "payment card fields are never filled by the agent"
    if _DENY_FIELD_RE.search(name):
        return "PERMISSION_DENIED", "credential/payment-like field name refused"
    return None


def _empty_observation():
    return {
        "parser": "html.parser",
        "headings": [],
        "interactive": [],
        "opaque_regions": [],
        "counts": {"links": 0, "headings": 0, "interactive": 0,
                   "canvas": 0, "iframe": 0},
    }


def _page_result(final_url, resp_headers, body, status, jar=None):
    """Read-shaped payload for a fetched page (shared by /api/read and
    click navigation/submission). Stores page state for later actions."""
    content_type = str(resp_headers.get("content-type", ""))
    framable, _reason = _framable_from_headers(resp_headers)
    if _is_binary(resp_headers, body, final_url):
        return {
            "url": final_url, "binary": True, "contentType": content_type,
            "title": "", "text": "", "links": [], "framable": False,
            "status": status, "observation": _empty_observation(),
            "forms": [], "fields": [],
        }
    text_content = _decode_body(body, resp_headers)
    main_type = content_type.split(";")[0].strip().lower()
    looks_html = "<" in text_content[:512] and (
        "html" in main_type
        or text_content.lstrip().lower().startswith(("<!doctype", "<html", "<head", "<body"))
    )
    if not looks_html and main_type not in ("text/html", "application/xhtml+xml"):
        if not text_content.lstrip().startswith("<"):
            return {
                "url": final_url, "binary": False, "contentType": content_type,
                "title": "", "text": text_content, "links": [],
                "framable": framable, "status": status,
                "observation": _empty_observation(), "forms": [], "fields": [],
            }
    parser = _PageParser(final_url)
    try:
        parser.feed(text_content)
        parser.close()
    except Exception:
        pass
    title, text, links, observation = parser.result()
    _store_page_state(final_url, parser, jar or {})
    return {
        "url": final_url, "binary": False, "contentType": content_type,
        "title": title, "text": text, "links": links,
        "framable": framable, "status": status, "observation": observation,
        "forms": parser.forms, "fields": parser.fields,
    }

def _decode_body(body, headers=None):
    if body is None:
        return ""
    if isinstance(body, str):
        return body
    headers = headers or {}
    content_type = str(headers.get("content-type", ""))
    charset = None
    match = re.search(r"charset\s*=\s*([^\s;]+)", content_type, re.IGNORECASE)
    if match:
        charset = match.group(1).strip("\"'")
    if charset is None and body:
        head = body[:4096].decode("ascii", "ignore")
        meta_match = re.search(
            r"<meta[^>]+charset\s*=\s*([^\s\"'>]+)", head, re.IGNORECASE
        )
        if meta_match:
            charset = meta_match.group(1).strip("\"'")
    if body.startswith(b"\xef\xbb\xbf"):
        return body.decode("utf-8-sig", "replace")
    if body.startswith(b"\xff\xfe") or body.startswith(b"\xfe\xff"):
        try:
            return body.decode("utf-16", "replace")
        except Exception:
            pass
    if charset:
        try:
            return body.decode(charset, "replace")
        except (LookupError, UnicodeDecodeError):
            pass
    return body.decode("utf-8", "replace")


def _framable_from_headers(headers):
    normalized = {}
    for key, value in (headers or {}).items():
        normalized[str(key).lower()] = str(value)

    csp = normalized.get("content-security-policy", "")
    if csp:
        for directive in csp.split(";"):
            tokens = directive.strip().split()
            if not tokens:
                continue
            if tokens[0].lower() == "frame-ancestors":
                values = [t.strip().strip("'\"").lower() for t in tokens[1:]]
                values = [v for v in values if v]
                if "none" in values:
                    return False, "CSP frame-ancestors 'none'"
                if "*" in values:
                    return True, "CSP frame-ancestors allows *"
                non_self = [
                    v for v in values
                    if v not in ("self",) and not v.startswith("nonce-")
                    and not v.startswith("sha256-")
                    and not v.startswith("sha384-")
                    and not v.startswith("sha512-")
                ]
                if values and all(v == "self" for v in values):
                    return False, "CSP frame-ancestors 'self'"
                if non_self:
                    return True, "CSP frame-ancestors allows " + " ".join(values)
                if values:
                    return False, "CSP frame-ancestors " + " ".join(values)

    xfo = normalized.get("x-frame-options", "").strip()
    if xfo:
        primary = xfo.split(",")[0].strip().upper()
        if primary == "DENY":
            return False, "X-Frame-Options: DENY"
        if primary == "SAMEORIGIN":
            return False, "X-Frame-Options: SAMEORIGIN"
        if primary.startswith("ALLOW-FROM"):
            return False, "X-Frame-Options: ALLOW-FROM is not honored by modern browsers"
        return False, "X-Frame-Options: %s" % xfo

    return True, "no X-Frame-Options or CSP frame-ancestors header"


def _is_binary(headers, body, url):
    content_type = str((headers or {}).get("content-type", "")).lower()
    main_type = content_type.split(";")[0].strip()
    if main_type.startswith("image/"):
        return True
    binary_types = {
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/octet-stream",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "audio/mpeg", "audio/ogg", "audio/wav", "audio/x-wav",
        "video/mp4", "video/webm", "video/ogg", "video/x-msvideo",
        "application/font-woff", "application/font-woff2",
        "font/woff", "font/woff2", "font/ttf", "font/otf",
        "application/x-font-ttf", "application/x-font-otf",
    }
    if main_type in binary_types:
        return True
    if main_type.endswith("+zip"):
        return True

    path = urllib.parse.urlparse(str(url or "")).path.lower()
    binary_exts = (
        ".pdf", ".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar",
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".bmp",
        ".tif", ".tiff", ".svgz",
        ".mp3", ".ogg", ".wav", ".flac", ".m4a",
        ".mp4", ".webm", ".mov", ".avi", ".mkv",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".exe", ".dmg", ".iso", ".bin",
    )
    if path.endswith(binary_exts):
        return True

    if body:
        prefix = body[:16]
        if prefix.startswith(b"%PDF-"):
            return True
        if prefix[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
            return True
        if prefix.startswith(b"\x89PNG\r\n\x1a\n"):
            return True
        if prefix.startswith(b"\xff\xd8\xff"):
            return True
        if prefix.startswith(b"GIF87a") or prefix.startswith(b"GIF89a"):
            return True
        if len(prefix) >= 12 and prefix[:4] == b"RIFF" and prefix[8:12] == b"WEBP":
            return True
        if prefix[:2] == b"\x1f\x8b":
            # A gzip-encoded download, not transport compression, when
            # the response did not declare content-encoding gzip.
            encoding = str((headers or {}).get("content-encoding", "")).lower()
            if "gzip" not in encoding:
                return True
    return False


def _absolute_url(base, href):
    if href is None:
        return ""
    value = str(href).strip()
    if not value:
        return ""
    lowered = value.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        return value
    return urllib.parse.urljoin(str(base or ""), value)


def _collapse_ws(text):
    return re.sub(r"\s+", " ", str(text or "")).strip()


# ---------------------------------------------------------------------------
# Page observation parser
# ---------------------------------------------------------------------------

class _PageParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title = ""
        self._text_parts = []
        self.links = []
        self.headings = []
        self.interactive = []
        self.opaque_regions = []
        self._canvas_count = 0
        self._iframe_count = 0
        self._stack = []
        self._skip_depth = 0
        self._in_head = False
        self._seen_body = False
        self.forms = []
        self.fields = []
        self._form_stack = []
        self._elem_counter = 0

    # -- capture helpers -------------------------------------------------
    def _next_ref(self):
        ref = "e%d" % self._elem_counter
        self._elem_counter += 1
        return ref

    def _cur_form(self):
        return self._form_stack[-1]["index"] if self._form_stack else -1

    def _push(self, tag, kind, href="", level=0, element_type="",
              name="", value="", form=-1, ref=None, selected=False):
        self._stack.append(
            {
                "tag": tag,
                "kind": kind,
                "parts": [],
                "href": href,
                "level": level,
                "type": element_type,
                "name": name,
                "value": value,
                "form": form,
                "ref": ref,
                "selected": selected,
                "options": [],
            }
        )

    def _finalize(self, ctx):
        text = _collapse_ws("".join(ctx["parts"]))
        kind = ctx["kind"]
        if kind == "title":
            if text and not self.title:
                self.title = text
        elif kind == "heading":
            if text:
                self.headings.append({"level": ctx["level"], "text": text})
        elif kind == "link":
            href = ctx["href"]
            if href:
                absolute = _absolute_url(self.base_url, href)
                lowered = absolute.lower()
                if not lowered.startswith(
                    ("javascript:", "data:", "vbscript:")
                ):
                    self.links.append({"text": text, "url": absolute})
                    self.interactive.append(
                        {
                            "kind": "link",
                            "label": text,
                            "href": absolute,
                            "type": "link",
                            "ref": ctx.get("ref") or self._next_ref(),
                            "name": "",
                            "form": ctx.get("form", -1),
                        }
                    )
        elif kind == "button":
            label = text
            ref = ctx.get("ref") or self._next_ref()
            self.interactive.append(
                {
                    "kind": "button",
                    "label": label,
                    "href": "",
                    "type": ctx["type"] or "button",
                    "ref": ref,
                    "name": ctx.get("name", ""),
                    "form": ctx.get("form", -1),
                }
            )
            self.fields.append(
                {
                    "ref": ref,
                    "kind": "button",
                    "name": ctx.get("name", ""),
                    "type": ctx["type"] or "button",
                    "value": ctx.get("value", ""),
                    "checked": False,
                    "disabled": False,
                    "form": ctx.get("form", -1),
                }
            )
        elif kind == "option":
            opt_value = ctx.get("value") or text
            for parent in reversed(self._stack):
                if parent.get("kind") == "select":
                    parent["options"].append(
                        {"value": opt_value, "text": text,
                         "selected": bool(ctx.get("selected"))})
                    break
        elif kind == "textarea":
            ref = ctx.get("ref") or self._next_ref()
            raw_value = "".join(ctx.get("parts") or [])
            self.interactive.append(
                {
                    "kind": "textarea",
                    "label": text,
                    "href": "",
                    "type": "textarea",
                    "ref": ref,
                    "name": ctx.get("name", ""),
                    "form": ctx.get("form", -1),
                }
            )
            self.fields.append(
                {
                    "ref": ref,
                    "kind": "textarea",
                    "name": ctx.get("name", ""),
                    "type": "textarea",
                    "value": raw_value,
                    "checked": False,
                    "disabled": False,
                    "form": ctx.get("form", -1),
                }
            )
        elif kind == "select":
            ref = ctx.get("ref") or self._next_ref()
            options = ctx.get("options") or []
            sel_value = ""
            for opt in options:
                if opt.get("selected"):
                    sel_value = opt.get("value", "")
                    break
            if not sel_value and options:
                sel_value = options[0].get("value", "")
            self.interactive.append(
                {
                    "kind": "select",
                    "label": text,
                    "href": "",
                    "type": "select",
                    "ref": ref,
                    "name": ctx.get("name", ""),
                    "form": ctx.get("form", -1),
                }
            )
            self.fields.append(
                {
                    "ref": ref,
                    "kind": "select",
                    "name": ctx.get("name", ""),
                    "type": "select",
                    "value": sel_value,
                    "options": [o.get("value", "") for o in options],
                    "checked": False,
                    "disabled": False,
                    "form": ctx.get("form", -1),
                }
            )

    def _pop_through(self, tag):
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index]["tag"] == tag:
                closing = self._stack[index:]
                del self._stack[index:]
                for ctx in reversed(closing):
                    self._finalize(ctx)
                return

    def finish(self):
        while self._stack:
            self._finalize(self._stack.pop())

    # -- parser callbacks ------------------------------------------------
    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attr = {}
        for key, value in attrs:
            attr[str(key).lower()] = "" if value is None else str(value)

        if tag == "head":
            self._in_head = True
        if tag == "body":
            self._in_head = False
            self._seen_body = True

        if tag in _SKIP_TAGS:
            self._skip_depth += 1

        if tag in _BLOCK_TAGS:
            self._text_parts.append("\n")

        if tag == "canvas":
            self._canvas_count += 1
            self.opaque_regions.append(
                {
                    "kind": "canvas",
                    "label": _collapse_ws(
                        attr.get("aria-label") or attr.get("id") or attr.get("name") or ""
                    ),
                    "href": "",
                }
            )
        if tag == "iframe":
            self._iframe_count += 1
            self.opaque_regions.append(
                {
                    "kind": "iframe",
                    "label": _collapse_ws(attr.get("title") or attr.get("aria-label") or ""),
                    "href": _absolute_url(self.base_url, attr.get("src", "")),
                }
            )

        if tag == "form":
            _form = {
                "action": _absolute_url(
                    self.base_url, attr.get("action", "") or self.base_url),
                "method": (attr.get("method") or "get").lower(),
                "index": len(self.forms),
            }
            self.forms.append(_form)
            self._form_stack.append(_form)

        if tag == "title":
            self._push(tag, "title")
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._push(tag, "heading", level=int(tag[1]))
        elif tag == "a" and "href" in attr:
            self._push(tag, "link", href=attr.get("href", ""))
        elif tag == "button":
            self._push(tag, "button",
                       element_type=attr.get("type", "button") or "button",
                       name=attr.get("name", ""), value=attr.get("value", ""),
                       form=self._cur_form(), ref=self._next_ref())
        elif tag == "textarea":
            self._push(tag, "textarea", name=attr.get("name", ""),
                       form=self._cur_form(), ref=self._next_ref())
        elif tag == "select":
            self._push(tag, "select", name=attr.get("name", ""),
                       form=self._cur_form(), ref=self._next_ref())
        elif tag == "option":
            self._push(tag, "option", value=attr.get("value") or "",
                       selected=("selected" in attr))
        elif tag in ("div", "span", "li"):
            role = attr.get("role", "").lower()
            if role == "button" or "onclick" in attr or "contenteditable" in attr:
                self._push(tag, "button", element_type="button")

        if tag == "input":
            input_type = (attr.get("type", "text") or "text").lower()
            label = (
                attr.get("aria-label", "")
                or (attr.get("value", "") if input_type in ("submit", "button", "reset") else "")
                or attr.get("name", "")
                or attr.get("id", "")
                or input_type
            )
            _ref = self._next_ref()
            self.interactive.append(
                {
                    "kind": "input",
                    "label": _collapse_ws(label),
                    "href": "",
                    "type": input_type,
                    "ref": _ref,
                    "name": attr.get("name", ""),
                    "form": self._cur_form(),
                }
            )
            self.fields.append(
                {
                    "ref": _ref,
                    "kind": "input",
                    "name": attr.get("name", ""),
                    "type": input_type,
                    "value": attr.get("value", ""),
                    "checked": "checked" in attr,
                    "disabled": "disabled" in attr,
                    "readonly": "readonly" in attr,
                    "autocomplete": attr.get("autocomplete", ""),
                    "form": self._cur_form(),
                }
            )

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "form" and self._form_stack:
            self._form_stack.pop()
        if tag in _BLOCK_TAGS:
            self._text_parts.append("\n")
        self._pop_through(tag)
        if tag in _SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        if tag == "head":
            self._in_head = False

    def handle_data(self, data):
        for ctx in self._stack:
            ctx["parts"].append(data)
        if self._skip_depth > 0:
            return
        if self._in_head and not self._seen_body:
            return
        self._text_parts.append(data)

    def result(self):
        self.finish()
        raw_text = "".join(self._text_parts)
        lines = []
        for line in raw_text.splitlines():
            cleaned = _collapse_ws(line)
            if cleaned:
                lines.append(cleaned)
        text = "\n".join(lines)
        observation = {
            "parser": "html.parser",
            "headings": self.headings,
            "interactive": self.interactive,
            "opaque_regions": self.opaque_regions,
            "counts": {
                "links": len(self.links),
                "headings": len(self.headings),
                "interactive": len(self.interactive),
                "canvas": self._canvas_count,
                "iframe": self._iframe_count,
            },
        }
        return self.title, text, self.links, observation


# ---------------------------------------------------------------------------
# DuckDuckGo search
# ---------------------------------------------------------------------------

def _decode_ddg_href(href, base_url):
    if href is None:
        return ""
    value = str(href).strip()
    if not value:
        return ""
    if value.startswith("//"):
        value = "https:" + value
    absolute = urllib.parse.urljoin(str(base_url or "https://html.duckduckgo.com/"), value)
    parsed = urllib.parse.urlparse(absolute)
    params = urllib.parse.parse_qs(parsed.query)
    uddg = params.get("uddg", [""])[0]
    if uddg:
        return urllib.parse.unquote(uddg)
    return absolute


class _DDGResultsParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.results = []
        self._mode = None
        self._depth = 0
        self._buf = []
        self._href = ""

    def _start(self, mode, href=""):
        self._mode = mode
        self._depth = 0
        self._buf = []
        self._href = href

    def _finish(self):
        text = _collapse_ws("".join(self._buf))
        if self._mode == "title":
            url = _decode_ddg_href(self._href, self.base_url)
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or "").lower()
            # Skip DDG-internal pages that carry no uddg target.
            is_internal = host in ("duckduckgo.com", "html.duckduckgo.com", "lite.duckduckgo.com")
            if url and text and not (is_internal and "uddg=" not in self._href):
                self.results.append({"title": text, "url": url, "snippet": ""})
        elif self._mode == "snippet":
            if text and self.results:
                if self.results[-1]["snippet"]:
                    self.results[-1]["snippet"] = (
                        self.results[-1]["snippet"] + " " + text
                    ).strip()
                else:
                    self.results[-1]["snippet"] = text
        self._mode = None
        self._depth = 0
        self._buf = []
        self._href = ""

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if self._mode is not None:
            if tag not in _VOID_TAGS:
                self._depth += 1
            return
        attr = {}
        for key, value in attrs:
            attr[str(key).lower()] = "" if value is None else str(value)
        classes = set(attr.get("class", "").split())
        if tag == "a" and ("result__a" in classes or "result-link" in classes):
            self._start("title", attr.get("href", ""))
        elif tag == "a" and "result__snippet" in classes:
            self._start("snippet", attr.get("href", ""))
        elif tag == "td" and "result-snippet" in classes:
            self._start("snippet", "")
        elif "snippet" in classes and tag in ("a", "td", "span", "div"):
            self._start("snippet", attr.get("href", ""))

    def handle_startendtag(self, tag, attrs):
        if self._mode is None:
            self.handle_starttag(tag, attrs)
            if self._mode is not None:
                self._finish()

    def handle_endtag(self, tag):
        if self._mode is None:
            return
        if self._depth > 0:
            self._depth -= 1
            return
        self._finish()

    def handle_data(self, data):
        if self._mode is not None:
            self._buf.append(data)


def _parse_ddg_results(html_text, base_url):
    parser = _DDGResultsParser(base_url)
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass
    if parser._mode is not None:
        parser._finish()
    # Deduplicate identical title+url pairs while preserving order.
    seen = set()
    unique = []
    for item in parser.results:
        key = (item["title"], item["url"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _warm_ddg():
    global _DDG_COOKIE, _DDG_COOKIE_AT
    now = time.time()
    with _DDG_LOCK:
        if _DDG_COOKIE and (now - _DDG_COOKIE_AT) < 300:
            return _DDG_COOKIE
    cookie = ""
    try:
        _status, headers, _body, _final = _pinned_fetch(
            "https://duckduckgo.com/",
            headers={"Accept": "text/html"},
            timeout=15,
        )
        raw = str(headers.get("set-cookie", ""))
        first = raw.split(";")[0].strip()
        if "=" in first:
            cookie = first
    except Exception:
        cookie = ""
    with _DDG_LOCK:
        _DDG_COOKIE = cookie
        _DDG_COOKIE_AT = now
    return cookie


def _ddg_headers():
    headers = dict(DEFAULT_HEADERS)
    headers["Referer"] = "https://duckduckgo.com/"
    headers["Sec-Fetch-Dest"] = "document"
    headers["Sec-Fetch-Mode"] = "navigate"
    headers["Sec-Fetch-Site"] = "none"
    headers["Sec-Fetch-User"] = "?1"
    headers["Sec-Ch-Ua"] = '"Chromium";v="140", "Not-A.Brand";v="24", "Google Chrome";v="140"'
    headers["Sec-Ch-Ua-Mobile"] = "?0"
    headers["Sec-Ch-Ua-Platform"] = '"Linux"'
    headers["Upgrade-Insecure-Requests"] = "1"
    cookie = _warm_ddg()
    if cookie:
        headers["Cookie"] = cookie
    return headers


def _ddg_search_urls(query):
    quoted = urllib.parse.quote_plus(query)
    # duckduckgo.com/html/ redirects to the html.duckduckgo.com/html
    # results page; entering through that redirect (with Referer) is
    # the reliable path to the hosted results page. The html host and
    # the lite endpoint remain as fallbacks.
    return [
        "https://duckduckgo.com/html/?q=" + quoted,
        "https://html.duckduckgo.com/html/?q=" + quoted,
        "https://lite.duckduckgo.com/lite/?q=" + quoted,
    ]


def _ddg_search(query, timeout=20):
    headers = _ddg_headers()
    errors = []
    for url in _ddg_search_urls(query):
        _egress_guard(url)
        try:
            status, resp_headers, body, final_url = _pinned_fetch(
                url, headers=headers, timeout=max(3, min(20, int(timeout or 20)))
            )
        except EgressDenied:
            raise
        except Exception as exc:
            errors.append("%s: %s" % (url, exc))
            continue
        if status != 200:
            errors.append("%s: HTTP %s" % (url, status))
            continue
        text = _decode_body(body, resp_headers)
        results = _parse_ddg_results(text, final_url)
        if results:
            return results
        errors.append("%s: no results parsed" % url)
    raise RuntimeError(
        "duckduckgo search failed: " + ("; ".join(errors) if errors else "no response")
    )


def _ddg_searchpage(query):
    headers = _ddg_headers()
    errors = []
    for url in _ddg_search_urls(query):
        _egress_guard(url)
        try:
            status, resp_headers, body, final_url = _pinned_fetch(
                url, headers=headers, timeout=20
            )
        except EgressDenied:
            raise
        except Exception as exc:
            errors.append("%s: %s" % (url, exc))
            continue
        if status != 200:
            errors.append("%s: HTTP %s" % (url, status))
            continue
        text = _decode_body(body, resp_headers)
        if text.strip():
            return text, final_url
        errors.append("%s: empty page" % url)
    raise RuntimeError(
        "duckduckgo search page failed: "
        + ("; ".join(errors) if errors else "no response")
    )


# ---------------------------------------------------------------------------
# Bridge script injected into copied pages
# ---------------------------------------------------------------------------

_BRIDGE_JS = r"""
(function () {
  "use strict";
  if (window.__kyoudaiBridgeInstalled) { return; }
  window.__kyoudaiBridgeInstalled = true;

  function decodeUddg(href) {
    try {
      var u = new URL(href, window.location.href);
      var v = u.searchParams.get("uddg");
      if (v) { return v; }
    } catch (e) {}
    return href;
  }
  function absolute(href) {
    try { return new URL(href, window.location.href).href; }
    catch (e) { return href; }
  }

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form || !form.querySelector) { return; }
    var input = null;
    try {
      input = form.querySelector('input[name="q"]')
        || form.querySelector('input[type="search"]')
        || form.querySelector('input[type="text"]');
    } catch (e) {}
    var formNamedQ = false;
    try { formNamedQ = form.getAttribute("name") === "q"; } catch (e) {}
    if (!input && !formNamedQ) { return; }
    var q = input ? (input.value || "") : "";
    event.preventDefault();
    window.parent.postMessage({ type: "kyoudai-search", q: q, query: q }, "*");
  }, true);

  document.addEventListener("click", function (event) {
    var node = event.target;
    var anchor = null;
    try { anchor = node && node.closest ? node.closest("a[href]") : null; } catch (e) {}
    if (!anchor) { return; }
    var raw = anchor.getAttribute("href") || "";
    if (!raw || raw.charAt(0) === "#") { return; }
    var lower = raw.trim().toLowerCase();
    if (lower.indexOf("javascript:") === 0 || lower.indexOf("data:") === 0) { return; }
    var decoded = decodeUddg(absolute(raw));
    try {
      var u = new URL(decoded);
      if (u.protocol !== "http:" && u.protocol !== "https:") { return; }
    } catch (e) { return; }
    event.preventDefault();
    window.parent.postMessage({ type: "kyoudai-open", url: decoded, href: decoded }, "*");
  }, true);

  var cursor = null;
  var labelEl = null;
  var rippleEl = null;
  var glideSeq = 0;
  var currentX = Math.floor(window.innerWidth / 2) || 0;
  var currentY = Math.floor(window.innerHeight / 2) || 0;

  function ensureCursor() {
    if (cursor) { return cursor; }
    cursor = document.createElement("div");
    cursor.id = "kyoudai-apc-cursor";
    cursor.setAttribute("aria-hidden", "true");
    cursor.innerHTML =
      '<svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true">'
      + '<polygon points="2,1 2,20 8,15 11,22 14,21 11,14 19,14" fill="#111827" stroke="#ffffff" stroke-width="1.6" stroke-linejoin="round"/>'
      + "</svg>"
      + '<span id="kyoudai-apc-label"></span>'
      + '<span id="kyoudai-apc-ripple"></span>';
    cursor.style.cssText = "position:fixed;left:0;top:0;z-index:2147483647;"
      + "pointer-events:none;display:none;will-change:transform;";
    var parent = document.body || document.documentElement;
    parent.appendChild(cursor);
    labelEl = cursor.querySelector("#kyoudai-apc-label");
    rippleEl = cursor.querySelector("#kyoudai-apc-ripple");
    labelEl.style.cssText = "position:absolute;left:18px;top:14px;max-width:280px;"
      + "background:#111827;color:#ffffff;font:12px/1.35 system-ui,sans-serif;"
      + "padding:4px 9px;border-radius:999px;white-space:nowrap;overflow:hidden;"
      + "text-overflow:ellipsis;box-shadow:0 4px 14px rgba(0,0,0,.35);";
    rippleEl.style.cssText = "position:absolute;left:2px;top:2px;width:22px;height:22px;"
      + "border-radius:50%;border:2px solid #38bdf8;opacity:0;pointer-events:none;";
    setCursorTransform(currentX, currentY);
    return cursor;
  }
  function setCursorTransform(x, y) {
    if (cursor) {
      cursor.style.transform = "translate(" + x + "px," + y + "px)";
    }
  }
  function pressRipple() {
    if (!rippleEl || !rippleEl.animate) { return; }
    rippleEl.animate(
      [
        { transform: "translate(-40%,-40%) scale(0.35)", opacity: 0.85 },
        { transform: "translate(-40%,-40%) scale(2.4)", opacity: 0 }
      ],
      { duration: 480, easing: "ease-out" }
    );
  }
  function elementText(el) {
    if (!el) { return ""; }
    var t = el.innerText || el.textContent || "";
    if (!t && el.value) { t = el.value; }
    if (!t && el.getAttribute) {
      t = el.getAttribute("aria-label") || el.getAttribute("title") || el.getAttribute("value") || "";
    }
    return String(t).replace(/\s+/g, " ").trim();
  }
  function findTarget(target) {
    if (!target) { return null; }
    if (target.selector) {
      try {
        var bySelector = document.querySelector(target.selector);
        if (bySelector) { return bySelector; }
      } catch (e) {}
    }
    if (target.href) {
      var want = absolute(target.href);
      var anchors = document.querySelectorAll("a[href]");
      var i;
      for (i = 0; i < anchors.length; i++) {
        var rawHref = anchors[i].getAttribute("href") || "";
        var decoded = decodeUddg(absolute(rawHref));
        if (decoded === want || absolute(rawHref) === want || rawHref === target.href) {
          return anchors[i];
        }
      }
      for (i = 0; i < anchors.length; i++) {
        var decoded2 = decodeUddg(absolute(anchors[i].getAttribute("href") || ""));
        if (decoded2.indexOf(target.href) !== -1 || target.href.indexOf(decoded2) !== -1) {
          return anchors[i];
        }
      }
    }
    if (target.text) {
      var needle = String(target.text).replace(/\s+/g, " ").trim().toLowerCase();
      var candidates = document.querySelectorAll(
        'a[href],button,input,textarea,select,[role="button"],[tabindex]'
      );
      var j;
      for (j = 0; j < candidates.length; j++) {
        if (elementText(candidates[j]).toLowerCase() === needle) { return candidates[j]; }
      }
      for (j = 0; j < candidates.length; j++) {
        if (elementText(candidates[j]).toLowerCase().indexOf(needle) !== -1) { return candidates[j]; }
      }
    }
    return null;
  }
  function glideTo(el, action, label, done) {
    ensureCursor();
    if (labelEl) { labelEl.textContent = label || action || ""; }
    cursor.style.display = "block";
    try { el.scrollIntoView({ block: "center", inline: "center" }); }
    catch (e) { try { el.scrollIntoView(); } catch (ignored) {} }
    var mySeq = ++glideSeq;
    function finish() {
      pressRipple();
      if (action === "click") {
        try {
          if (typeof el.click === "function") { el.click(); }
          else { el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window })); }
        } catch (e) {
          try { el.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window })); } catch (ignored) {}
        }
      }
      if (done) { done(true); }
    }
    function begin() {
      if (mySeq !== glideSeq) { return; }
      var rect = el.getBoundingClientRect();
      var tx = rect.left + rect.width / 2;
      var ty = rect.top + rect.height / 2;
      var sx = currentX;
      var sy = currentY;
      var startTime = null;
      var duration = 480;
      function step(ts) {
        if (mySeq !== glideSeq) { return; }
        if (!startTime) { startTime = ts; }
        var p = Math.min(1, (ts - startTime) / duration);
        var eased = p < 0.5 ? 4 * p * p * p : 1 - Math.pow(-2 * p + 2, 3) / 2;
        currentX = sx + (tx - sx) * eased;
        currentY = sy + (ty - sy) * eased;
        setCursorTransform(currentX, currentY);
        if (p < 1) { requestAnimationFrame(step); } else { finish(); }
      }
      requestAnimationFrame(step);
    }
    requestAnimationFrame(begin);
  }

  var findQuery = "";
  var findMarks = [];
  function clearFind() {
    findMarks.forEach(function (mark) {
      if (mark.parentNode) { mark.parentNode.replaceChild(document.createTextNode(mark.textContent), mark); }
    });
    findMarks = [];
    if (document.body) { document.body.normalize(); }
  }
  function runFind(q, index) {
    if (q !== findQuery) {
      clearFind();
      findQuery = q || "";
      if (!findQuery || !document.body) { return { count: 0, index: 0 }; }
      var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
        acceptNode: function (node) {
          if (!node.nodeValue || !node.nodeValue.trim()) { return NodeFilter.FILTER_REJECT; }
          var parent = node.parentNode;
          if (parent && /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE)$/.test(parent.nodeName)) { return NodeFilter.FILTER_REJECT; }
          return NodeFilter.FILTER_ACCEPT;
        }
      });
      var textNodes = [];
      var currentNode;
      while ((currentNode = walker.nextNode())) { textNodes.push(currentNode); }
      var needleLower = findQuery.toLowerCase();
      textNodes.forEach(function (node) {
        var value = node.nodeValue;
        var lowerValue = value.toLowerCase();
        var pos = lowerValue.indexOf(needleLower);
        if (pos === -1) { return; }
        var fragment = document.createDocumentFragment();
        var cursorPos = 0;
        while (pos !== -1) {
          if (pos > cursorPos) { fragment.appendChild(document.createTextNode(value.slice(cursorPos, pos))); }
          var mark = document.createElement("mark");
          mark.className = "kyoudai-find-hit";
          mark.style.background = "#fde68a";
          mark.style.color = "#111827";
          mark.textContent = value.slice(pos, pos + findQuery.length);
          fragment.appendChild(mark);
          findMarks.push(mark);
          cursorPos = pos + findQuery.length;
          pos = lowerValue.indexOf(needleLower, cursorPos);
        }
        if (cursorPos < value.length) { fragment.appendChild(document.createTextNode(value.slice(cursorPos))); }
        if (node.parentNode) { node.parentNode.replaceChild(fragment, node); }
      });
    }
    var count = findMarks.length;
    if (!count) { return { count: 0, index: 0 }; }
    var active = ((index || 0) % count + count) % count;
    findMarks.forEach(function (mark, i) {
      mark.style.background = i === active ? "#f59e0b" : "#fde68a";
      mark.style.color = "#111827";
      if (i === active) {
        try { mark.scrollIntoView({ block: "center", inline: "nearest" }); } catch (e) {}
      }
    });
    return { count: count, index: active };
  }

  window.addEventListener("message", function (event) {
    var data = event.data;
    if (!data || typeof data !== "object") { return; }
    if (data.type === "kyoudai-apc") {
      var action = data.action || "move";
      var target = data.target || {};
      if (typeof target === "string") { target = { text: target }; }
      var label = data.label
        || (target && (target.text || target.href || target.selector))
        || action;
      var el = findTarget(target);
      if (!el) {
        window.parent.postMessage(
          { type: "kyoudai-apc-done", ok: false, label: label, action: action }, "*"
        );
        return;
      }
      glideTo(el, action, String(label), function (ok) {
        window.parent.postMessage(
          { type: "kyoudai-apc-done", ok: Boolean(ok), label: label, action: action }, "*"
        );
      });
    } else if (data.type === "kyoudai-find") {
      var result = runFind(String(data.q || ""), Number(data.index || 0));
      window.parent.postMessage(
        { type: "kyoudai-find-result", count: result.count, index: result.index }, "*"
      );
    }
  });
})();
"""

BRIDGE_SCRIPT_TAG = "<script>\n" + _BRIDGE_JS.strip() + "\n</script>"


def _sanitize_and_bridge(html_text, base_url):
    text = str(html_text or "")

    # Resolve a <base href> first, then drop the tag so copied
    # relative URLs keep pointing at the original site.
    effective_base = str(base_url or "")
    base_match = re.search(
        r"<base\b[^>]*\bhref\s*=\s*([\"'])(.*?)\1[^>]*>",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if base_match:
        effective_base = urllib.parse.urljoin(effective_base, base_match.group(2))
        text = text[: base_match.start()] + text[base_match.end() :]

    def _absolutize_attr(match):
        attr = match.group(1)
        quote = match.group(2)
        value = match.group(3)
        stripped = value.strip()
        if not stripped:
            return match.group(0)
        lowered = stripped.lower()
        if lowered.startswith(("#", "data:", "javascript:", "mailto:", "tel:", "blob:", "about:")):
            return match.group(0)
        return "%s=%s%s%s" % (attr, quote, _absolute_url(effective_base, value), quote)

    text = re.sub(
        r"\b(href|src|action)\s*=\s*([\"'])(.*?)\2",
        _absolutize_attr,
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )

    def _absolutize_unquoted_attr(match):
        value = match.group(2)
        lowered = value.strip().lower()
        if lowered.startswith(
            ("#", "data:", "javascript:", "mailto:", "tel:", "blob:", "about:")
        ):
            return match.group(0)
        return "%s=%s" % (match.group(1), _absolute_url(effective_base, value))

    text = re.sub(
        r"\b(href|src|action)\s*=\s*([^\s\"'`>]+)",
        _absolutize_unquoted_attr,
        text,
        flags=re.IGNORECASE,
    )

    def _absolutize_srcset(match):
        attr = match.group(1)
        quote = match.group(2)
        value = match.group(3)
        candidates = []
        for part in value.split(","):
            bits = part.strip().split()
            if not bits:
                continue
            url_token = bits[0]
            lowered = url_token.lower()
            if lowered.startswith(("data:", "javascript:")):
                candidates.append(part.strip())
            else:
                bits[0] = _absolute_url(effective_base, url_token)
                candidates.append(" ".join(bits))
        return "%s=%s%s%s" % (attr, quote, ", ".join(candidates), quote)

    text = re.sub(
        r"\b(srcset)\s*=\s*([\"'])(.*?)\2",
        _absolutize_srcset,
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )

    def _strip_csp_meta(match):
        tag = match.group(0)
        if "content-security-policy" in tag.lower():
            return ""
        return tag

    text = re.sub(
        r"<meta\b[^>]*>",
        _strip_csp_meta,
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )

    if re.search(r"</body\s*>", text, flags=re.IGNORECASE):
        text = re.sub(
            r"</body\s*>",
            lambda _match: BRIDGE_SCRIPT_TAG + "\n</body>",
            text,
            count=1,
            flags=re.IGNORECASE,
        )
    else:
        text = text + "\n" + BRIDGE_SCRIPT_TAG + "\n"
    return text


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".ico": "image/x-icon",
    ".webp": "image/webp",
}


# NOTE (auth out of scope): /api/agent-cursor, /api/read and the other
# browser APIs carry no token auth in this pass; the server binds
# loopback only (HOST = "127.0.0.1" above). Do not bind elsewhere
# without adding authentication first.
class KyoudaiBrowserHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "KyoudaiBrowser/2.0"

    def log_message(self, format, *args):
        pass

    # -- response helpers -------------------------------------------------
    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip()
        try:
            name = urllib.parse.urlparse(f"//{host}").hostname
        except Exception:  # noqa: BLE001
            return False
        return name in ("127.0.0.1", "localhost", "::1")

    def _token_ok(self):
        # Opt-in hardening: KYOUDAI_BROWSER_TOKEN (or KYOUDAI_TOKEN) set
        # => /api/* requires X-Kyoudai-Token / Bearer. Unset = loopback
        # dev mode (same posture as the main daemon).
        import hmac as _hmac
        want = os.environ.get("KYOUDAI_BROWSER_TOKEN") or os.environ.get("KYOUDAI_TOKEN") or ""
        if not want:
            return True
        given = self.headers.get("X-Kyoudai-Token") or ""
        if not given:
            auth = self.headers.get("Authorization") or ""
            given = auth[7:].strip() if auth.lower().startswith("bearer ") else auth.strip()
        return _hmac.compare_digest(str(given).encode(), want.encode())

    def _api_gate(self):
        if not self._host_ok():
            self._send_json(403, {"error": "bad host"})
            return False
        if not self._token_ok():
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True

    def _send_cors(self):
        # Loopback-origin reflection only (never "*"): arbitrary websites
        # must not read browser-API responses cross-origin.
        origin = self.headers.get("Origin") or ""
        try:
            ohost = urllib.parse.urlparse(origin).hostname if origin else None
        except Exception:  # noqa: BLE001
            ohost = None
        if ohost in ("127.0.0.1", "localhost", "::1"):
            self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header(
            "Access-Control-Allow-Methods", "GET, POST, OPTIONS"
        )
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_redirect(self, location):
        self.send_response(302)
        self._send_cors()
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def send_error(self, code, message=None, explain=None):
        try:
            text = message or self.responses.get(code, ("Error",))[0]
            self._send_json(code, {"error": "%s %s" % (code, text)})
        except Exception:
            pass

    # -- static files -----------------------------------------------------
    def _serve_static(self, path, head_only=False):
        relative = path[len("/browser/"):] if path.startswith("/browser/") else ""
        if not relative:
            self._send_redirect("/browser/index.html")
            return
        try:
            candidate = (BROWSER_DIR / relative).resolve()
            allowed = candidate == BROWSER_DIR.resolve() or str(
                candidate
            ).startswith(str(BROWSER_DIR.resolve()) + os.sep)
        except Exception:
            allowed = False
        if not allowed or not candidate.is_file():
            self._send_json(404, {"error": "not found: %s" % path})
            return
        content_type = _MIME_TYPES.get(
            candidate.suffix.lower(), "application/octet-stream"
        )
        try:
            body = candidate.read_bytes()
        except OSError as exc:
            self._send_json(404, {"error": "not found: %s (%s)" % (path, exc)})
            return
        self.send_response(200)
        self._send_cors()
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only and self.command != "HEAD":
            self.wfile.write(body)

    # -- API handlers -----------------------------------------------------
    def _query_value(self, query, name, default=""):
        values = query.get(name)
        if not values:
            return default
        return values[0]

    def _handle_search(self, query):
        engine = self._query_value(query, "engine", "duckduckgo").strip().lower()
        q = self._query_value(query, "q", "").strip()
        if engine not in ("duckduckgo", "ddg"):
            self._send_json(
                400,
                {
                    "engine": engine,
                    "query": q,
                    "results": [],
                    "error": "unsupported search engine: %s; only duckduckgo is available" % engine,
                },
            )
            return
        if not q:
            self._send_json(
                400,
                {
                    "engine": "duckduckgo",
                    "query": q,
                    "results": [],
                    "error": "missing query parameter q",
                },
            )
            return
        try:
            _t = int(self._query_value(query, "timeout", "20") or 20)
        except (TypeError, ValueError):
            _t = 20
        try:
            results = _ddg_search(q, timeout=max(3, min(25, _t)))
        except EgressDenied:
            raise
        except Exception as exc:
            self._send_json(
                502,
                {
                    "engine": "duckduckgo",
                    "query": q,
                    "results": [],
                    "error": str(exc),
                },
            )
            return
        self._send_json(
            200, {"engine": "duckduckgo", "query": q, "results": results}
        )

    def _handle_searchpage(self, query):
        engine = self._query_value(query, "engine", "duckduckgo").strip().lower()
        q = self._query_value(query, "q", "").strip()
        if engine not in ("duckduckgo", "ddg"):
            self._send_json(
                400,
                {
                    "engine": engine,
                    "url": "",
                    "html": "",
                    "error": "unsupported search engine: %s; only duckduckgo is available" % engine,
                },
            )
            return
        if not q:
            self._send_json(
                400,
                {
                    "engine": "duckduckgo",
                    "url": "",
                    "html": "",
                    "error": "missing query parameter q",
                },
            )
            return
        try:
            page_html, final_url = _ddg_searchpage(q)
        except EgressDenied:
            raise
        except Exception as exc:
            self._send_json(
                502,
                {
                    "engine": "duckduckgo",
                    "url": "",
                    "html": "",
                    "error": str(exc),
                },
            )
            return
        self._send_json(
            200,
            {
                "engine": "duckduckgo",
                "url": final_url,
                "html": _sanitize_and_bridge(page_html, final_url),
            },
        )

    def _handle_suggest(self, query):
        engine = self._query_value(query, "engine", "duckduckgo").strip().lower()
        q = self._query_value(query, "q", "").strip()
        if engine not in ("duckduckgo", "ddg"):
            self._send_json(
                400,
                {
                    "engine": engine,
                    "query": q,
                    "suggestions": [],
                    "error": "unsupported search engine: %s; only duckduckgo is available" % engine,
                },
            )
            return
        if not q:
            self._send_json(
                200,
                {"engine": "duckduckgo", "query": q, "suggestions": []},
            )
            return
        url = "https://duckduckgo.com/ac/?q=%s&type=list" % urllib.parse.quote_plus(q)
        _egress_guard(url)
        try:
            status, resp_headers, body, _final = _pinned_fetch(
                url, timeout=15
            )
        except EgressDenied:
            raise
        except Exception as exc:
            self._send_json(
                502,
                {
                    "engine": "duckduckgo",
                    "query": q,
                    "suggestions": [],
                    "error": str(exc),
                },
            )
            return
        if status != 200:
            self._send_json(
                502,
                {
                    "engine": "duckduckgo",
                    "query": q,
                    "suggestions": [],
                    "error": "duckduckgo suggest failed: HTTP %s" % status,
                },
            )
            return
        raw = _decode_body(body, resp_headers)
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            self._send_json(
                502,
                {
                    "engine": "duckduckgo",
                    "query": q,
                    "suggestions": [],
                    "error": "duckduckgo suggest returned invalid JSON: %s" % exc,
                },
            )
            return
        suggestions = []
        if isinstance(parsed, list) and len(parsed) >= 2 and isinstance(parsed[1], list):
            suggestions = [str(item) for item in parsed[1] if str(item).strip()]
        else:
            self._send_json(
                502,
                {
                    "engine": "duckduckgo",
                    "query": q,
                    "suggestions": [],
                    "error": "duckduckgo suggest returned an unexpected payload",
                },
            )
            return
        self._send_json(
            200,
            {"engine": "duckduckgo", "query": q, "suggestions": suggestions},
        )

    def _handle_read(self, query):
        url = self._query_value(query, "url", "").strip()
        fmt = self._query_value(query, "format", "").strip().lower()
        if not url:
            self._send_json(400, {"error": "missing url parameter"})
            return
        try:
            _egress_guard(url)
            _existing = _PAGE_STATE.get(url) or {}
            _jar = _existing.get("cookies") or {}
            _fh = {}
            _ck = _jar_header(_jar, url)
            if _ck:
                _fh["Cookie"] = _ck
            try:
                _rt = max(3, min(25, int(self._query_value(query, "timeout", "25") or 25)))
            except (TypeError, ValueError):
                _rt = 25
            status, resp_headers, body, final_url = _pinned_fetch(
                url, headers=_fh or None, timeout=_rt
            )
            _jar_store(_jar, final_url, resp_headers)
        except EgressDenied as exc:
            self._send_json(
                403, {"url": url, "error": str(exc), "reason": str(exc)}
            )
            return
        except Exception as exc:
            self._send_json(502, {"url": url, "error": str(exc)})
            return

        if len(body) > MAX_READ_BYTES:
            self._send_json(
                413,
                {
                    "url": final_url,
                    "error": "response too large: exceeds the 50MB read cap",
                },
            )
            return

        content_type = str(resp_headers.get("content-type", ""))
        framable, _reason = _framable_from_headers(resp_headers)

        if _is_binary(resp_headers, body, final_url):
            self._send_json(
                200,
                {
                    "url": final_url,
                    "binary": True,
                    "contentType": content_type,
                    "title": "",
                    "text": "",
                    "links": [],
                    "framable": False,
                    "status": status,
                    "observation": {
                        "parser": "html.parser",
                        "headings": [],
                        "interactive": [],
                        "opaque_regions": [],
                        "counts": {
                            "links": 0,
                            "headings": 0,
                            "interactive": 0,
                            "canvas": 0,
                            "iframe": 0,
                        },
                    },
                },
            )
            return

        text_content = _decode_body(body, resp_headers)
        main_type = content_type.split(";")[0].strip().lower()
        looks_html = "<" in text_content[:512] and (
            "html" in main_type
            or text_content.lstrip().lower().startswith(("<!doctype", "<html", "<head", "<body"))
        )
        if not looks_html and main_type not in ("text/html", "application/xhtml+xml"):
            if not text_content.lstrip().startswith("<"):
                result = {
                    "url": final_url,
                    "binary": False,
                    "contentType": content_type,
                    "title": "",
                    "text": text_content,
                    "links": [],
                    "framable": framable,
                    "status": status,
                    "observation": {
                        "parser": "html.parser",
                        "headings": [],
                        "interactive": [],
                        "opaque_regions": [],
                        "counts": {
                            "links": 0,
                            "headings": 0,
                            "interactive": 0,
                            "canvas": 0,
                            "iframe": 0,
                        },
                    },
                }
                if fmt == "html":
                    result["html"] = _sanitize_and_bridge(text_content, final_url)
                self._send_json(200, result)
                return

        parser = _PageParser(final_url)
        try:
            parser.feed(text_content)
            parser.close()
        except Exception:
            pass
        title, text, links, observation = parser.result()
        _store_page_state(final_url, parser, _jar)
        result = {
            "url": final_url,
            "binary": False,
            "contentType": content_type,
            "title": title,
            "text": text,
            "links": links,
            "framable": framable,
            "status": status,
            "observation": observation,
            "forms": parser.forms,
            "fields": parser.fields,
        }
        if fmt == "html":
            result["html"] = _sanitize_and_bridge(text_content, final_url)
        self._send_json(200, result)

    def _read_json_body(self):
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header or "0")
        except ValueError:
            length = 0
        if length < 0:
            length = 0
        if length > 65536:
            return None
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return {}
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return None
        return obj if isinstance(obj, dict) else None

    def _send_action_error(self, status, code, message):
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _fetch_page(self, url, method="GET", body=None, extra_headers=None, jar=None):
        jar = jar if jar is not None else {}
        headers = dict(extra_headers or {})
        cookie = _jar_header(jar, url)
        if cookie:
            headers.setdefault("Cookie", cookie)
        status, resp_headers, resp_body, final_url = _pinned_fetch(
            url, headers=headers or None, timeout=25, method=method, body=body)
        _jar_store(jar, final_url, resp_headers)
        return status, resp_headers, resp_body, final_url, jar

    def _handle_fill(self):
        payload = self._read_json_body()
        if payload is None:
            return self._send_action_error(400, "BAD_REQUEST", "invalid JSON body")
        url = str(payload.get("url") or "")
        ref = str(payload.get("ref") or "")
        value = payload.get("value")
        state = _PAGE_STATE.get(url)
        if not state:
            return self._send_action_error(404, "NO_PAGE_STATE", "unknown page url — read it first")
        field = state["fields"].get(ref)
        if not field:
            return self._send_action_error(404, "REF_NOT_FOUND", "unknown field ref %r" % ref)
        if not isinstance(value, str):
            return self._send_action_error(400, "SCHEMA_ERROR", "value must be a string")
        denied = _field_denied(field)
        if denied:
            return self._send_action_error(403, denied[0], denied[1])
        if str(field.get("type") or "").lower() == "hidden":
            return self._send_action_error(
                403, "PERMISSION_DENIED", "hidden fields are preserved, not filled")
        if field.get("kind") not in ("input", "textarea", "select"):
            return self._send_action_error(
                400, "SCHEMA_ERROR",
                "cannot fill %s elements — use text inputs, textarea, or select"
                % field.get("kind"))
        if field.get("kind") == "select" and field.get("options") \
                and value not in field["options"]:
            return self._send_action_error(
                400, "SCHEMA_ERROR",
                "value %r not in select options %r" % (value, field["options"][:10]))
        state["values"][ref] = value[:5000]
        return self._send_json(200, {
            "ok": True, "ref": ref, "name": field.get("name", ""),
            "type": field.get("type") or field.get("kind")})

    def _handle_click(self):
        payload = self._read_json_body()
        if payload is None:
            return self._send_action_error(400, "BAD_REQUEST", "invalid JSON body")
        url = str(payload.get("url") or "")
        ref = str(payload.get("ref") or "")
        state = _PAGE_STATE.get(url)
        if not state:
            return self._send_action_error(404, "NO_PAGE_STATE", "unknown page url — read it first")
        jar = state.get("cookies") or {}
        method, body, extra = "GET", None, {}
        if ref in (state.get("links") or {}):
            target_url = state["links"][ref]
        else:
            field = state["fields"].get(ref)
            if not field:
                return self._send_action_error(404, "REF_NOT_FOUND", "unknown element ref %r" % ref)
            ftype = str(field.get("type") or "").lower()
            form_idx = field.get("form", -1)
            activatable = field.get("kind") == "button" or (
                field.get("kind") == "input" and ftype in ("submit", "image"))
            if not activatable:
                return self._send_action_error(
                    501, "UNSUPPORTED_ACTION",
                    "%s elements are not clickable server-side — fill them or "
                    "click a link/submit button" % field.get("kind"))
            forms = state.get("forms") or []
            if form_idx is None or int(form_idx) < 0 or int(form_idx) >= len(forms):
                return self._send_action_error(
                    501, "UNSUPPORTED_ACTION",
                    "button outside a form cannot be activated server-side (JS-driven)")
            form = forms[int(form_idx)]
            form_fields = [f for f in state["fields"].values()
                           if f.get("form") == form_idx]
            for f in form_fields:
                denied = _field_denied(f)
                if denied:
                    return self._send_action_error(
                        403, denied[0], "form submit refused: %s" % denied[1])
            pairs = []
            for f in form_fields:
                nm = f.get("name") or ""
                if not nm or f.get("disabled"):
                    continue
                if f["ref"] == ref:
                    pairs.append((nm, state["values"].get(ref, f.get("value", ""))))
                    continue
                ft = str(f.get("type") or "").lower()
                if ft in ("button", "reset", "file", "image", "submit"):
                    continue
                if ft in ("checkbox", "radio"):
                    if f.get("checked"):
                        pairs.append((nm, state["values"].get(f["ref"], f.get("value") or "on")))
                    continue
                pairs.append((nm, state["values"].get(f["ref"], f.get("value", ""))))
            encoded = urllib.parse.urlencode(pairs)
            action = form.get("action") or url
            if str(form.get("method") or "get").lower() == "post":
                method = "POST"
                body = encoded.encode("utf-8")
                extra = {"Content-Type": "application/x-www-form-urlencoded"}
                target_url = action
            else:
                target_url = action + (("&" if "?" in action else "?") + encoded if encoded else "")
        try:
            _egress_guard(target_url)
            status, resp_headers, resp_body, final_url, jar = self._fetch_page(
                target_url, method=method, body=body, extra_headers=extra, jar=jar)
        except EgressDenied as exc:
            return self._send_action_error(403, "EGRESS_DENIED", str(exc))
        except Exception as exc:
            return self._send_action_error(502, "FETCH_ERROR", str(exc))
        if len(resp_body) > MAX_READ_BYTES:
            return self._send_action_error(413, "TOO_LARGE", "response too large")
        result = _page_result(final_url, resp_headers, resp_body, status, jar=jar)
        return self._send_json(200, result)

    def _handle_framecheck(self, query):
        url = self._query_value(query, "url", "").strip()
        if not url:
            self._send_json(
                400,
                {
                    "framable": False,
                    "reason": "missing url parameter",
                    "error": "missing url parameter",
                },
            )
            return
        try:
            _egress_guard(url)
            _status, resp_headers, _body, final_url = _pinned_fetch(
                url, timeout=20
            )
        except EgressDenied as exc:
            self._send_json(
                403,
                {
                    "url": url,
                    "framable": False,
                    "reason": str(exc),
                    "error": str(exc),
                },
            )
            return
        except Exception as exc:
            self._send_json(
                502,
                {
                    "url": url,
                    "framable": False,
                    "reason": str(exc),
                    "error": str(exc),
                },
            )
            return
        framable, reason = _framable_from_headers(resp_headers)
        self._send_json(
            200, {"url": final_url, "framable": framable, "reason": reason}
        )

    def _handle_agent_cursor_get(self, query):
        raw_since = self._query_value(query, "since", "0")
        try:
            since = int(raw_since)
        except (TypeError, ValueError):
            since = 0
        if since < 0:
            since = 0
        with _AGENT_LOCK:
            seq = _AGENT_SEQ
            commands = [
                dict(command)
                for command in _AGENT_COMMANDS
                if command.get("seq", 0) > since
            ]
        self._send_json(200, {"seq": seq, "commands": commands})

    def _handle_agent_cursor_post(self):
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header or "0")
        except ValueError:
            length = 0
        if length < 0:
            length = 0
        if length > 65536:
            self._send_json(413, {"ok": False, "error": "request body too large"})
            return
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            payload = {}
        else:
            try:
                payload = json.loads(raw.decode("utf-8", "replace"))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": "invalid JSON body: %s" % exc})
                return
        if not isinstance(payload, dict):
            self._send_json(400, {"ok": False, "error": "JSON object expected"})
            return
        action = str(payload.get("action", "")).strip().lower()
        if action not in ("move", "hover", "click"):
            self._send_json(
                400,
                {
                    "ok": False,
                    "error": "unsupported action: %r (expected move, hover, or click)" % action,
                },
            )
            return
        target = payload.get("target", {})
        if isinstance(target, str):
            target = {"text": target}
        elif not isinstance(target, dict):
            target = {}
        else:
            target = {
                str(k): v
                for k, v in target.items()
                if isinstance(v, str)
            }
        label = str(payload.get("label", "")).strip()
        if not label:
            label = str(
                target.get("text")
                or target.get("href")
                or target.get("selector")
                or action
            )
        global _AGENT_SEQ
        with _AGENT_LOCK:
            _AGENT_SEQ += 1
            seq = _AGENT_SEQ
            command = {
                "seq": seq,
                "action": action,
                "target": target,
                "label": label,
                "ts": time.time(),
            }
            _AGENT_COMMANDS.append(command)
            while len(_AGENT_COMMANDS) > AGENT_CURSOR_CAP:
                _AGENT_COMMANDS.pop(0)
        self._send_json(200, {"ok": True, "seq": seq})

    # -- method handlers --------------------------------------------------
    def do_OPTIONS(self):
        _p = urllib.parse.urlparse(self.path).path or "/"
        if _p.startswith("/api/") and not self._api_gate():
            return
        self.send_response(204)
        self._send_cors()
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        if path.startswith("/api/") and not self._api_gate():
            return
        query = urllib.parse.parse_qs(parsed.query)
        try:
            if path == "/":
                self._send_redirect("/browser/index.html")
            elif path == "/browser":
                self._send_redirect("/browser/index.html")
            elif path == "/favicon.ico":
                self.send_response(204)
                self._send_cors()
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
            elif path == "/api/search":
                self._handle_search(query)
            elif path == "/api/searchpage":
                self._handle_searchpage(query)
            elif path == "/api/read":
                self._handle_read(query)
            elif path == "/api/suggest":
                self._handle_suggest(query)
            elif path == "/api/framecheck":
                self._handle_framecheck(query)
            elif path == "/api/agent-cursor":
                self._handle_agent_cursor_get(query)
            elif path.startswith("/api/"):
                self._send_json(404, {"error": "not found: %s" % path})
            elif path.startswith("/browser/"):
                self._serve_static(path)
            else:
                self._send_json(404, {"error": "not found: %s" % path})
        except EgressDenied as exc:
            try:
                self._send_json(
                    403, {"error": str(exc), "reason": str(exc)}
                )
            except Exception:
                pass
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._send_json(500, {"error": str(exc)})
            except Exception:
                pass

    def do_HEAD(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        if path.startswith("/api/") and not self._api_gate():
            return
        try:
            if path in ("/", "/browser"):
                self._send_redirect("/browser/index.html")
            elif path.startswith("/browser/"):
                self._serve_static(path, head_only=True)
            elif path.startswith("/api/"):
                self._send_json(404, {"error": "not found: %s" % path})
            else:
                self._send_json(404, {"error": "not found: %s" % path})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._send_json(500, {"error": str(exc)})
            except Exception:
                pass

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        if path.startswith("/api/") and not self._api_gate():
            return
        try:
            if path == "/api/agent-cursor":
                self._handle_agent_cursor_post()
            elif path == "/api/fill":
                self._handle_fill()
            elif path == "/api/click":
                self._handle_click()
            elif path.startswith("/api/"):
                self._send_json(404, {"error": "not found: %s" % path})
            else:
                self._send_json(404, {"error": "not found: %s" % path})
        except EgressDenied as exc:
            try:
                self._send_json(
                    403, {"error": str(exc), "reason": str(exc)}
                )
            except Exception:
                pass
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._send_json(500, {"error": str(exc)})
            except Exception:
                pass

    def do_PUT(self):
        self._send_json(405, {"error": "method not allowed: PUT"})

    def do_DELETE(self):
        self._send_json(405, {"error": "method not allowed: DELETE"})

    def do_PATCH(self):
        self._send_json(405, {"error": "method not allowed: PATCH"})


def main():
    server = ThreadingHTTPServer((HOST, PORT), KyoudaiBrowserHandler)
    server.daemon_threads = True
    print(
        "Kyoudai Browser listening on http://%s:%d/browser/index.html"
        % (HOST, PORT),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
