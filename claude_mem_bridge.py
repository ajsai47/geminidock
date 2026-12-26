#!/usr/bin/env python3
"""Opt-in, disabled-by-default Claude-Mem (:37777) & MCP bridge for GeminiDock.

Zero third-party dependencies (Python 3.9+ stdlib only).
Disabled by default unless explicitly enabled (e.g. ``CLAUDE_MEM_ENABLED=1`` or
``enabled=True``), and save operations require explicit ``allow_save=True``.

Pinned MCP transports:
  - Local stdio: ``npx -y claude-mem@17.18.1 mcp``
  - Hosted Streamable-HTTP: ``https://cmem.ai/api/mcp``
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "claude-mem-geminidock/0.1.0"
DEFAULT_BASE_URL = "http://127.0.0.1:37777"
DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_RESPONSE_BYTES = 1048576  # 1 MiB
PINNED_MCP_NPX_PACKAGE = "claude-mem@17.18.1"
HOSTED_MCP_URL = "https://cmem.ai/api/mcp"
HOSTED_OAUTH_REGISTER_URL = "https://cmem.ai/oauth/register"
PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "geminidock-claude-mem", "version": "0.1.0"}

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_TAG_BOUNDARY_CHARS = frozenset({" ", "\t", "\r", "\n", "\f", "\v", ">", "/"})
_CLOSE_BOUNDARY_CHARS = frozenset({" ", "\t", "\r", "\n", "\f", "\v", ">"})
_USER_PROMPT_HEADING_RE = re.compile(
    r"(?im)^\s*(?:#{1,6}\s*)?user\s+prompt\s*#\d+\b.*$"
)
_OBS_ID_RE = re.compile(
    r"(?i)(?:\b(?:obs(?:ervation)?[_\s-]*id|observation)\b\s*[:=#]\s*#?(\d+)|\B#(\d+)\b)"
)

# Secret redaction patterns (pre-save, case-insensitive where applicable, non-alnum bounds).
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    r"(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9._~+/=-]{6,}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_SECRET_PATTERNS = (
    re.compile(
        r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{12,}(?![A-Za-z0-9])", re.IGNORECASE
    ),
    re.compile(
        r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{12,}(?![A-Za-z0-9])", re.IGNORECASE
    ),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])aiza[A-Za-z0-9_-]{16,}(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])akia[A-Za-z0-9]{12,}(?![A-Za-z0-9])", re.IGNORECASE),
    re.compile(
        r"(?<![A-Za-z0-9])xox[bpas]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])", re.IGNORECASE
    ),
)

_FORBIDDEN_HEADER_NAMES = frozenset({"origin", "referer"})


class ClaudeMemError(ValueError):
    """Raised when configuration or caller input fails validation."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects rather than following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled ({code})",
            headers,
            fp,
        )

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url, code, f"HTTP redirects are disabled ({code})", headers, fp
        )

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_loopback_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if clean == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def validate_worker_url(url: str, *, allow_remote: bool = False) -> str:
    """Validate the worker base URL.

    By default only loopback HTTP/HTTPS URLs (localhost, 127.0.0.0/8, ::1,
    ::ffff:127.0.0.0/104) without embedded credentials or control characters
    are permitted. Non-loopback URLs require ``allow_remote=True`` AND ``https://``.
    """
    if not isinstance(url, str) or not url.strip():
        raise ClaudeMemError("Worker URL must be a non-empty string")
    raw = url.strip()
    if _has_control_chars(raw):
        raise ClaudeMemError("Worker URL must not contain CR/LF or control characters")

    parts = urllib.parse.urlsplit(raw)
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ClaudeMemError(f"Unsupported worker URL scheme: {scheme!r}")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ClaudeMemError(
            "Embedded user:pass credentials in worker URL are forbidden"
        )
    if parts.query or parts.fragment:
        raise ClaudeMemError(
            "Worker base URL must not contain query parameters or fragments"
        )

    host = parts.hostname
    if not host:
        raise ClaudeMemError("Worker URL must include a hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise ClaudeMemError(f"Invalid port in worker URL: {exc}") from exc
    if port is not None and (port < 1 or port > 65535):
        raise ClaudeMemError(f"Invalid port in worker URL: {port}")

    is_loopback = _is_loopback_host(host)
    if not is_loopback:
        if not allow_remote:
            raise ClaudeMemError(
                f"Non-loopback worker host {host!r} rejected (loopback-only by default)"
            )
        if scheme != "https":
            raise ClaudeMemError("Remote worker URLs must use https://")

    path = parts.path.rstrip("/")
    netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}{path}"


def derive_project_name(workspace_dir: str | Path) -> str:
    """Derive deterministic ``<basename>-<sha256_8>`` project identifier."""
    if isinstance(workspace_dir, Path):
        raw_dir = str(workspace_dir)
    elif isinstance(workspace_dir, str):
        raw_dir = workspace_dir
    else:
        raise ClaudeMemError("workspace_dir must be a string or Path")
    if not raw_dir.strip() or _has_control_chars(raw_dir):
        raise ClaudeMemError(
            "workspace_dir must be non-empty without control characters"
        )

    resolved = os.path.realpath(os.path.expanduser(raw_dir.strip()))
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:8]
    base = Path(resolved).name or "workspace"
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-") or "workspace"
    return f"{sanitized}-{digest}"


def _validate_project_token(value: str, label: str = "project") -> str:
    if not isinstance(value, str):
        raise ClaudeMemError(f"{label} must be a string")
    if _has_control_chars(value):
        raise ClaudeMemError(f"{label} must not contain CR/LF or control characters")
    stripped = value.strip()
    if not stripped:
        raise ClaudeMemError(f"{label} must not be empty or whitespace")
    return stripped


def resolve_project(
    *,
    project: str | None = None,
    workspace_dir: str | Path | None = None,
    configured_project: str | None = None,
) -> str:
    """Resolve and lock project identifier, failing closed on empty or conflicting values."""
    env_raw = os.environ.get("CLAUDE_MEM_PROJECT")
    env_locked: str | None = None
    if env_raw is not None and env_raw != "":
        env_locked = _validate_project_token(env_raw, "CLAUDE_MEM_PROJECT")

    cfg_locked: str | None = None
    if configured_project is not None:
        cfg_locked = _validate_project_token(configured_project, "configured project")
        if env_locked is not None and cfg_locked != env_locked:
            raise ClaudeMemError(
                f"Project mismatch: {cfg_locked!r} conflicts with locked CLAUDE_MEM_PROJECT {env_locked!r}"
            )

    locked = env_locked if env_locked is not None else cfg_locked

    explicit: str | None = None
    if project is not None:
        explicit = _validate_project_token(project, "project")

    derived: str | None = None
    if workspace_dir is not None:
        derived = derive_project_name(workspace_dir)

    if locked is not None:
        if explicit is not None and explicit != locked:
            raise ClaudeMemError(
                f"Project mismatch: {explicit!r} conflicts with locked project {locked!r}"
            )
        if explicit is None and derived is not None and derived != locked:
            raise ClaudeMemError(
                f"Workspace project {derived!r} conflicts with locked project {locked!r}"
            )
        return locked

    if explicit is not None:
        return explicit
    if derived is not None:
        return derived
    raise ClaudeMemError("project or workspace_dir is required (fail-closed)")


def _has_private_tag(text: str) -> bool:
    lower = text.lower()
    n = len(lower)
    for prefix, plen in (("<private", 8), ("</private", 9)):
        pos = 0
        while True:
            idx = lower.find(prefix, pos)
            if idx == -1:
                break
            after = idx + plen
            if prefix == "<private":
                if after == n or text[after] in _TAG_BOUNDARY_CHARS:
                    return True
            else:
                if after == n or text[after] in _CLOSE_BOUNDARY_CHARS:
                    return True
            pos = idx + 1
    return False


def _scan_open_private_header_end(text: str, start: int) -> tuple[int, bool]:
    """Scan ``<private ...>`` header using C-speed quote-aware ``str.find``.

    Returns ``(end_index_exclusive, is_self_closing)`` or ``(-1, False)`` if
    unclosed to EOF.
    """
    n = len(text)
    j = start
    while j < n:
        gt = text.find(">", j)
        if gt == -1:
            return -1, False
        sq = text.find("'", j, gt)
        dq = text.find('"', j, gt)
        if sq == -1 and dq == -1:
            is_self_closing = gt > start and text[gt - 1] == "/"
            return gt + 1, is_self_closing
        if sq != -1 and (dq == -1 or sq < dq):
            quote_char = "'"
            qpos = sq
        else:
            quote_char = '"'
            qpos = dq
        close_q = text.find(quote_char, qpos + 1)
        if close_q == -1:
            return -1, False
        j = close_q + 1
    return -1, False


def _strip_private_pass(text: str, *, strip_stray_close: bool) -> tuple[str, bool]:
    lower = text.lower()
    if "<private" not in lower and (not strip_stray_close or "</private" not in lower):
        return text, False

    n = len(text)
    i = 0
    depth = 0
    changed = False
    out: list[str] = []

    while i < n:
        idx = lower.find("<", i)
        if idx == -1:
            if depth == 0:
                out.append(text[i:])
            break

        if depth == 0 and idx > i:
            out.append(text[i:idx])

        if lower.startswith("<private", idx):
            after = idx + 8
            if after == n or text[after] in _TAG_BOUNDARY_CHARS:
                changed = True
                end_idx, self_closing = _scan_open_private_header_end(text, after)
                if end_idx == -1:
                    # Unclosed <private... to EOF: strip remainder.
                    i = n
                    break
                if not self_closing:
                    depth += 1
                i = end_idx
                continue

        if lower.startswith("</private", idx):
            after = idx + 9
            if after == n or text[after] in _CLOSE_BOUNDARY_CHARS:
                gt = text.find(">", after)
                if depth > 0:
                    changed = True
                    if gt == -1:
                        i = n
                        break
                    depth -= 1
                    i = gt + 1
                    continue
                if strip_stray_close:
                    changed = True
                    if gt == -1:
                        i = n
                        break
                    i = gt + 1
                    continue

        if depth == 0:
            out.append("<")
        i = idx + 1

    return "".join(out), changed


def strip_private_tags(text: str, *, max_passes: int = 16) -> str:
    """Strip ``<private>...</private>`` tags case-insensitively in linear time.

    Handles quoted attributes containing ``<`` or ``>``, self-closing tags,
    nested tags (innermost-first), stray ``</private>`` tags, unclosed
    ``<private...`` to EOF, and fails closed to ``""`` on pass exhaustion.
    """
    if not text:
        return ""
    cur = text
    for _ in range(max_passes):
        nxt, changed = _strip_private_pass(cur, strip_stray_close=False)
        if changed:
            cur = nxt
            continue
        nxt, changed = _strip_private_pass(cur, strip_stray_close=True)
        if changed:
            cur = nxt
            continue
        break
    if _has_private_tag(cur):
        return ""
    return cur


def redact_secrets(text: str) -> str:
    """Scrub Bearer tokens, common API keys, and PEM private keys."""
    if not text:
        return ""
    cur = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    cur = _BEARER_RE.sub("Bearer [REDACTED]", cur)
    for pattern in _SECRET_PATTERNS:
        cur = pattern.sub("[REDACTED]", cur)
    return cur


def scrub_text(text: str) -> str:
    """Apply quote-aware ``<private>`` stripping followed by secret redaction."""
    if not isinstance(text, str):
        return ""
    return redact_secrets(strip_private_tags(text))


def scrub_metadata(value: Any) -> Any:
    """Recursively scrub strings in metadata keys and values."""
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        return {scrub_metadata(k): scrub_metadata(v) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_metadata(item) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_metadata(item) for item in value)
    return value


def extract_observation_ids(payload: Any, *, project: str | None = None) -> list[int]:
    """Extract observation IDs from timeline/search payloads, ignoring ``User Prompt #<n>``."""
    ids: list[int] = []
    seen: set[int] = set()

    def _add(raw_id: Any) -> None:
        if isinstance(raw_id, bool):
            return
        try:
            num = int(raw_id)
        except (TypeError, ValueError):
            return
        if num > 0 and num not in seen:
            seen.add(num)
            ids.append(num)

    def _scan_text(text: str) -> None:
        cleaned = _USER_PROMPT_HEADING_RE.sub("", text)
        for m in _OBS_ID_RE.finditer(cleaned):
            _add(m.group(1) or m.group(2))

    if isinstance(payload, dict):
        if payload.get("isError") is True:
            return []
        for obs in payload.get("observations") or ():
            if isinstance(obs, dict):
                if project is not None and obs.get("project") != project:
                    continue
                _add(obs.get("id"))
        for item in payload.get("items") or payload.get("results") or ():
            if isinstance(item, dict):
                if project is not None and item.get("project") != project:
                    continue
                if item.get("kind") == "prompt" or item.get("type") == "prompt":
                    continue
                _add(item.get("id") or item.get("observation_id"))
        for part in payload.get("content") or ():
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                _scan_text(part["text"])
        if isinstance(payload.get("text"), str):
            _scan_text(payload["text"])
        if isinstance(payload.get("context"), str):
            _scan_text(payload["context"])
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, dict):
                if project is not None and item.get("project") != project:
                    continue
                if item.get("kind") == "prompt" or item.get("type") == "prompt":
                    continue
                _add(item.get("id") or item.get("observation_id"))
    elif isinstance(payload, str):
        _scan_text(payload)

    return ids


def _filter_rows_by_project(rows: Any, project: str) -> list[dict[str, Any]]:
    if not isinstance(rows, list):
        return []
    return [
        row for row in rows if isinstance(row, dict) and row.get("project") == project
    ]


def build_mcp_preset(
    *,
    transport: str = "stdio",
    server_name: str = "claude-mem",
) -> dict[str, Any]:
    """Build an opt-in MCP server config entry using pinned transports."""
    mode = transport.strip().lower()
    if mode == "stdio":
        entry: dict[str, Any] = {
            "command": "npx",
            "args": ["-y", PINNED_MCP_NPX_PACKAGE, "mcp"],
        }
    elif mode == "http":
        entry = {
            "url": HOSTED_MCP_URL,
        }
    else:
        raise ClaudeMemError(
            f"Unsupported MCP transport {transport!r} (expected 'stdio' or 'http')"
        )
    return {"mcpServers": {server_name: entry}}


@dataclass
class ClaudeMemConfig:
    """Configuration for the opt-in Claude-Mem bridge."""

    enabled: bool = False
    base_url: str = DEFAULT_BASE_URL
    project: str | None = None
    workspace_dir: str | Path | None = None
    token: str | None = None
    allow_save: bool = False
    allow_remote: bool = False
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_response_bytes: int = MAX_RESPONSE_BYTES

    @classmethod
    def from_env(cls, *, workspace_dir: str | Path | None = None) -> "ClaudeMemConfig":
        enabled = os.environ.get("CLAUDE_MEM_ENABLED", "").strip().lower() in _TRUTHY
        allow_save = (
            os.environ.get("CLAUDE_MEM_ALLOW_SAVE", "").strip().lower() in _TRUTHY
        )
        allow_remote = (
            os.environ.get("CLAUDE_MEM_ALLOW_REMOTE", "").strip().lower() in _TRUTHY
        )
        base_url = os.environ.get("CLAUDE_MEM_URL", DEFAULT_BASE_URL)
        project = os.environ.get("CLAUDE_MEM_PROJECT") or None
        token = os.environ.get("CLAUDE_MEM_TOKEN") or None
        return cls(
            enabled=enabled,
            base_url=base_url,
            project=project,
            workspace_dir=workspace_dir,
            token=token,
            allow_save=allow_save,
            allow_remote=allow_remote,
        )


class ClaudeMemClient:
    """Stdlib-only client for the Claude-Mem ``:37777`` worker."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        base_url: str = DEFAULT_BASE_URL,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
        token: str | None = None,
        allow_save: bool = False,
        allow_remote: bool = False,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self.enabled = bool(enabled)
        self.allow_save = bool(allow_save)
        self.allow_remote = bool(allow_remote)
        self.base_url = validate_worker_url(base_url, allow_remote=self.allow_remote)
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.token = token.strip() if isinstance(token, str) and token.strip() else None

        self._locked_project: str | None = None
        env_raw = os.environ.get("CLAUDE_MEM_PROJECT")
        if env_raw is not None and env_raw != "":
            self._locked_project = resolve_project(
                project=project, workspace_dir=workspace_dir
            )
        elif project is not None:
            self._locked_project = _validate_project_token(project, "project")
        elif workspace_dir is not None:
            self._locked_project = derive_project_name(workspace_dir)

        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def _resolve_project(
        self,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
    ) -> str:
        return resolve_project(
            project=project,
            workspace_dir=workspace_dir,
            configured_project=self._locked_project,
        )

    def _disabled_response(self) -> dict[str, Any]:
        return {
            "ok": False,
            "disabled": True,
            "error": "Claude-Mem integration is disabled",
        }

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        query_params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        include_auth: bool = True,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if query_params:
            clean_params = {
                k: v for k, v in query_params.items() if v is not None and v != ""
            }
            if clean_params:
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}{urllib.parse.urlencode(clean_params)}"

        data_bytes: bytes | None = None
        headers: dict[str, str] = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }
        if body is not None:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if include_auth and self.token:
            headers["X-Claude-Mem-Token"] = self.token
            headers["Authorization"] = f"Bearer {self.token}"

        # Defense in depth: ensure no Origin/Referer/Sec-Fetch-* headers are attached.
        headers = {
            k: v
            for k, v in headers.items()
            if k.lower() not in _FORBIDDEN_HEADER_NAMES
            and not k.lower().startswith("sec-fetch-")
        }

        req = urllib.request.Request(
            url, data=data_bytes, headers=headers, method=method
        )
        try:
            with self._opener.open(req, timeout=self.timeout_seconds) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                if status is None or status < 200 or status >= 300:
                    return {
                        "ok": False,
                        "offline": bool(
                            status is None or status >= 500 or 300 <= status < 400
                        ),
                        "status": status,
                        "error": f"Unexpected HTTP status {status}",
                    }
                content_length_raw = (
                    resp.headers.get("Content-Length") if resp.headers else None
                )
                expected_len: int | None = None
                if content_length_raw is not None:
                    try:
                        expected_len = int(content_length_raw.strip())
                    except ValueError:
                        return {
                            "ok": False,
                            "offline": True,
                            "error": f"Invalid Content-Length header: {content_length_raw!r}",
                        }
                    if expected_len < 0 or expected_len > self.max_response_bytes:
                        return {
                            "ok": False,
                            "offline": True,
                            "error": f"Response Content-Length {expected_len} exceeds cap {self.max_response_bytes}",
                        }
                raw = resp.read(self.max_response_bytes + 1)
                if len(raw) > self.max_response_bytes:
                    return {
                        "ok": False,
                        "offline": True,
                        "error": f"Response exceeded {self.max_response_bytes} byte limit",
                    }
                if expected_len is not None and len(raw) < expected_len:
                    return {
                        "ok": False,
                        "offline": True,
                        "error": f"Incomplete response body ({len(raw)} < {expected_len} bytes)",
                    }
                payload = json.loads(raw.decode("utf-8"))
                return {
                    "ok": True,
                    "offline": False,
                    "status": status,
                    "payload": payload,
                }
        except urllib.error.HTTPError as exc:
            code = exc.code
            return {
                "ok": False,
                "offline": bool(code >= 500 or 300 <= code < 400),
                "status": code,
                "error": f"HTTP {code}: {exc.reason}",
            }
        except (
            http.client.IncompleteRead,
            urllib.error.URLError,
            OSError,
            TimeoutError,
            RecursionError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
        ) as exc:
            return {"ok": False, "offline": True, "error": str(exc)}

    def health(self) -> dict[str, Any]:
        """Call ``GET /api/health`` without sending auth headers."""
        if not self.enabled:
            return self._disabled_response()
        res = self._request_json("GET", "/api/health", include_auth=False)
        if not res["ok"]:
            return res
        return {
            "ok": True,
            "offline": False,
            "status": res["status"],
            "data": res["payload"],
        }

    def search(
        self,
        query: str,
        *,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
        obs_type: str | None = None,
        result_type: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Call ``GET /api/search?format=json`` with project filtering."""
        if not self.enabled:
            return self._disabled_response()
        target_project = self._resolve_project(
            project=project, workspace_dir=workspace_dir
        )
        params: dict[str, Any] = {
            "format": "json",
            "project": target_project,
            "query": query,
            "limit": int(limit),
            "offset": int(offset),
        }
        if obs_type:
            params["obs_type"] = obs_type
        if result_type:
            params["type"] = result_type

        res = self._request_json(
            "GET", "/api/search", query_params=params, include_auth=True
        )
        if not res["ok"]:
            return res

        payload = res["payload"]
        if isinstance(payload, dict):
            observations = _filter_rows_by_project(
                payload.get("observations"), target_project
            )
            sessions = _filter_rows_by_project(payload.get("sessions"), target_project)
            prompts = _filter_rows_by_project(payload.get("prompts"), target_project)
            results = _filter_rows_by_project(payload.get("results"), target_project)
            total = len(observations) + len(sessions) + len(prompts)
            if total == 0 and results:
                total = len(results)
            return {
                "ok": True,
                "offline": False,
                "project": target_project,
                "observations": observations,
                "sessions": sessions,
                "prompts": prompts,
                "results": results,
                "totalResults": total,
            }
        if isinstance(payload, list):
            rows = _filter_rows_by_project(payload, target_project)
            return {
                "ok": True,
                "offline": False,
                "project": target_project,
                "observations": rows,
                "sessions": [],
                "prompts": [],
                "results": rows,
                "totalResults": len(rows),
            }
        return {
            "ok": True,
            "offline": False,
            "project": target_project,
            "observations": [],
            "sessions": [],
            "prompts": [],
            "results": [],
            "totalResults": 0,
            "scalar": payload,
        }

    def semantic_search(
        self,
        query: str,
        *,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
        obs_type: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        """Call ``POST /api/context/semantic`` (>=3 chars) or fall back to ``/api/search``."""
        if not self.enabled:
            return self._disabled_response()
        target_project = self._resolve_project(
            project=project, workspace_dir=workspace_dir
        )
        trimmed = query.strip() if isinstance(query, str) else ""
        if not trimmed:
            return {
                "ok": True,
                "offline": False,
                "project": target_project,
                "observations": [],
                "results": [],
                "totalResults": 0,
                "short_circuited": True,
            }
        if len(trimmed) < 3:
            fallback = self.search(
                trimmed,
                project=project,
                workspace_dir=workspace_dir,
                obs_type=obs_type,
                limit=limit,
            )
            if not fallback.get("ok"):
                return {
                    "ok": False,
                    "offline": True,
                    "status": fallback.get("status"),
                    "error": fallback.get("error", "Fallback search failed"),
                }
            fallback["fallback"] = True
            return fallback

        body: dict[str, Any] = {
            "q": trimmed,
            "project": target_project,
            "limit": int(limit),
        }
        if obs_type:
            body["obs_type"] = obs_type

        res = self._request_json(
            "POST", "/api/context/semantic", body=body, include_auth=True
        )
        if not res["ok"]:
            return {
                "ok": False,
                "offline": True,
                "status": res.get("status"),
                "error": res.get("error", "Semantic search failed"),
            }
        payload = res["payload"]
        if isinstance(payload, dict):
            observations = _filter_rows_by_project(
                payload.get("observations"), target_project
            )
            results = _filter_rows_by_project(payload.get("results"), target_project)
            items = _filter_rows_by_project(payload.get("items"), target_project)
            merged = observations or results or items
            has_context = isinstance(payload.get("context"), str)
            context_text = payload.get("context") if has_context else ""
            obs_ids = extract_observation_ids(payload, project=target_project)
            raw_count = payload.get("count")
            if (
                isinstance(raw_count, int)
                and not isinstance(raw_count, bool)
                and raw_count >= 0
            ):
                count_val = raw_count
            else:
                count_val = len(merged) if merged else len(obs_ids)
            total_results = len(merged) if merged else count_val
            out: dict[str, Any] = {
                "ok": True,
                "offline": False,
                "project": target_project,
                "observations": observations,
                "results": merged,
                "observation_ids": obs_ids,
                "count": count_val,
                "totalResults": total_results,
            }
            if has_context:
                out["context"] = context_text
            return out
        if isinstance(payload, list):
            rows = _filter_rows_by_project(payload, target_project)
            return {
                "ok": True,
                "offline": False,
                "project": target_project,
                "observations": rows,
                "results": rows,
                "totalResults": len(rows),
            }
        return {
            "ok": True,
            "offline": False,
            "project": target_project,
            "observations": [],
            "results": [],
            "totalResults": 0,
        }

    def timeline(
        self,
        *,
        anchor: int | None = None,
        query: str | None = None,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
        depth_before: int = 5,
        depth_after: int = 5,
    ) -> dict[str, Any]:
        """Call ``GET /api/timeline`` enforcing ``anchor`` XOR ``query``."""
        if not self.enabled:
            return self._disabled_response()
        has_anchor = anchor is not None
        has_query = isinstance(query, str) and bool(query.strip())
        if has_anchor == has_query:
            raise ClaudeMemError(
                "timeline requires exactly one of 'anchor' or 'query' (XOR)"
            )
        target_project = self._resolve_project(
            project=project, workspace_dir=workspace_dir
        )

        params: dict[str, Any] = {
            "project": target_project,
            "depth_before": int(depth_before),
            "depth_after": int(depth_after),
        }
        if has_anchor:
            params["anchor"] = int(anchor)  # type: ignore[arg-type]
        else:
            params["query"] = query.strip()  # type: ignore[union-attr]

        res = self._request_json(
            "GET", "/api/timeline", query_params=params, include_auth=True
        )
        if not res["ok"]:
            return res

        payload = res["payload"]
        if isinstance(payload, dict) and payload.get("isError") is True:
            return {
                "ok": False,
                "offline": False,
                "project": target_project,
                "error": "Timeline returned isError=true",
            }

        observations = (
            _filter_rows_by_project(payload.get("observations"), target_project)
            if isinstance(payload, dict)
            else []
        )
        items = (
            _filter_rows_by_project(payload.get("items"), target_project)
            if isinstance(payload, dict)
            else _filter_rows_by_project(payload, target_project)
        )
        obs_ids = extract_observation_ids(payload, project=target_project)
        return {
            "ok": True,
            "offline": False,
            "project": target_project,
            "observations": observations,
            "items": items,
            "observation_ids": obs_ids,
        }

    def observations_batch(
        self,
        ids: list[int],
        *,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        """Call ``POST /api/observations/batch`` with ``countAccess: false``."""
        if not self.enabled:
            return self._disabled_response()
        target_project = self._resolve_project(
            project=project, workspace_dir=workspace_dir
        )
        clean_ids = [int(i) for i in ids if not isinstance(i, bool) and int(i) > 0]
        if not clean_ids:
            return {
                "ok": True,
                "offline": False,
                "project": target_project,
                "observations": [],
            }

        body = {
            "ids": clean_ids,
            "project": target_project,
            "countAccess": False,
        }
        res = self._request_json(
            "POST", "/api/observations/batch", body=body, include_auth=True
        )
        if not res["ok"]:
            return res

        payload = res["payload"]
        raw_obs = payload.get("observations") if isinstance(payload, dict) else payload
        filtered = _filter_rows_by_project(raw_obs, target_project)
        return {
            "ok": True,
            "offline": False,
            "project": target_project,
            "observations": filtered,
        }

    def save_memory(
        self,
        text: str,
        *,
        title: str | None = None,
        project: str | None = None,
        workspace_dir: str | Path | None = None,
        metadata: dict[str, Any] | None = None,
        allow_save: bool | None = None,
    ) -> dict[str, Any]:
        """Opt-in ``POST /api/memory/save`` with pre-save scrubbing and 2xx refusal check."""
        if not self.enabled:
            return self._disabled_response()
        effective_allow = self.allow_save if allow_save is None else bool(allow_save)
        if not effective_allow:
            return {
                "ok": False,
                "saved": False,
                "refused": True,
                "error": "Save is disabled by default (allow_save=False)",
            }
        target_project = self._resolve_project(
            project=project, workspace_dir=workspace_dir
        )
        clean_text = scrub_text(text).strip()
        if not clean_text:
            return {
                "ok": False,
                "saved": False,
                "refused": True,
                "error": "Memory text is empty after <private> and secret redaction",
            }

        body: dict[str, Any] = {
            "text": clean_text,
            "project": target_project,
        }
        if title is not None:
            clean_title = scrub_text(title).strip()
            if clean_title:
                body["title"] = clean_title
        if metadata is not None:
            body["metadata"] = scrub_metadata(metadata)

        res = self._request_json(
            "POST", "/api/memory/save", body=body, include_auth=True
        )
        if not res["ok"]:
            return {**res, "saved": False}

        payload = res["payload"]
        if isinstance(payload, dict) and (
            payload.get("success") is False
            or payload.get("saved") is False
            or payload.get("ok") is False
        ):
            return {
                "ok": False,
                "saved": False,
                "offline": False,
                "status": res["status"],
                "error": str(
                    payload.get("error")
                    or payload.get("message")
                    or "Worker refused save"
                ),
                "data": payload,
            }
        return {
            "ok": True,
            "saved": True,
            "offline": False,
            "project": target_project,
            "data": payload,
        }


MCP_TOOLS = [
    {
        "name": "claude_mem_health",
        "description": "Check local Claude-Mem (:37777) worker health without auth headers.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "claude_mem_search",
        "description": "Search project-scoped Claude-Mem index (step 1 of progressive disclosure).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "project": {"type": "string"},
                "workspace_dir": {"type": "string"},
                "obs_type": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
            },
            "required": ["query"],
        },
    },
    {
        "name": "claude_mem_timeline",
        "description": "Fetch timeline context around anchor OR query (step 2 of progressive disclosure).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "anchor": {"type": "integer"},
                "query": {"type": "string"},
                "project": {"type": "string"},
                "workspace_dir": {"type": "string"},
            },
        },
    },
    {
        "name": "claude_mem_observations",
        "description": "Fetch full observations by ID with countAccess=false (step 3 of progressive disclosure).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ids": {"type": "array", "items": {"type": "integer"}},
                "project": {"type": "string"},
                "workspace_dir": {"type": "string"},
            },
            "required": ["ids"],
        },
    },
]


def _opt_str_arg(args: dict[str, Any], key: str) -> str | None:
    val = args.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ClaudeMemError(f"{key} must be a string")
    return val


def handle_mcp_request(req: Any, client: ClaudeMemClient) -> dict[str, Any] | None:
    """Handle one JSON-RPC request for the optional stdio bridge."""
    if not isinstance(req, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32600,
                "message": "Invalid Request: expected JSON object",
            },
        }
    method = req.get("method")
    req_id = req.get("id")
    raw_params = req.get("params")
    if method == "notifications/initialized" or req_id is None:
        return None
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32602,
                "message": "Invalid params: params must be an object",
            },
        }
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        raw_args = params.get("arguments")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: arguments must be an object",
                },
            }
        try:
            if name == "claude_mem_health":
                out = client.health()
            elif name == "claude_mem_search":
                raw_query = args.get("query")
                if not isinstance(raw_query, str):
                    raise ClaudeMemError("query must be a string")
                raw_limit = args.get("limit", 20)
                if (
                    isinstance(raw_limit, bool)
                    or not isinstance(raw_limit, int)
                    or raw_limit <= 0
                ):
                    raise ClaudeMemError("limit must be a positive integer")
                raw_offset = args.get("offset", 0)
                if (
                    isinstance(raw_offset, bool)
                    or not isinstance(raw_offset, int)
                    or raw_offset < 0
                ):
                    raise ClaudeMemError("offset must be a non-negative integer")
                out = client.search(
                    raw_query,
                    project=_opt_str_arg(args, "project"),
                    workspace_dir=_opt_str_arg(args, "workspace_dir"),
                    obs_type=_opt_str_arg(args, "obs_type"),
                    limit=raw_limit,
                    offset=raw_offset,
                )
            elif name == "claude_mem_timeline":
                raw_anchor = args.get("anchor")
                if raw_anchor is not None and (
                    isinstance(raw_anchor, bool)
                    or not isinstance(raw_anchor, int)
                    or raw_anchor <= 0
                ):
                    raise ClaudeMemError("anchor must be a positive integer")
                out = client.timeline(
                    anchor=raw_anchor,
                    query=_opt_str_arg(args, "query"),
                    project=_opt_str_arg(args, "project"),
                    workspace_dir=_opt_str_arg(args, "workspace_dir"),
                )
            elif name == "claude_mem_observations":
                raw_ids = args.get("ids")
                if not isinstance(raw_ids, list):
                    raise ClaudeMemError("ids must be a list of positive integers")
                clean_ids: list[int] = []
                for item in raw_ids:
                    if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
                        raise ClaudeMemError("ids must contain positive integers")
                    clean_ids.append(item)
                out = client.observations_batch(
                    clean_ids,
                    project=_opt_str_arg(args, "project"),
                    workspace_dir=_opt_str_arg(args, "workspace_dir"),
                )
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
        except (ClaudeMemError, TypeError, ValueError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": not bool(out.get("ok")),
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(out, ensure_ascii=False, indent=2),
                    }
                ],
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "preset":
        transport = args[1] if len(args) > 1 else "stdio"
        print(json.dumps(build_mcp_preset(transport=transport), indent=2))
        return 0
    if args and args[0] == "mcp":
        cfg = ClaudeMemConfig.from_env()
        client = ClaudeMemClient(
            enabled=cfg.enabled,
            base_url=cfg.base_url,
            project=cfg.project,
            token=cfg.token,
            allow_save=cfg.allow_save,
            allow_remote=cfg.allow_remote,
        )
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except (json.JSONDecodeError, ValueError) as exc:
                sys.stdout.write(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": str(exc)},
                        }
                    )
                    + "\n"
                )
                sys.stdout.flush()
                continue
            resp = handle_mcp_request(req, client)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        return 0
    print("Usage: claude_mem_bridge.py [preset [stdio|http] | mcp]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
