#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import ctypes
import html as html_lib
import http.cookiejar
import json
import locale
import logging
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any


APP_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = APP_DIR / "config.json"
DEFAULT_LOG_PATH = APP_DIR / "logs" / "autoconnect.log"
JS_COMPONENT_SAFE = "-_.!~*'()"
NO_WINDOW_CREATIONFLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
LOG_CONTEXT = {"run_id": "-", "stage": "-"}
SENSITIVE_HEADER_NAMES = {"set-cookie", "cookie", "authorization", "proxy-authorization"}
SENSITIVE_FIELDS = (
    "password",
    "userId",
    "userName",
    "userIndex",
    "queryString",
    "operatorPwd",
    "operatorUserId",
    "validcode",
    "userMac",
    "userIp",
    "mac",
)


DEFAULT_CONFIG: dict[str, Any] = {
    "target_ssid": "莞工全光无线",
    "wifi": {
        "connect_when_disconnected": True,
        "connect_timeout_seconds": 90,
        "connect_poll_interval_seconds": 3,
        "connect_retry_interval_seconds": 15,
        "interface_name": "",
    },
    "portal_host": "login.dgut.edu.cn",
    "portal_origin": "http://login.dgut.edu.cn",
    "portal_base": "http://login.dgut.edu.cn/eportal/",
    "ssl_fallback_to_http": True,
    "service": "",
    "timeouts": {
        "http_seconds": 8,
        "online_poll_seconds": 20,
        "online_poll_interval_seconds": 2,
        "portal_post_retries": 2,
        "portal_post_retry_delay_seconds": 2,
        "loop_interval_seconds": 180,
        "failure_interval_seconds": 300,
    },
    "connectivity_min_successes": 1,
    "detect_urls": [
        "http://www.msftconnecttest.com/redirect",
        "http://www.msftconnecttest.com/connecttest.txt",
        "http://www.msftncsi.com/ncsi.txt",
        "http://captive.apple.com/hotspot-detect.html",
        "http://detectportal.firefox.com/canonical.html",
        "http://123.123.123.123/",
    ],
    "connectivity_checks": [
        {
            "url": "http://www.baidu.com/robots.txt",
            "status": 200,
            "contains": "Baiduspider",
            "required": True,
        },
        {
            "url": "http://www.msftconnecttest.com/connecttest.txt",
            "contains": "Microsoft Connect Test",
        },
        {
            "url": "http://www.msftncsi.com/ncsi.txt",
            "contains": "Microsoft NCSI",
        },
        {
            "url": "http://connectivitycheck.gstatic.com/generate_204",
            "status": 204,
        },
    ],
    "credentials": {
        "username": "",
        "password_dpapi_file": "secrets/password.txt",
        "username_env": "DGUT_NET_USERNAME",
        "password_env": "DGUT_NET_PASSWORD",
    },
    "logging": {
        "log_file": "logs/autoconnect.log",
        "keep_failure_responses": True,
        "failure_response_dir": "logs/failures",
    },
    "headers": {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/125.0.0.0 Safari/537.36"
        )
    },
}


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: Any
    body: bytes

    @property
    def text(self) -> str:
        return decode_body(self.body, self.headers.get("Content-Type", ""))


class PortalError(RuntimeError):
    pass


class ContextFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.run_id = LOG_CONTEXT.get("run_id", "-")
        record.stage = LOG_CONTEXT.get("stage", "-")
        return True


class StageTimer:
    def __init__(self, logger: logging.Logger, stage: str, **details: Any):
        self.logger = logger
        self.stage = stage
        self.details = details
        self.previous_stage = "-"
        self.start = 0.0

    def __enter__(self):
        self.previous_stage = LOG_CONTEXT.get("stage", "-")
        LOG_CONTEXT["stage"] = self.stage
        self.start = time.perf_counter()
        if self.details:
            self.logger.info("Stage start: %s %s", self.stage, format_kv(self.details))
        else:
            self.logger.info("Stage start: %s", self.stage)
        return self

    def __exit__(self, exc_type, exc, tb):
        elapsed_ms = int((time.perf_counter() - self.start) * 1000)
        if exc:
            self.logger.error("Stage failed: %s elapsed_ms=%s error=%s", self.stage, elapsed_ms, exc)
        else:
            self.logger.info("Stage end: %s elapsed_ms=%s", self.stage, elapsed_ms)
        LOG_CONTEXT["stage"] = self.previous_stage
        return False


def format_kv(values: dict[str, Any]) -> str:
    return " ".join(f"{key}={value}" for key, value in values.items())


def js_encode_component(value: str) -> str:
    return urllib.parse.quote(value, safe=JS_COMPONENT_SAFE)


def js_double_encode_component(value: str) -> str:
    return js_encode_component(js_encode_component(value))


def decode_body(body: bytes, content_type: str = "") -> str:
    match = re.search(r"charset=([\w-]+)", content_type, re.I)
    candidates = []
    if match:
        candidates.append(match.group(1))
    candidates.extend(["utf-8-sig", "utf-8", "gbk"])
    seen: set[str] = set()
    for enc in candidates:
        if enc.lower() in seen:
            continue
        seen.add(enc.lower())
        try:
            return body.decode(enc)
        except UnicodeDecodeError:
            continue
        except LookupError:
            continue
    return body.decode("utf-8", errors="replace")


def load_config(path: Path) -> dict[str, Any]:
    if not path.exists():
        return DEFAULT_CONFIG.copy()
    with path.open("r", encoding="utf-8-sig") as f:
        user_config = json.load(f)
    return merge_dicts(DEFAULT_CONFIG.copy(), user_config)


def merge_dicts(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            base[key] = merge_dicts(base[key], value)
        else:
            base[key] = value
    return base


def resolve_path(value: str | None, base: Path = APP_DIR) -> Path | None:
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    return path


def setup_logging(config: dict[str, Any], verbose: bool = False) -> logging.Logger:
    log_path = resolve_path(config.get("logging", {}).get("log_file"), APP_DIR) or DEFAULT_LOG_PATH
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("autoconnect")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    context_filter = ContextFilter()

    fmt = logging.Formatter("%(asctime)s %(levelname)s run=%(run_id)s stage=%(stage)s %(message)s")
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(fmt)
    file_handler.setLevel(logging.DEBUG)
    file_handler.addFilter(context_filter)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter("%(levelname)s run=%(run_id)s stage=%(stage)s %(message)s"))
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_handler.addFilter(context_filter)
    logger.addHandler(console_handler)
    return logger


def make_run_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + f"-{os.getpid()}"


def log_runtime_context(logger: logging.Logger, config_path: Path, config: dict[str, Any], argv: list[str]) -> None:
    timeouts = config.get("timeouts", {})
    wifi = config.get("wifi", {})
    logger.info(
        "Runtime context: pid=%s python=%s cwd=%s script=%s config=%s argv=%s",
        os.getpid(),
        sys.executable,
        os.getcwd(),
        Path(__file__).resolve(),
        config_path,
        " ".join(redact_argv(argv)),
    )
    logger.info(
        "Config summary: target_ssid=%s portal_host=%s portal_base=%s ssl_fallback_to_http=%s "
        "http_timeout=%s online_poll=%s wifi_auto=%s wifi_timeout=%s retries=%s",
        config.get("target_ssid", ""),
        config.get("portal_host", ""),
        config.get("portal_base", ""),
        config.get("ssl_fallback_to_http", True),
        timeouts.get("http_seconds"),
        timeouts.get("online_poll_seconds"),
        wifi.get("connect_when_disconnected"),
        wifi.get("connect_timeout_seconds"),
        timeouts.get("portal_post_retries"),
    )


def redact_argv(argv: list[str]) -> list[str]:
    redacted: list[str] = []
    hide_next = False
    for arg in argv:
        if hide_next:
            redacted.append("<redacted>")
            hide_next = False
            continue
        if arg.lower() in {"--password", "-p"}:
            redacted.append(arg)
            hide_next = True
        else:
            redacted.append(arg)
    return redacted


def get_current_ssid(logger: logging.Logger, expected_ssid: str | None = None) -> str | None:
    try:
        proc = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True,
            timeout=8,
            **subprocess_no_window_kwargs(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Failed to run netsh: %s", exc)
        return None
    if proc.returncode != 0:
        stderr = decode_best_effort(proc.stderr)
        logger.debug("netsh returned %s: %s", proc.returncode, stderr.strip())
        return None
    candidates: list[str] = []
    for text in decode_netsh_candidates(proc.stdout):
        ssid = parse_ssid_from_netsh(text)
        if not ssid:
            continue
        if expected_ssid and ssid == expected_ssid:
            return ssid
        if ssid not in candidates:
            candidates.append(ssid)
    if candidates:
        logger.debug("SSID decode candidates: %s", candidates)
        return candidates[0]
    return None


def connect_to_wifi_profile(config: dict[str, Any], target_ssid: str, logger: logging.Logger) -> bool:
    wifi_config = config.get("wifi", {})
    command = ["netsh", "wlan", "connect", f"name={target_ssid}"]
    interface_name = str(wifi_config.get("interface_name", "")).strip()
    if interface_name:
        command.append(f"interface={interface_name}")

    logger.info("Connecting to Wi-Fi profile: %s", target_ssid)
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            timeout=15,
            **subprocess_no_window_kwargs(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Failed to start Wi-Fi connect command: %s", exc)
        return False

    stdout = decode_best_effort(proc.stdout).strip()
    stderr = decode_best_effort(proc.stderr).strip()
    if stdout:
        logger.debug("Wi-Fi connect stdout: %s", stdout)
    if stderr:
        logger.debug("Wi-Fi connect stderr: %s", stderr)
    if proc.returncode != 0:
        logger.warning("Wi-Fi connect command returned %s", proc.returncode)
        return False
    return True


def ensure_target_wifi_connected(config: dict[str, Any], logger: logging.Logger, target_ssid: str) -> bool:
    current_ssid = get_current_ssid(logger, target_ssid)
    logger.info("Current SSID: %s", current_ssid or "<none>")
    if current_ssid == target_ssid:
        return True

    wifi_config = config.get("wifi", {})
    if not wifi_config.get("connect_when_disconnected", True):
        logger.info("SSID is not target network %r and auto Wi-Fi connect is disabled", target_ssid)
        return False

    if current_ssid:
        logger.info("Current SSID is %r, target is %r; trying target Wi-Fi", current_ssid, target_ssid)
    else:
        logger.info("No current SSID; trying target Wi-Fi %r", target_ssid)

    if not connect_to_wifi_profile(config, target_ssid, logger):
        logger.info("Wi-Fi connect command did not report success; polling anyway in case Windows is already connecting")

    deadline = time.time() + int(wifi_config.get("connect_timeout_seconds", 90))
    interval = max(1, int(wifi_config.get("connect_poll_interval_seconds", 3)))
    retry_interval = max(interval, int(wifi_config.get("connect_retry_interval_seconds", 15)))
    next_retry = time.time() + retry_interval
    while time.time() <= deadline:
        current_ssid = get_current_ssid(logger, target_ssid)
        logger.info("Wi-Fi connect poll: current SSID: %s", current_ssid or "<none>")
        if current_ssid == target_ssid:
            return True
        if time.time() >= next_retry:
            connect_to_wifi_profile(config, target_ssid, logger)
            next_retry = time.time() + retry_interval
        time.sleep(interval)

    logger.warning("Timed out waiting for Wi-Fi SSID %r", target_ssid)
    return False


def decode_netsh_candidates(data: bytes) -> list[str]:
    encodings = ["utf-8-sig", "utf-8", locale.getpreferredencoding(False) or "", "gbk", "cp936"]
    result: list[str] = []
    seen: set[str] = set()
    for enc in encodings:
        if not enc or enc.lower() in seen:
            continue
        seen.add(enc.lower())
        try:
            result.append(data.decode(enc))
        except UnicodeDecodeError:
            continue
        except LookupError:
            continue
    if not result:
        result.append(data.decode("utf-8", errors="replace"))
    return result


def decode_best_effort(data: bytes) -> str:
    return decode_netsh_candidates(data)[0]


def parse_ssid_from_netsh(text: str) -> str | None:
    for line in text.splitlines():
        if re.match(r"^\s*SSID\s*:", line, re.I) and not re.match(r"^\s*BSSID\s*:", line, re.I):
            return line.split(":", 1)[1].strip() or None
    return None


def subprocess_no_window_kwargs() -> dict[str, Any]:
    if os.name != "nt":
        return {}

    kwargs: dict[str, Any] = {}
    if NO_WINDOW_CREATIONFLAGS:
        kwargs["creationflags"] = NO_WINDOW_CREATIONFLAGS

    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = 0
    kwargs["startupinfo"] = startupinfo
    return kwargs


def decrypt_dpapi_secure_string(path: Path, logger: logging.Logger) -> str:
    if not path.exists():
        raise PortalError(f"Password file not found: {path}")
    ps = (
        "$ErrorActionPreference='Stop';"
        f"$raw=Get-Content -Raw -LiteralPath {powershell_quote(str(path))};"
        "$raw=$raw.Trim();"
        "$raw=$raw.Trim([char]0xFEFF);"
        "$s=$raw | ConvertTo-SecureString;"
        "$p=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s);"
        "try{[Runtime.InteropServices.Marshal]::PtrToStringBSTR($p)}"
        "finally{[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p)}"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            **subprocess_no_window_kwargs(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PortalError(f"Failed to decrypt password with PowerShell: {exc}") from exc
    if proc.returncode != 0:
        logger.debug("PowerShell decrypt stderr: %s", proc.stderr.strip())
        raise PortalError("Failed to decrypt password. Run setup_credentials.ps1 again under this Windows user.")
    return proc.stdout.rstrip("\r\n")


def powershell_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def load_credentials(config: dict[str, Any], logger: logging.Logger) -> tuple[str, str]:
    cred = config.get("credentials", {})
    username = os.environ.get(cred.get("username_env", "DGUT_NET_USERNAME"), "") or cred.get("username", "")
    password = os.environ.get(cred.get("password_env", "DGUT_NET_PASSWORD"), "")
    if not password:
        password_path = resolve_path(cred.get("password_dpapi_file"), APP_DIR)
        if password_path:
            password = decrypt_dpapi_secure_string(password_path, logger)
    if not username:
        raise PortalError("Username is not configured. Run setup_credentials.ps1 first.")
    if not password:
        raise PortalError("Password is not configured. Run setup_credentials.ps1 first.")
    return username, password


def summarize_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query_keys = ",".join(sorted({key for key, _ in query_pairs}))
    return (
        f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        f"?query_len={len(parsed.query)}&query_keys={query_keys or '-'}"
    )


def summarize_response_body(response: HttpResponse) -> str:
    text = response.text.strip()
    if not text:
        return "empty"
    if text.startswith("{"):
        try:
            payload = json.loads(text)
            keys = ",".join(sorted(str(key) for key in payload.keys()))
            result = payload.get("result", "-")
            message = redact_sensitive_text(str(payload.get("message", ""))[:80])
            return f"json keys={keys} result={result} message={message!r}"
        except json.JSONDecodeError:
            return f"json-like invalid len={len(text)}"
    title_match = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:80] if title_match else ""
    return f"text len={len(text)} title={title!r}"


def summarize_request_body(data: bytes | None, headers: dict[str, str]) -> str:
    if not data:
        return "empty"
    content_type = ""
    for name, value in headers.items():
        if name.lower() == "content-type":
            content_type = value
            break
    text = decode_body(data, content_type)
    if "application/x-www-form-urlencoded" in content_type.lower():
        fields = parse_raw_form_preserve_encoded(text)
        return f"form fields={len(fields)} keys={','.join(sorted(fields.keys())) or '-'} bytes={len(data)}"
    if text.lstrip().startswith("{"):
        try:
            payload = json.loads(text)
            keys = ",".join(sorted(str(key) for key in payload.keys()))
            return f"json keys={keys or '-'} bytes={len(data)}"
        except json.JSONDecodeError:
            return f"json-like invalid bytes={len(data)}"
    return f"raw bytes={len(data)}"


def rewrite_url_scheme(url: str, scheme: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return urllib.parse.urlunparse((scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))


def should_retry_https_as_http(config: dict[str, Any], url: str, exc: BaseException) -> bool:
    if not config.get("ssl_fallback_to_http", True):
        return False
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != config.get("portal_host", "login.dgut.edu.cn"):
        return False
    text = repr(exc)
    return "SSL" in text or "ssl" in text or "handshake" in text.lower()


def normalize_portal_url_scheme(url: str, config: dict[str, Any]) -> str:
    portal_origin = urllib.parse.urlparse(config.get("portal_origin", "http://login.dgut.edu.cn"))
    parsed = urllib.parse.urlparse(url)
    if not portal_origin.scheme or not portal_origin.hostname:
        return url
    if parsed.hostname != portal_origin.hostname:
        return url
    if parsed.scheme == portal_origin.scheme:
        return url
    return urllib.parse.urlunparse(
        (portal_origin.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
    )


def normalize_portal_headers(headers: dict[str, str], config: dict[str, Any]) -> dict[str, str]:
    result = dict(headers)
    for name in ("Origin", "Referer"):
        value = result.get(name)
        if value:
            result[name] = normalize_portal_url_scheme(value, config)
    return result


class PortalClient:
    def __init__(self, config: dict[str, Any], logger: logging.Logger):
        self.config = config
        self.logger = logger
        self.timeout = int(config.get("timeouts", {}).get("http_seconds", 8))
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookie_jar))
        self.no_redirect_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
            NoRedirectHandler,
        )

    @property
    def user_agent(self) -> str:
        return self.config.get("headers", {}).get("user_agent", DEFAULT_CONFIG["headers"]["user_agent"])

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        body: str | bytes | None = None,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        allow_http_fallback: bool = True,
    ) -> HttpResponse:
        req_headers = {"User-Agent": self.user_agent}
        if headers:
            req_headers.update(headers)
        data: bytes | None = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else body
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        opener = self.opener if follow_redirects else self.no_redirect_opener
        start = time.perf_counter()
        self.logger.debug(
            "HTTP request start: method=%s url=%s follow_redirects=%s body_bytes=%s body_summary=%s headers=%s timeout=%s",
            method,
            summarize_url(url),
            follow_redirects,
            len(data or b""),
            summarize_request_body(data, req_headers),
            ",".join(sorted(req_headers.keys())),
            self.timeout,
        )
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                response = HttpResponse(resp.geturl(), resp.status, resp.headers, resp.read())
        except urllib.error.HTTPError as exc:
            response = HttpResponse(exc.geturl(), exc.code, exc.headers, exc.read())
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            self.logger.warning(
                "HTTP request failed: method=%s url=%s elapsed_ms=%s error=%s",
                method,
                summarize_url(url),
                elapsed_ms,
                exc,
            )
            if allow_http_fallback and should_retry_https_as_http(self.config, url, exc):
                fallback_url = rewrite_url_scheme(url, "http")
                fallback_headers = normalize_portal_headers(req_headers, self.config)
                self.logger.warning(
                    "Retrying portal request over HTTP after HTTPS failure: original=%s fallback=%s",
                    summarize_url(url),
                    summarize_url(fallback_url),
                )
                return self.request(
                    fallback_url,
                    method=method,
                    body=body,
                    headers=fallback_headers,
                    follow_redirects=follow_redirects,
                    allow_http_fallback=False,
                )
            raise PortalError(f"HTTP request failed: {method} {summarize_url(url)}: {exc}") from exc
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        self.logger.debug(
            "HTTP response: method=%s url=%s status=%s final=%s elapsed_ms=%s body_bytes=%s content_type=%s summary=%s",
            method,
            summarize_url(url),
            response.status,
            summarize_url(response.url),
            elapsed_ms,
            len(response.body),
            response.headers.get("Content-Type", ""),
            summarize_response_body(response),
        )
        return response

    def post_form_raw(self, url: str, body: str, referer: str) -> HttpResponse:
        timeouts = self.config.get("timeouts", {})
        retries = max(1, int(timeouts.get("portal_post_retries", 2)))
        delay = max(0, int(timeouts.get("portal_post_retry_delay_seconds", 2)))
        last_response: HttpResponse | None = None
        for attempt in range(1, retries + 1):
            try:
                response = self.request(
                    url,
                    method="POST",
                    body=body,
                    headers={
                        "Accept": "*/*",
                        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                        "Origin": self.config.get("portal_origin", "http://login.dgut.edu.cn"),
                        "Referer": normalize_portal_url_scheme(referer, self.config),
                    },
                    follow_redirects=True,
                )
            except PortalError as exc:
                if attempt >= retries:
                    raise
                self.logger.warning("POST attempt %s/%s failed: %s", attempt, retries, exc)
                time.sleep(delay)
                continue
            last_response = response
            if response.status < 500 or attempt >= retries:
                return response
            self.logger.warning("POST attempt %s/%s returned HTTP %s", attempt, retries, response.status)
            time.sleep(delay)
        if last_response is not None:
            return last_response
        raise PortalError(f"POST failed after {retries} attempts: {url}")


def internet_available(client: PortalClient, config: dict[str, Any], logger: logging.Logger) -> bool:
    success_count = 0
    required_count = 0
    required_success_count = 0
    checked_count = 0
    for check in config.get("connectivity_checks", []):
        url = check.get("url")
        if not url:
            continue
        checked_count += 1
        is_required = bool(check.get("required"))
        if is_required:
            required_count += 1
        try:
            response = client.request(url, follow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Connectivity check failed: url=%s required=%s error=%s", summarize_url(url), is_required, exc)
            continue
        expected_status = check.get("status")
        expected_contains = check.get("contains")
        status_ok = expected_status is None or response.status == int(expected_status)
        body_ok = not expected_contains or expected_contains in response.text
        logger.debug(
            "Connectivity check result: url=%s required=%s expected_status=%s expected_contains_len=%s status=%s "
            "status_ok=%s body_ok=%s location=%s body_bytes=%s summary=%s",
            summarize_url(url),
            is_required,
            expected_status if expected_status is not None else "-",
            len(expected_contains or ""),
            response.status,
            status_ok,
            body_ok,
            "yes" if response.headers.get("Location") else "no",
            len(response.body),
            summarize_response_body(response),
        )
        if status_ok and body_ok:
            success_count += 1
            if is_required:
                required_success_count += 1
        else:
            logger.debug(
                "Connectivity check did not pass: url=%s status=%s final=%s required=%s",
                summarize_url(url),
                response.status,
                summarize_url(response.url),
                is_required,
            )
    min_successes = max(1, int(config.get("connectivity_min_successes", 1)))
    ok = success_count >= min_successes
    if required_count and required_success_count < required_count:
        ok = False
    logger.debug(
        "Connectivity summary: checks=%s success=%s min_success=%s required_success=%s/%s ok=%s",
        checked_count,
        success_count,
        min_successes,
        required_success_count,
        required_count,
        ok,
    )
    if required_count and required_success_count < required_count:
        return False
    return ok


def discover_portal_url(client: PortalClient, config: dict[str, Any], logger: logging.Logger) -> str | None:
    portal_host = config.get("portal_host", "login.dgut.edu.cn")
    probes = list(config.get("detect_urls", []))
    for index, url in enumerate(probes, start=1):
        if not url:
            continue
        logger.debug("Portal detect start: probe=%s", summarize_url(url))
        try:
            response = client.request(url, follow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Portal detect request failed: index=%s/%s probe=%s error=%s", index, len(probes), summarize_url(url), exc)
            continue
        candidates = [response.url]
        location = response.headers.get("Location")
        if location:
            candidates.append(urllib.parse.urljoin(url, location))
        page_html = response.text[:4000]
        escaped_host = re.escape(portal_host)
        absolute_pattern = rf"https?://{escaped_host}/eportal/index\.jsp\?[^\"'\s<>]+"
        relative_pattern = r"(?<![A-Za-z0-9:/])/?eportal/index\.jsp\?[^\"'\s<>]+"
        for match in re.findall(absolute_pattern, page_html):
            candidates.append(html_lib.unescape(match))
        for match in re.findall(relative_pattern, page_html):
            path = match if match.startswith("/") else "/" + match
            candidates.append(html_lib.unescape(urllib.parse.urljoin(config.get("portal_origin", "http://login.dgut.edu.cn"), path)))
        for candidate in candidates:
            parsed = urllib.parse.urlparse(candidate)
            if parsed.hostname == portal_host and parsed.path.endswith("/eportal/index.jsp") and parsed.query:
                normalized_candidate = normalize_portal_url_scheme(candidate, config)
                logger.info(
                    "Found portal URL: probe=%s candidate=%s normalized=%s response_status=%s body_bytes=%s",
                    summarize_url(url),
                    summarize_url(candidate),
                    summarize_url(normalized_candidate),
                    response.status,
                    len(response.body),
                )
                return normalized_candidate
        logger.debug(
            "No portal URL from probe: index=%s/%s probe=%s status=%s final=%s location=%s body_bytes=%s body_summary=%s",
            index,
            len(probes),
            summarize_url(url),
            response.status,
            summarize_url(response.url),
            bool(location),
            len(response.body),
            summarize_response_body(response),
        )
    logger.info("Portal URL not found after probes: count=%s portal_host=%s", len(probes), portal_host)
    return None


def get_raw_query_param(query: str, name: str) -> str:
    match = re.search(r"(?:^|&)" + re.escape(name) + r"=([^&]*)", query)
    return match.group(1) if match else ""


def parse_json_response(response: HttpResponse, context: str) -> dict[str, Any]:
    text = response.text.strip()
    if not text:
        raise PortalError(f"{context} returned an empty response")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise PortalError(f"{context} did not return JSON: {redact_sensitive_text(text[:200])!r}") from exc


def rsa_utils_encrypt(exponent_hex: str, modulus_hex: str, text: str) -> str:
    exponent = int(exponent_hex, 16)
    modulus = int(modulus_hex, 16)
    if modulus <= 0:
        raise PortalError("Invalid RSA modulus from portal")
    high_index = (modulus.bit_length() - 1) // 16
    chunk_size = 2 * high_index
    if chunk_size <= 0:
        raise PortalError("Invalid RSA chunk size from portal")

    values = [ord(ch) for ch in text]
    while len(values) % chunk_size != 0:
        values.append(0)

    encrypted_blocks: list[str] = []
    for offset in range(0, len(values), chunk_size):
        block = 0
        digit_index = 0
        for idx in range(offset, offset + chunk_size, 2):
            digit = values[idx] + (values[idx + 1] << 8)
            block |= digit << (16 * digit_index)
            digit_index += 1
        encrypted_blocks.append(bi_to_hex(pow(block, exponent, modulus)))
    return " ".join(encrypted_blocks)


def bi_to_hex(value: int) -> str:
    if value == 0:
        return "0000"
    high_index = (value.bit_length() - 1) // 16
    return "".join(f"{(value >> (16 * i)) & 0xFFFF:04x}" for i in range(high_index, -1, -1))


def build_encrypted_password(password: str, mac_from_query: str, page_info: dict[str, Any]) -> tuple[str, str]:
    password_encrypt = str(page_info.get("passwordEncrypt", "false")).lower()
    if password_encrypt != "true":
        return password, "false"
    exponent = str(page_info.get("publicKeyExponent", ""))
    modulus = str(page_info.get("publicKeyModulus", ""))
    if not exponent or not modulus:
        raise PortalError("Portal requires password encryption but did not provide RSA public key")
    mac = mac_from_query or "111111111"
    plaintext = f"{password}>{mac}"
    return rsa_utils_encrypt(exponent, modulus, plaintext[::-1]), "true"


def parse_login_json_or_none(response: HttpResponse, logger: logging.Logger) -> dict[str, Any] | None:
    text = response.text.strip()
    if not text:
        logger.info("Login response body is empty; will verify by userIndex or connectivity")
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        logger.info(
            "Login response is not JSON: status=%s final_url=%s body_len=%s",
            response.status,
            summarize_url(response.url),
            len(response.body),
        )
        return None


def extract_user_index_from_response(response: HttpResponse) -> str:
    candidates = [response.url]
    location = response.headers.get("Location")
    if location:
        candidates.append(location)
    text = response.text
    candidates.extend(re.findall(r"success\.jsp\?[^\"'\s<>]+", text, flags=re.I))
    candidates.extend(re.findall(r"https?://[^\"'\s<>]+success\.jsp\?[^\"'\s<>]+", text, flags=re.I))
    for candidate in candidates:
        candidate = html_lib.unescape(candidate)
        parsed = urllib.parse.urlparse(candidate)
        user_index = get_raw_query_param(parsed.query, "userIndex")
        if user_index:
            return urllib.parse.unquote_plus(user_index)
    for pattern in [
        r"userIndex\s*[:=]\s*['\"]?([0-9A-Fa-f]{16,})",
        r"userIndex%3D([0-9A-Fa-f]{16,})",
    ]:
        match = re.search(pattern, text)
        if match:
            return urllib.parse.unquote_plus(match.group(1))
    return ""


def wait_internet_available(client: PortalClient, config: dict[str, Any], logger: logging.Logger, reason: str) -> bool:
    timeouts = config.get("timeouts", {})
    deadline = time.time() + int(timeouts.get("online_poll_seconds", 20))
    interval = max(1, int(timeouts.get("online_poll_interval_seconds", 2)))
    attempt = 0
    while time.time() <= deadline:
        attempt += 1
        if internet_available(client, config, logger):
            logger.info("Internet became available: reason=%s attempts=%s", reason, attempt)
            return True
        remaining = max(0, int(deadline - time.time()))
        logger.info("Internet is still unavailable: reason=%s attempt=%s remaining_seconds=%s", reason, attempt, remaining)
        time.sleep(interval)
    logger.warning("Internet did not become available before timeout: reason=%s attempts=%s", reason, attempt)
    return False


def authenticate_once(config: dict[str, Any], logger: logging.Logger, *, dry_run: bool = False, ignore_ssid: bool = False) -> bool:
    client = PortalClient(config, logger)
    target_ssid = config.get("target_ssid", "")
    logger.info("Attempt start: dry_run=%s ignore_ssid=%s target_ssid=%s", dry_run, ignore_ssid, target_ssid or "<none>")
    with StageTimer(logger, "wifi-check", target_ssid=target_ssid or "<none>", ignore_ssid=ignore_ssid):
        if target_ssid and not ignore_ssid:
            current_ssid = get_current_ssid(logger, target_ssid)
            logger.info("Current SSID: %s", current_ssid or "<none>")
            if current_ssid != target_ssid:
                if current_ssid and internet_available(client, config, logger):
                    logger.info("Internet is already available on non-target SSID; skip target portal auth")
                    return True
                if not ensure_target_wifi_connected(config, logger, target_ssid):
                    logger.warning("Target Wi-Fi is not connected; cannot authenticate portal")
                    return False

    with StageTimer(logger, "connectivity-before-auth"):
        if internet_available(client, config, logger):
            logger.info("Internet is already available")
            return True

    with StageTimer(logger, "portal-discovery"):
        portal_url = discover_portal_url(client, config, logger)
        if not portal_url:
            logger.warning("Internet unavailable, but portal URL was not found")
            return False

    parsed = urllib.parse.urlparse(portal_url)
    raw_query = parsed.query
    mac_from_query = get_raw_query_param(raw_query, "mac")
    logger.info(
        "Portal query captured: url=%s length=%s keys=%s mac_present=%s",
        summarize_url(portal_url),
        len(raw_query),
        ",".join(sorted(urllib.parse.parse_qs(raw_query).keys())),
        "yes" if mac_from_query else "no",
    )
    if dry_run:
        logger.info("Dry run stops before credential loading and login POST")
        return True

    with StageTimer(logger, "credentials"):
        logger.info("Loading saved credentials")
        username, password = load_credentials(config, logger)
        logger.info("Credentials loaded: username_len=%s password_present=yes", len(username))

    with StageTimer(logger, "pageInfo"):
        page_info_url = urllib.parse.urljoin(config.get("portal_base", "http://login.dgut.edu.cn/eportal/"), "InterFace.do?method=pageInfo")
        page_info_body = "queryString=" + js_encode_component(raw_query)
        logger.info("Requesting pageInfo: body_bytes=%s", len(page_info_body.encode("utf-8")))
        page_info_response = client.post_form_raw(page_info_url, page_info_body, portal_url)
        try:
            page_info = parse_json_response(page_info_response, "pageInfo")
        except PortalError:
            save_failure_response(config, "pageInfo", page_info_response, logger)
            raise
    logger.info(
        "pageInfo received: status=%s body_bytes=%s keys=%s passwordEncrypt=%s serviceRequired=%s validCode=%s publicKey=%s",
        page_info_response.status,
        len(page_info_response.body),
        ",".join(sorted(str(key) for key in page_info.keys())),
        page_info.get("passwordEncrypt"),
        page_info.get("isService"),
        "yes" if page_info.get("validCodeUrl") else "no",
        "yes" if page_info.get("publicKeyExponent") and page_info.get("publicKeyModulus") else "no",
    )
    if page_info.get("validCodeUrl"):
        raise PortalError("Portal requires a captcha/validCode; HTTP-only login cannot continue")

    with StageTimer(logger, "login"):
        encrypted_password, password_encrypt = build_encrypted_password(password, mac_from_query, page_info)
        logger.info("Encrypted password prepared: passwordEncrypt=%s encrypted_len=%s", password_encrypt, len(encrypted_password))
        login_body = "&".join(
            [
                "userId=" + js_double_encode_component(username.strip()),
                "password=" + js_double_encode_component(encrypted_password),
                "service=" + js_double_encode_component(str(config.get("service", ""))),
                "queryString=" + js_double_encode_component(raw_query),
                "operatorPwd=",
                "operatorUserId=",
                "validcode=",
                "passwordEncrypt=" + js_double_encode_component(password_encrypt),
            ]
        )
        login_url = urllib.parse.urljoin(config.get("portal_base", "http://login.dgut.edu.cn/eportal/"), "InterFace.do?method=login")
        logger.info("Submitting login request: body_bytes=%s", len(login_body.encode("utf-8")))
        login_response = client.post_form_raw(login_url, login_body, portal_url)
    with StageTimer(logger, "login-result"):
        auth_result = parse_login_json_or_none(login_response, logger)
        user_index = ""
        if auth_result is not None:
            safe_message = redact_sensitive_text(str(auth_result.get("message", ""))[:200])
            user_index = str(auth_result.get("userIndex", ""))
            logger.info(
                "Login result: result=%s message=%r keys=%s userIndex_len=%s",
                auth_result.get("result"),
                safe_message,
                ",".join(sorted(str(key) for key in auth_result.keys())),
                len(user_index),
            )
            if auth_result.get("result") != "success":
                save_failure_response(config, "login", login_response, logger)
                return False
        else:
            user_index = extract_user_index_from_response(login_response)
            if user_index:
                logger.info("Login response provided userIndex outside JSON: userIndex_len=%s", len(user_index))
            elif wait_internet_available(client, config, logger, "after non-JSON login response"):
                logger.info("Login accepted without JSON userIndex; confirmed by connectivity")
                return True
            else:
                save_failure_response(config, "login-non-json", login_response, logger)
                return False

    if not user_index:
        logger.warning("Login succeeded but userIndex is empty; verifying by connectivity")
        with StageTimer(logger, "connectivity-after-login"):
            return wait_internet_available(client, config, logger, "login success without userIndex")

    with StageTimer(logger, "online-info", userIndex_len=len(user_index)):
        online_ok = wait_online_success(client, config, logger, user_index, portal_url)
    if not online_ok:
        with StageTimer(logger, "connectivity-after-online-timeout"):
            if wait_internet_available(client, config, logger, "online info timeout after login"):
                return True
            return False

    with StageTimer(logger, "connectivity-final"):
        if internet_available(client, config, logger):
            logger.info("Authentication confirmed by connectivity check")
            return True
    logger.warning("Portal reports online, but connectivity check still failed")
    return False


def wait_online_success(
    client: PortalClient,
    config: dict[str, Any],
    logger: logging.Logger,
    user_index: str,
    referer: str,
) -> bool:
    timeouts = config.get("timeouts", {})
    deadline = time.time() + int(timeouts.get("online_poll_seconds", 20))
    interval = int(timeouts.get("online_poll_interval_seconds", 2))
    info_url = urllib.parse.urljoin(config.get("portal_base", "http://login.dgut.edu.cn/eportal/"), "InterFace.do?method=getOnlineUserInfo")
    last_response: HttpResponse | None = None
    while time.time() <= deadline:
        response = client.post_form_raw(info_url, "userIndex=" + user_index, referer)
        last_response = response
        try:
            payload = parse_json_response(response, "getOnlineUserInfo")
        except PortalError as exc:
            logger.debug("getOnlineUserInfo parse failed: %s", exc)
            payload = {}
        result = payload.get("result")
        message = redact_sensitive_text(str(payload.get("message", ""))[:200])
        logger.info(
            "Online info result: result=%s message=%r body_bytes=%s userIndex_len=%s",
            result,
            message,
            len(response.body),
            len(user_index),
        )
        if result == "success":
            return True
        time.sleep(max(1, interval))
    logger.warning("Online info did not become success before timeout")
    if last_response is not None:
        save_failure_response(config, "online-info", last_response, logger)
    return False


def save_failure_response(config: dict[str, Any], name: str, response: HttpResponse, logger: logging.Logger) -> None:
    logging_config = config.get("logging", {})
    if not logging_config.get("keep_failure_responses", True):
        return
    out_dir = resolve_path(logging_config.get("failure_response_dir"), APP_DIR)
    if not out_dir:
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    safe_run_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", LOG_CONTEXT.get("run_id", "-")).strip("-") or "run"
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "response"
    path = out_dir / f"{timestamp}-{safe_run_id}-{safe_name}.txt"
    text = format_response_for_debug(response)
    path.write_text(text, encoding="utf-8")
    logger.info("Saved redacted failure response: %s", path)


def format_response_for_debug(response: HttpResponse) -> str:
    safe_headers = []
    for name, value in response.headers.items():
        if name.lower() in SENSITIVE_HEADER_NAMES:
            safe_value = "<redacted>"
        elif name.lower() == "location":
            safe_value = summarize_url(str(value))
        else:
            safe_value = redact_sensitive_text(str(value))
        safe_headers.append(f"{name}: {safe_value}")
    body_text = redact_sensitive_text(response.text)
    return "\n".join(
        [
            f"run_id: {LOG_CONTEXT.get('run_id', '-')}",
            f"stage: {LOG_CONTEXT.get('stage', '-')}",
            f"url: {summarize_url(response.url)}",
            f"status: {response.status}",
            f"body_bytes: {len(response.body)}",
            f"body_summary: {summarize_response_body(response)}",
            "headers:",
            *safe_headers,
            "",
            "body:",
            body_text,
        ]
    )


def redact_sensitive_text(text: str) -> str:
    patterns: list[tuple[str, str]] = []
    for field in SENSITIVE_FIELDS:
        escaped = re.escape(field)
        patterns.extend(
            [
                (rf'("{escaped}"\s*:\s*")[^"]*(")', rf"\1<redacted>\2"),
                (rf"('{escaped}'\s*:\s*')[^']*(')", rf"\1<redacted>\2"),
                (rf"(\b{escaped}=)[^&\s;'\"<>]+", rf"\1<redacted>"),
                (rf"(\b{escaped}%3D)[^%&\s;'\"<>]+", rf"\1<redacted>"),
                (rf"(\b{escaped}%253D)[^%&\s;'\"<>]+", rf"\1<redacted>"),
            ]
        )
    patterns.extend(
        [
            (r"\b[0-9A-Fa-f]{64,}\b", "<hex>"),
            (r"\b\d{8,}\b", "<digits>"),
        ]
    )
    for pattern, repl in patterns:
        text = re.sub(pattern, repl, text, flags=re.I)
    return text


def loop_forever(config: dict[str, Any], logger: logging.Logger, *, ignore_ssid: bool = False) -> int:
    timeouts = config.get("timeouts", {})
    normal_interval = int(timeouts.get("loop_interval_seconds", 180))
    failure_interval = int(timeouts.get("failure_interval_seconds", 300))
    while True:
        try:
            ok = authenticate_once(config, logger, dry_run=False, ignore_ssid=ignore_ssid)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Authentication attempt crashed: %s", exc)
            ok = False
        time.sleep(normal_interval if ok else failure_interval)


def har_test(path: Path, logger: logging.Logger) -> bool:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("log", {}).get("entries", [])
    if not entries:
        logger.error("HAR has no entries")
        return False

    index_entry = find_har_entry(entries, "GET", "/eportal/index.jsp")
    page_info_entry = find_har_entry(entries, "POST", "/eportal/InterFace.do", method_query="pageInfo")
    login_entry = find_har_entry(entries, "POST", "/eportal/InterFace.do", method_query="login")
    success_entry = find_har_entry(entries, "GET", "/eportal/success.jsp")
    online_success_entry = find_har_entry(
        entries,
        "POST",
        "/eportal/InterFace.do",
        method_query="getOnlineUserInfo",
        response_contains='"result":"success"',
    )

    checks: list[tuple[str, bool, str]] = []
    if not index_entry:
        checks.append(("index page exists", False, "missing"))
    if not page_info_entry:
        checks.append(("pageInfo request exists", False, "missing"))
    if not login_entry:
        checks.append(("login request exists", False, "missing"))
    if not success_entry:
        checks.append(("success page exists after login", False, "missing"))
    if not online_success_entry:
        checks.append(("online success request exists", False, "missing"))
    if not index_entry or not page_info_entry or not login_entry:
        print_har_report(checks)
        return False

    raw_query = urllib.parse.urlparse(index_entry["request"]["url"]).query
    expected_page_info_body = "queryString=" + js_encode_component(raw_query)
    actual_page_info_body = page_info_entry["request"].get("postData", {}).get("text", "")
    checks.append(
        (
            "pageInfo query encoding",
            actual_page_info_body == expected_page_info_body,
            f"expected_len={len(expected_page_info_body)} actual_len={len(actual_page_info_body)}",
        )
    )

    login_body = login_entry["request"].get("postData", {}).get("text", "")
    login_params = parse_raw_form_preserve_encoded(login_body)
    checks.append(("login passwordEncrypt true", login_params.get("passwordEncrypt") == "true", ""))
    checks.append(("login service empty", login_params.get("service", "") == "", ""))
    checks.append(("login queryString double encoded", login_params.get("queryString") == js_double_encode_component(raw_query), ""))
    checks.append(("login password encrypted length", len(login_params.get("password", "")) >= 128, f"len={len(login_params.get('password', ''))}"))
    if success_entry:
        success_query = urllib.parse.urlparse(success_entry["request"]["url"]).query
        checks.append(("success page userIndex present", bool(get_raw_query_param(success_query, "userIndex")), ""))

    page_info_text = har_response_text(page_info_entry)
    try:
        page_info = json.loads(page_info_text)
    except json.JSONDecodeError:
        page_info = {}
    checks.append(("pageInfo passwordEncrypt true", page_info.get("passwordEncrypt") == "true", ""))
    checks.append(("pageInfo public key present", bool(page_info.get("publicKeyExponent") and page_info.get("publicKeyModulus")), ""))
    checks.append(("portal mac present", bool(get_raw_query_param(raw_query, "mac")), ""))

    print_har_report(checks)
    return all(ok for _, ok, _ in checks)


def find_har_entry(
    entries: list[dict[str, Any]],
    method: str,
    path: str,
    *,
    method_query: str | None = None,
    response_contains: str | None = None,
) -> dict[str, Any] | None:
    for entry in entries:
        req = entry.get("request", {})
        url = urllib.parse.urlparse(req.get("url", ""))
        if req.get("method") != method:
            continue
        if url.path != path:
            continue
        if method_query and urllib.parse.parse_qs(url.query).get("method", [""])[0] != method_query:
            continue
        if response_contains and response_contains not in har_response_text(entry):
            continue
        return entry
    return None


def har_response_text(entry: dict[str, Any]) -> str:
    content = entry.get("response", {}).get("content", {})
    text = content.get("text", "")
    if not text:
        return ""
    if content.get("encoding") == "base64":
        import base64

        return decode_body(base64.b64decode(text), content.get("mimeType", ""))
    return text


def parse_raw_form_preserve_encoded(body: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in body.split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        result[key] = value
    return result


def print_har_report(checks: list[tuple[str, bool, str]]) -> None:
    print("HAR offline checks:")
    for name, ok, detail in checks:
        suffix = f" ({detail})" if detail else ""
        print(f"  [{'OK' if ok else 'FAIL'}] {name}{suffix}")


def ensure_default_config(path: Path) -> None:
    if path.exists():
        return
    path.write_text(json.dumps(DEFAULT_CONFIG, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def maybe_hide_task_console(argv: list[str]) -> None:
    if os.name != "nt":
        return
    if os.environ.get("AUTOCONNECT_SHOW_CONSOLE"):
        return
    if any(arg in {"--verbose", "--har-test", "--init-config"} for arg in argv):
        return
    try:
        arr = (ctypes.c_ulong * 8)()
        count = ctypes.windll.kernel32.GetConsoleProcessList(arr, len(arr))
        if count == 1:
            hwnd = ctypes.windll.kernel32.GetConsoleWindow()
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 0)
    except Exception:
        return


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    maybe_hide_task_console(raw_argv)

    parser = argparse.ArgumentParser(description="DGUT captive portal HTTP autoconnect")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH), help="Path to config.json")
    parser.add_argument("--once", action="store_true", help="Run one authentication check")
    parser.add_argument("--loop", action="store_true", help="Run forever")
    parser.add_argument("--dry-run", action="store_true", help="Detect portal but do not submit credentials")
    parser.add_argument("--ignore-ssid", action="store_true", help="Do not require target SSID")
    parser.add_argument("--har-test", metavar="PATH", help="Run offline checks against a saved HAR")
    parser.add_argument("--init-config", action="store_true", help="Create config.json if it does not exist")
    parser.add_argument("--verbose", action="store_true", help="Print debug logs to console")
    args = parser.parse_args(raw_argv)

    config_path = Path(args.config).resolve()
    if args.init_config:
        ensure_default_config(config_path)
        print(f"Config ready: {config_path}")
        return 0

    config = load_config(config_path)
    LOG_CONTEXT["run_id"] = make_run_id()
    LOG_CONTEXT["stage"] = "startup"
    logger = setup_logging(config, verbose=args.verbose)
    logger.info("Using config: %s", config_path)
    log_runtime_context(logger, config_path, config, raw_argv)

    if args.har_test:
        return 0 if har_test(Path(args.har_test), logger) else 1

    LOG_CONTEXT["stage"] = "-"
    try:
        if args.loop:
            return loop_forever(config, logger, ignore_ssid=args.ignore_ssid)
        ok = authenticate_once(config, logger, dry_run=args.dry_run, ignore_ssid=args.ignore_ssid)
        logger.info("Attempt finished: ok=%s exit_code=%s", ok, 0 if ok else 2)
        return 0 if ok else 2
    except PortalError as exc:
        logger.error("%s", exc)
        logger.info("Attempt finished: ok=False exit_code=2")
        return 2
    except Exception as exc:  # noqa: BLE001
        logger.exception("Authentication attempt crashed: %s", exc)
        logger.info("Attempt finished: ok=False exit_code=2")
        return 2
    except KeyboardInterrupt:
        logger.info("Interrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
