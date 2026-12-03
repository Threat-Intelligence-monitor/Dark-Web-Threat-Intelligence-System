"""Interactive Edge bridge for sites whose challenge cannot be solved headless.

The collector runs as a Windows service inside Session 0, which has no desktop
composition, so Cloudflare/Anubis keep rejecting its browsers.  This module
launches the *real* Edge, inside the interactive session, with a persistent
per-site profile, and drives it over the Chrome DevTools Protocol.  A human logs
in once inside the visible window; the resulting session is captured, persisted
with :mod:`darkweb_collector.source_sessions`, and can later be replayed by the
headless routes.

Everything here degrades to a clear error instead of raising when the bridge is
not available (wrong OS, missing Edge, missing PsExec).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from darkweb_collector import source_sessions
from darkweb_collector.runtime import user_data_root

logger = logging.getLogger(__name__)

DEFAULT_EDGE_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
DEFAULT_EDGE_PATH_X64 = r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"
DEFAULT_SESSION = 2
DEFAULT_PORT = 9300
DEFAULT_LOGIN_TIMEOUT = float(os.environ.get("DARKWEB_BRIDGE_TIMEOUT", str(6 * 3600)))
STATE_IDLE = "idle"
STATE_LAUNCHING = "launching"
STATE_WAITING = "waiting"
STATE_AUTHENTICATED = "authenticated"
STATE_FAILED = "failed"

_LOGGED_IN_JS = """
() => {
  const logout = document.querySelector(
    "a[href*='action=logout'], a[href*='/logout/'], a[href*='logout']");
  if (logout) return 'logout';
  return '';
}
"""

_lock = threading.Lock()
_sessions: dict[str, "BridgeSession"] = {}


def bridge_root() -> Path:
    return user_data_root() / "edge-bridge"


def edge_path() -> str:
    override = os.environ.get("DARKWEB_EDGE_PATH", "").strip()
    if override:
        return override
    for candidate in (DEFAULT_EDGE_PATH, DEFAULT_EDGE_PATH_X64):
        if Path(candidate).exists():
            return candidate
    return DEFAULT_EDGE_PATH


def psexec_path() -> str:
    override = os.environ.get("DARKWEB_PSEXEC_PATH", "").strip()
    if override:
        return override
    local = user_data_root() / "tools" / "PsExec64.exe"
    if local.exists():
        return str(local)
    found = shutil.which("PsExec64.exe") or shutil.which("psexec64") or shutil.which("psexec")
    return found or ""


def interactive_session() -> int:
    raw = os.environ.get("DARKWEB_BRIDGE_SESSION", "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_SESSION
    return value if value > 0 else DEFAULT_SESSION


def base_port() -> int:
    raw = os.environ.get("DARKWEB_BRIDGE_PORT", "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_PORT
    return value if value > 1024 else DEFAULT_PORT


def profile_dir(site_name: str) -> Path:
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in site_name)
    return bridge_root() / (safe or "site")


def available() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "the bridge needs Windows"
    edge = edge_path()
    if not Path(edge).exists():
        return False, f"Edge not found at {edge}"
    exe = psexec_path()
    if not exe:
        return False, f"PsExec64.exe not found (put it under {user_data_root() / 'tools'})"
    return True, "ready"


def _devtools_url(port: int, suffix: str = "/json/version") -> str:
    return f"http://127.0.0.1:{port}{suffix}"


def _wait_devtools(port: int, deadline: float) -> bool:
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(_devtools_url(port), timeout=2) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.5)
    return False


def _target_list(port: int) -> list[dict[str, Any]]:
    """Read the open pages over plain HTTP; this never attaches to the browser."""
    try:
        with urllib.request.urlopen(_devtools_url(port, "/json/list"), timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError):
        return []
    if not isinstance(payload, list):
        return []
    return [item for item in payload if isinstance(item, dict) and item.get("type") == "page"]


_LOGIN_HINTS = ("action=login", "action=register", "/login", "login.php")
_CHALLENGE_HINTS = (
    "just a moment",
    "请稍候",
    "安全验证",
    "checking your browser",
    "verify you are human",
    "attention required",
)


def _looks_logged_in(target: dict[str, Any], host: str) -> bool:
    """Decide from the page list alone whether the human reached the signed-in state."""
    url = str(target.get("url") or "").strip()
    title = str(target.get("title") or "").strip()
    if not url.startswith("http"):
        return False
    lowered_url = url.lower()
    if host and host.lower() not in lowered_url:
        return False
    if any(hint in lowered_url for hint in _LOGIN_HINTS):
        return False
    lowered_title = title.lower()
    if not title or any(hint in lowered_title for hint in _CHALLENGE_HINTS):
        return False
    return True


def _bridge_log(site_name: str, message: str) -> None:
    """Append a line to <data_root>/logs/edge-bridge.log (best effort)."""
    logger.info("edge bridge %s: %s", site_name, message)
    try:
        log_dir = user_data_root() / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S")
        with (log_dir / "edge-bridge.log").open("a", encoding="utf-8") as handle:
            handle.write(f"{stamp} [{site_name}] {message}\n")
    except Exception:  # pragma: no cover - logging must never break the bridge
        pass


def _launch_command(site_name: str, url: str, port: int) -> list[str]:
    exe = psexec_path()
    edge = edge_path()
    profile = profile_dir(site_name)
    profile.mkdir(parents=True, exist_ok=True)
    edge_args = [
        edge,
        f"--user-data-dir={profile}",
        f"--remote-debugging-port={port}",
        "--remote-allow-origins=*",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=msEdgeFirstRunExperience",
        url,
    ]
    return [exe, "-accepteula", "-nobanner", "-i", str(interactive_session()), "-d", *edge_args]


@dataclass
class BridgeState:
    site_name: str
    state: str = STATE_IDLE
    port: int = 0
    url: str = ""
    detail: str = ""
    started_at: float = 0.0
    updated_at: float = 0.0
    cookie_count: int = 0
    user_agent: str = ""

    def as_dict(self) -> dict[str, Any]:
        elapsed = round(time.time() - self.started_at, 1) if self.started_at else 0.0
        return {
            "site_name": self.site_name,
            "state": self.state,
            "port": self.port,
            "url": self.url,
            "detail": self.detail,
            "elapsed_seconds": elapsed,
            "cookie_count": self.cookie_count,
            "user_agent": self.user_agent,
        }


class BridgeSession:
    """One persistent Edge instance per site, driven over CDP."""

    def __init__(self, site_name: str) -> None:
        self.site_name = site_name
        self.state = BridgeState(site_name=site_name)
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self._thread: threading.Thread | None = None

    # -- state helpers -------------------------------------------------
    def _set(self, state: str, detail: str = "", **extra: Any) -> None:
        with _lock:
            if state in {STATE_LAUNCHING, STATE_WAITING} and not self.state.started_at:
                self.state.started_at = time.time()
            self.state.state = state
            self.state.detail = detail
            self.state.updated_at = time.time()
            for key, value in extra.items():
                setattr(self.state, key, value)

    def status(self) -> dict[str, Any]:
        with _lock:
            return self.state.as_dict()

    # -- lifecycle -----------------------------------------------------
    def _connect(self) -> None:
        from playwright.sync_api import sync_playwright

        last_error: Exception | None = None
        if self._playwright is None:
            self._playwright = sync_playwright().start()
        for attempt in range(1, 4):
            try:
                self._browser = self._playwright.chromium.connect_over_cdp(
                    f"http://127.0.0.1:{self.state.port}"
                )
                break
            except Exception as exc:  # driver hiccups are common right after launch
                last_error = exc
                _bridge_log(self.site_name, f"connect attempt {attempt} failed: {exc}")
                time.sleep(3.0)
        else:
            raise RuntimeError(f"could not attach to Edge on port {self.state.port}: {last_error}")
        contexts = self._browser.contexts
        self._context = contexts[0] if contexts else self._browser.new_context()
        pages = self._context.pages
        self._page = pages[0] if pages else self._context.new_page()

    def _page_of(self):
        if self._context is None:
            self._connect()
        pages = [page for page in self._context.pages if not page.is_closed()]
        for page in pages:
            if page.url and page.url != "about:blank":
                return page
        if pages:
            return pages[0]
        self._page = self._context.new_page()
        return self._page

    def launch(self, url: str, *, timeout_seconds: float = 90.0) -> None:
        ok, reason = available()
        if not ok:
            raise RuntimeError(reason)
        port = base_port() + (zlib.crc32(self.site_name.encode("utf-8")) % 40)
        self._set(STATE_LAUNCHING, "starting Edge in the interactive session", port=port, url=url)
        profile_dir(self.site_name).mkdir(parents=True, exist_ok=True)
        _kill_profile_edge(self.site_name)
        time.sleep(1.0)
        command = _launch_command(self.site_name, url, port)
        _bridge_log(self.site_name, f"launch: {' '.join(command)}")
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            _bridge_log(
                self.site_name,
                f"psexec rc={result.returncode} out={result.stdout[-400:]} err={result.stderr[-400:]}",
            )
        except Exception as exc:  # pragma: no cover - psExec missing/blocked
            _bridge_log(self.site_name, f"psexec failed to start: {exc}")
            self._set(STATE_FAILED, f"could not start Edge: {exc}")
            raise
        deadline = time.monotonic() + timeout_seconds
        if not _wait_devtools(port, deadline):
            _bridge_log(self.site_name, "devtools port never opened")
            self._set(
                STATE_FAILED,
                "Edge did not expose its debugging port; is the interactive session still there?",
            )
            raise RuntimeError("Edge did not expose its debugging port")
        self._set(STATE_LAUNCHING, "Edge is running; leaving the window untouched for you", port=port, url=url)
        _bridge_log(self.site_name, "window open, automation detached until the sign-in is done")
        self._set(
            STATE_WAITING,
            "sign in in the open window; automation stays out of it until you are done",
        )

    def attach(self) -> dict[str, Any]:
        """Reuse an Edge window that is already open and grab its session now."""
        port = base_port() + (zlib.crc32(self.site_name.encode("utf-8")) % 40)
        self.state.port = port
        if not _wait_devtools(port, time.monotonic() + 15):
            _bridge_log(self.site_name, "capture requested but no Edge window is listening")
            self._set(STATE_FAILED, "no Edge window is open for this site")
            return self.status()
        if self._browser is None or self._context is None:
            self._connect()
        _bridge_log(self.site_name, "capturing the session from the open window")
        return self._capture()

    def wait_for_login(self, *, timeout_seconds: float = DEFAULT_LOGIN_TIMEOUT) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_seconds
        port = int(self.state.port or 0)
        host = urllib.parse.urlsplit(self.state.url or "").hostname or ""
        while time.monotonic() < deadline:
            ready = next(
                (target for target in _target_list(port) if _looks_logged_in(target, host)),
                None,
            )
            if ready is not None:
                _bridge_log(self.site_name, f"page looks signed in: {ready.get('url')}")
                try:
                    if self._browser is None:
                        self._connect()
                    return self._capture()
                except Exception as exc:  # page mid-navigation, keep waiting
                    _bridge_log(self.site_name, f"capture after the sign-in failed: {exc}")
                    time.sleep(3.0)
                    continue
            time.sleep(2.0)
        _bridge_log(self.site_name, "sign-in wait timed out; keeping the window open")
        self._set(
            STATE_FAILED,
            "timed out waiting for the sign-in (the window stays open, use 抓取会话)",
        )
        return self.status()

    def _capture(self) -> dict[str, Any]:
        page = self._page_of()
        try:
            user_agent = page.evaluate("() => navigator.userAgent")
        except Exception:
            user_agent = ""
        state = self._context.storage_state()
        cookies = state.get("cookies") or []
        site_config = _site_config(self.site_name)
        extras = getattr(site_config, "extras", None) if site_config else None
        path = source_sessions.session_state_path(self.site_name, extras)
        origin = ""
        try:
            origin = f"{page.url.split('/', 3)[0]}//{page.url.split('/', 3)[2]}"
        except IndexError:
            origin = page.url
        try:
            source_sessions.persist_browser_session(
                state,
                path,
                url=origin or page.url,
                proxy_server=None,
                user_agent=user_agent,
                engine="chromium",
                expected_revision=source_sessions.session_revision(path),
            )
        except Exception as exc:  # pragma: no cover - disk hiccups
            logger.warning("edge bridge could not persist the session: %s", exc)
        _bridge_log(self.site_name, f"captured {len(cookies)} cookies for {origin}")
        self._set(
            STATE_AUTHENTICATED,
            "session captured",
            cookie_count=len(cookies),
            user_agent=user_agent,
        )
        return self.status()

    def fetch(self, url: str, *, timeout_seconds: float = 60.0) -> str:
        page = self._page_of()
        page.goto(url, wait_until="domcontentloaded", timeout=timeout_seconds * 1000)
        page.wait_for_timeout(1500)
        return page.content()

    def close(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._playwright is not None:
                self._playwright.stop()
        except Exception:
            pass
        self._browser = None
        self._context = None
        self._page = None
        self._playwright = None
        _kill_profile_edge(self.site_name)
        self._set(STATE_IDLE, "closed")


def _site_config(site_name: str):
    try:
        from darkweb_collector import config as config_module

        for item in config_module.load_site_configs():
            if getattr(item, "site_name", "") == site_name:
                return item
    except Exception as exc:  # pragma: no cover - config is optional here
        logger.debug("edge bridge could not load site config: %s", exc)
    return None


def _kill_profile_edge(site_name: str) -> None:
    """Best effort: close only the Edge instances using this bridge profile."""
    if os.name != "nt":
        return
    profile = str(profile_dir(site_name))
    script = (
        f"Get-CimInstance Win32_Process -Filter \"Name='msedge.exe'\" | "
        f"Where-Object {{ $_.CommandLine -like '*{profile}*' }} | "
        f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=20,
    )


def session_for(site_name: str) -> BridgeSession:
    with _lock:
        session = _sessions.get(site_name)
        if session is None:
            session = BridgeSession(site_name)
            _sessions[site_name] = session
        return session


def start(site_name: str, *, url: str = "", timeout_seconds: float = DEFAULT_LOGIN_TIMEOUT) -> dict[str, Any]:
    """Launch the bridge and wait (in a worker thread) for the human sign-in."""
    session = session_for(site_name)
    status = session.status()
    if status["state"] in {STATE_LAUNCHING, STATE_WAITING}:
        return status
    target = url or _default_login_url(site_name)
    session.launch(target)

    def worker() -> None:
        try:
            session.wait_for_login(timeout_seconds=timeout_seconds)
        except Exception as exc:  # pragma: no cover - surfaced to the operator
            logger.warning("edge bridge %s failed: %s", site_name, exc)
            session._set(STATE_FAILED, str(exc))

    thread = threading.Thread(target=worker, name=f"edge-bridge-{site_name}", daemon=True)
    thread.start()
    session._thread = thread
    return session.status()


def close(site_name: str) -> dict[str, Any]:
    session = session_for(site_name)
    session.close()
    return session.status()


def capture(site_name: str) -> dict[str, Any]:
    """Grab the session from an Edge window that is already open."""
    return session_for(site_name).attach()


def status(site_name: str) -> dict[str, Any]:
    return session_for(site_name).status()


def status_all() -> dict[str, dict[str, Any]]:
    with _lock:
        names = list(_sessions)
    return {name: _sessions[name].status() for name in names}


def fetch(site_name: str, url: str, *, timeout_seconds: float = 60.0) -> str:
    return session_for(site_name).fetch(url, timeout_seconds=timeout_seconds)


def _default_login_url(site_name: str) -> str:
    try:
        from darkweb_collector import login_broker

        credentials = login_broker.load_credentials(site_name)
        config = _site_config(site_name)
        if credentials is not None:
            login_url, _probe = login_broker._login_targets(credentials, config)
            return login_url
        if config is not None and getattr(config, "seed_urls", None):
            return str(config.seed_urls[0])
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("edge bridge could not resolve a login url: %s", exc)
    return "https://example.invalid/"


def describe() -> dict[str, Any]:
    ok, reason = available()
    return {
        "available": ok,
        "reason": reason,
        "edge_path": edge_path(),
        "psexec_path": psexec_path(),
        "interactive_session": interactive_session(),
        "profile_root": str(bridge_root()),
    }
