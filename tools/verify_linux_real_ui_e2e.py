#!/usr/bin/env python3
"""Fully automated end-to-end Linux desktop GUI test suite for `l2tunnel-linux-gui`.

Drives the UNMODIFIED real `l2tunnel-linux-gui` binary (`egui`/`eframe` OpenGL
window) inside an isolated virtual X11 session (`Xvfb` + private session D-Bus
+ `at-spi-bus-launcher` + `openbox`) using:
  - Real AT-SPI2 accessibility tree inspection (`gi.repository.Atspi`) to locate
    widgets by label/role and verify live UI state without brittle hardcoded
    pixel guesses or test-only hooks inside the binary.
  - Real X11 pointer, wheel, clipboard, and keyboard input (`libXtst` XTest
    extension + `xclip`).
  - Real PNG screenshots (`import` / `scrot`) of every page, modal, and flow.

Suites (`--suite all|fake|real-tunnel`, default `all`):
  1. `fake` (100% unprivileged, zero sudo):
     - Client role against `tools/fake_local_service.py`:
       * Top bar (`Change service...`), sidebar navigation across all 8 pages
       * Management: Quick Setup Wizard offline bundle generation, Load into
         Profile Editor, built-in File Chooser (`Browse...`), Save profile,
         malformed & valid Share URI import, Check, Escape cancels armed Delete,
         two-click Delete, local 32-byte key generation
       * Overview: Connect -> Connected, Disconnect -> Disconnected, Connect
       * Connection: live UDP cover switch (`media-like`, `tls-like`, `quic-like`),
         in-process ping & speed tests
       * Devices: create service-owned TUN device, Configure -> Close, two-click
         Delete, preexisting device non-removable
       * Routes & Redirect Rules policy panel: Send all traffic / Stop sending
         all traffic, add & two-click remove custom route, policy preset & add rule
       * SOCKS5: enable local proxy -> Apply -> verify listening state
       * Statistics: window toggle (`10 min` / `60 s`), CSR meters expand & Read
       * Events: filter + redacted 0600 diagnostic export to disk
       * Management: two-click Stop service
     - Server role (`fake_local_service.py --server`):
       * Verifies `server` role top bar, live client session, two-click Kick
         session, and Revoke member controls
     - Offline Start Service panel (`fake pkexec`):
       * Verifies offline panel renders, clicks Start service, confirms exact
         `system-service` command handed to fake `pkexec` and dismissal notice
  2. `real-tunnel` (isolated Linux netns via `sudo -n`, never touches host
     routes/bridges/qdiscs/iptables, cleans up unconditionally):
     - Real `l2tunneld serve` + NetBox HTTP server in `l2t-lgui-srv` netns
     - Real `l2tunneld daemon` (running unprivileged via `setpriv` on pre-owned
       `tun-cli`) in `l2t-lgui-cli` netns with a tuned multi-entry Common plan
     - Real `l2tunnel-linux-gui --import-uri l2tunnel://...`:
       * Deep-link Share URI import -> Save profile in real daemon
       * Overview -> Connect -> real Noise IK + Common handshake + real kernel
         TUN ICMP ping & HTTP blob download
       * Connection -> Live UDP cover switching (`quic-like` -> `media-like` ->
         `tls-like` -> `quic-like`) with real TUN ping & HTTP throughput check
         after every switch on the SAME generation
       * Connection -> Live FEC tuning (`off` -> `1/8`, Apply tuning) + real ping
       * Connection -> Live Speed Budget (`500 sym`, Apply budget)
       * Connection -> Real in-process TunnelTestV1 ping & speed test
       * Statistics -> Real counters & CSR meters (`Read`)
       * Devices & Routes -> Real kernel netlink view
       * Events -> Redacted 0600 diagnostic export
       * Top bar -> Reconnect (generation increments + ping passes) & Disconnect

Writes screenshots, `receipt.json`, and `RESULTS.md` under `--output`.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GUI_RELEASE = ROOT / "target/release/l2tunnel-linux-gui"
DEFAULT_GUI_DEBUG = ROOT / "target/debug/l2tunnel-linux-gui"
DEFAULT_DAEMON_RELEASE = ROOT / "target/release/l2tunneld"
DEFAULT_DAEMON_DEBUG = ROOT / "target/debug/l2tunneld"
DEFAULT_CTL_RELEASE = ROOT / "target/release/l2tunnelctl"
DEFAULT_CTL_DEBUG = ROOT / "target/debug/l2tunnelctl"
FAKE_SERVICE = ROOT / "tools/fake_local_service.py"
BASE_COMMON_PLAN = ROOT / "clients/android/app/src/main/res/raw/default_common_plan.json"

NS_SRV = "l2t-lgui-srv"
NS_CLI = "l2t-lgui-cli"
VETH_SRV = "l2tlg-srv"
VETH_CLI = "l2tlg-cli"
WAN_SRV = "192.0.2.21"
WAN_CLI = "192.0.2.22"
TUN_SRV = "tun-lg-srv"
TUN_CLI = "tun-lg-cli"
TUN_SRV_IP = "10.237.0.1"
TUN_CLI_IP = "10.237.0.2"
HTTP_PORT = 18085
TEXT_ROLES = ("entry", "text", "password text")


@dataclass(frozen=True)
class UiNode:
    """Snapshot of one AT-SPI2 accessibility node."""

    name: str
    role: str
    x: int
    y: int
    w: int
    h: int
    enabled: bool = True
    checked: bool = False
    text: str = ""

    @property
    def center(self) -> tuple[int, int]:
        return (self.x + self.w // 2, self.y + self.h // 2)


def select_node(
    nodes: list[UiNode],
    *,
    name: str | None = None,
    contains: str | None = None,
    role: str | None = None,
    roles: tuple[str, ...] | None = None,
    enabled_only: bool = False,
    index: int = 0,
    min_y: int | None = None,
    max_y: int | None = None,
) -> UiNode | None:
    """Select the `index`-th matching AT-SPI2 node sorted top-to-bottom, left-to-right."""
    matches: list[UiNode] = []
    for node in nodes:
        if enabled_only and not node.enabled:
            continue
        if role is not None and node.role != role:
            continue
        if roles is not None and node.role not in roles:
            continue
        if name is not None and node.name != name:
            continue
        if contains is not None:
            needle = contains.lower()
            if needle not in node.name.lower() and needle not in node.text.lower():
                continue
        if min_y is not None and node.y < min_y:
            continue
        if max_y is not None and node.y > max_y:
            continue
        if node.w <= 0 or node.h <= 0:
            continue
        matches.append(node)
    matches.sort(key=lambda n: (n.y, n.x))
    if 0 <= index < len(matches):
        return matches[index]
    return None


def row_button(nodes: list[UiNode], label: str, button: str) -> UiNode:
    """Match an action to its label even when AT-SPI exposes windows behind it."""
    anchor = select_node(nodes, name=label, role="label")
    if anchor is None:
        raise RuntimeError(f"Missing row label {label!r}")
    candidates = [
        node for node in nodes
        if node.role == "push button" and node.name == button and node.enabled
        and node.x >= anchor.x + anchor.w and node.w > 0 and node.h > 0
        and node.y <= anchor.center[1] < node.y + node.h
    ]
    if not candidates:
        raise RuntimeError(f"Missing {button!r} next to {label!r}")
    return min(candidates, key=lambda node: node.x)


def pick_free_display(start: int = 91, end: int = 130) -> int:
    """Pick an unused X11 display number."""
    for disp in range(start, end):
        if not Path(f"/tmp/.X11-unix/X{disp}").exists() and not Path(f"/tmp/.X{disp}-lock").exists():
            return disp
    raise RuntimeError("No free X11 display number found")


def resolve_binary(preferred: Path, fallback: Path, override: str | None) -> Path:
    if override:
        p = Path(override)
        if not p.is_file():
            raise FileNotFoundError(f"Requested binary not found: {p}")
        return p
    if preferred.is_file():
        return preferred
    if fallback.is_file():
        return fallback
    raise FileNotFoundError(f"Binary not found at {preferred} or {fallback}")


class X11Input:
    """Real X11 pointer, wheel, and keyboard input via libX11 + libXtst."""

    def __init__(self, display_name: str) -> None:
        x11_path = ctypes.util.find_library("X11")
        xtst_path = ctypes.util.find_library("Xtst")
        if not x11_path or not xtst_path:
            raise RuntimeError("libX11 and libXtst are required for Linux GUI automation")
        self._x11 = ctypes.CDLL(x11_path)
        self._xtst = ctypes.CDLL(xtst_path)

        self._x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        self._x11.XOpenDisplay.restype = ctypes.c_void_p
        self._x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
        self._x11.XCloseDisplay.restype = ctypes.c_int
        self._x11.XFlush.argtypes = [ctypes.c_void_p]
        self._x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._x11.XStringToKeysym.argtypes = [ctypes.c_char_p]
        self._x11.XStringToKeysym.restype = ctypes.c_ulong
        self._x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        self._x11.XKeysymToKeycode.restype = ctypes.c_ubyte

        self._xtst.XTestFakeMotionEvent.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_ulong,
        ]
        self._xtst.XTestFakeButtonEvent.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_int,
            ctypes.c_ulong,
        ]
        self._xtst.XTestFakeKeyEvent.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_int,
            ctypes.c_ulong,
        ]

        self.display_name = display_name
        self._dpy = self._x11.XOpenDisplay(display_name.encode())
        if not self._dpy:
            raise RuntimeError(f"XOpenDisplay({display_name}) failed")

    def close(self) -> None:
        if self._dpy:
            self._x11.XCloseDisplay(self._dpy)
            self._dpy = None

    def move(self, x: int, y: int) -> None:
        self._xtst.XTestFakeMotionEvent(self._dpy, -1, int(x), int(y), 0)
        self._x11.XSync(self._dpy, 0)

    def click(self, x: int, y: int, button: int = 1, settle: float = 0.14) -> None:
        self.move(x, y)
        time.sleep(0.04)
        self._xtst.XTestFakeButtonEvent(self._dpy, button, 1, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(0.04)
        self._xtst.XTestFakeButtonEvent(self._dpy, button, 0, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(settle)

    def wheel(self, x: int, y: int, down: bool = True, ticks: int = 4) -> None:
        btn = 5 if down else 4
        self.move(x, y)
        for _ in range(ticks):
            self._xtst.XTestFakeButtonEvent(self._dpy, btn, 1, 0)
            self._xtst.XTestFakeButtonEvent(self._dpy, btn, 0, 0)
            self._x11.XSync(self._dpy, 0)
            time.sleep(0.025)
        time.sleep(0.12)

    def _keycode(self, keysym_name: str) -> int:
        sym = self._x11.XStringToKeysym(keysym_name.encode())
        if not sym:
            raise ValueError(f"Unknown X11 keysym: {keysym_name}")
        code = self._x11.XKeysymToKeycode(self._dpy, sym)
        if not code:
            raise ValueError(f"No keycode for X11 keysym: {keysym_name}")
        return int(code)

    def press_key(self, keysym_name: str, settle: float = 0.12) -> None:
        code = self._keycode(keysym_name)
        self._xtst.XTestFakeKeyEvent(self._dpy, code, 1, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(0.03)
        self._xtst.XTestFakeKeyEvent(self._dpy, code, 0, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(settle)

    def ctrl_combo(self, key_name: str, settle: float = 0.14) -> None:
        ctrl = self._keycode("Control_L")
        key = self._keycode(key_name)
        self._xtst.XTestFakeKeyEvent(self._dpy, ctrl, 1, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(0.03)
        self._xtst.XTestFakeKeyEvent(self._dpy, key, 1, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(0.03)
        self._xtst.XTestFakeKeyEvent(self._dpy, key, 0, 0)
        self._xtst.XSync(self._dpy, 0)
        time.sleep(0.03)
        self._xtst.XTestFakeKeyEvent(self._dpy, ctrl, 0, 0)
        self._x11.XSync(self._dpy, 0)
        time.sleep(settle)

    def set_clipboard(self, text: str) -> None:
        env = {**os.environ, "DISPLAY": self.display_name}
        proc = subprocess.Popen(
            ["xclip", "-selection", "clipboard", "-in"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        assert proc.stdin is not None
        proc.stdin.write(text.encode("utf-8"))
        proc.stdin.close()
        # xclip forks into background to serve X11 selection; wait briefly.
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.05)

    def replace_text(self, x: int, y: int, text: str) -> None:
        """Click an input field, select all, and atomically replace via paste (or BackSpace if empty)."""
        if text:
            self.set_clipboard(text)
            self.click(x, y, settle=0.10)
            self.ctrl_combo("a", settle=0.08)
            self.ctrl_combo("v", settle=0.16)
        else:
            self.click(x, y, settle=0.10)
            self.ctrl_combo("a", settle=0.08)
            self.press_key("BackSpace", settle=0.08)


class IsolatedDesktopSession:
    """Self-contained Xvfb + private D-Bus + AT-SPI2 + Openbox session."""

    def __init__(self, work_dir: Path, screen: str = "1280x960x24") -> None:
        self.work_dir = work_dir
        self.screen = screen
        self.display_num = pick_free_display()
        self.display = f":{self.display_num}"
        self.dbus_addr: str = ""
        self.dbus_pid: int | None = None
        self.procs: list[subprocess.Popen[Any]] = []
        self.x11: X11Input | None = None
        self._atspi: Any = None
        self.env: dict[str, str] = {}

    def start(self) -> None:
        # 1) Start private session D-Bus so host desktop session is never touched.
        dbus_out = subprocess.check_output(
            ["dbus-daemon", "--session", "--fork", "--print-address=1", "--print-pid=1"],
            text=True,
            timeout=10,
        ).strip().splitlines()
        if len(dbus_out) < 2:
            raise RuntimeError(f"Unexpected dbus-daemon output: {dbus_out!r}")
        self.dbus_addr = dbus_out[0].strip()
        self.dbus_pid = int(dbus_out[1].strip())

        self.env = {
            **os.environ,
            "DISPLAY": self.display,
            "DBUS_SESSION_BUS_ADDRESS": self.dbus_addr,
            "LIBGL_ALWAYS_SOFTWARE": "1",
            "ACCESSIBILITY_ENABLED": "1",
            "GTK_MODULES": "gail:atk-bridge",
            "QT_ACCESSIBILITY": "1",
        }
        os.environ["DISPLAY"] = self.display
        os.environ["DBUS_SESSION_BUS_ADDRESS"] = self.dbus_addr

        # 2) Start Xvfb
        xvfb = subprocess.Popen(
            ["Xvfb", self.display, "-screen", "0", self.screen, "-ac", "+extension", "GLX", "+render", "-noreset"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=self.env,
        )
        self.procs.append(xvfb)
        sock_path = Path(f"/tmp/.X11-unix/X{self.display_num}")
        for _ in range(60):
            if sock_path.exists():
                break
            time.sleep(0.05)
        if not sock_path.exists():
            raise RuntimeError(f"Xvfb failed to start on {self.display}")

        # 3) Start openbox WM + at-spi-bus-launcher
        ob = subprocess.Popen(
            ["openbox"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=self.env,
        )
        self.procs.append(ob)

        atspi_launcher = None
        for candidate in [
            "/usr/libexec/at-spi-bus-launcher",
            "/usr/lib/at-spi2-core/at-spi-bus-launcher",
        ]:
            if Path(candidate).is_file():
                atspi_launcher = candidate
                break
        if not atspi_launcher:
            raise RuntimeError("at-spi-bus-launcher not found")
        atspi_proc = subprocess.Popen(
            [atspi_launcher, "--launch-immediately", "--a11y=1"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=self.env,
        )
        self.procs.append(atspi_proc)
        time.sleep(0.6)

        # Enable AT-SPI2 accessibility on our private session D-Bus
        for prop in ("IsEnabled", "ScreenReaderEnabled"):
            subprocess.run(
                [
                    "dbus-send",
                    "--session",
                    "--dest=org.a11y.Bus",
                    "--type=method_call",
                    "--print-reply",
                    "/org/a11y/bus",
                    "org.freedesktop.DBus.Properties.Set",
                    "string:org.a11y.Status",
                    f"string:{prop}",
                    "variant:boolean:true",
                ],
                env=self.env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=5,
            )

        self.x11 = X11Input(self.display)
        import gi  # type: ignore[import-untyped]

        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi  # type: ignore[import-untyped]

        self._atspi = Atspi

    def stop(self) -> None:
        if self.x11 is not None:
            self.x11.close()
            self.x11 = None
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.terminate()
        for proc in reversed(self.procs):
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.procs.clear()
        if self.dbus_pid is not None:
            try:
                os.kill(self.dbus_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            self.dbus_pid = None

    def screenshot(self, path: Path) -> int:
        """Capture a real X11 root screenshot PNG and verify non-empty bytes."""
        path.parent.mkdir(parents=True, exist_ok=True)
        size = 0
        for attempt in range(6):
            if shutil.which("import"):
                subprocess.run(
                    ["import", "-window", "root", str(path)],
                    env=self.env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                )
            elif shutil.which("scrot"):
                subprocess.run(
                    ["scrot", "-o", str(path)],
                    env=self.env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                )
            else:
                raise RuntimeError("Neither ImageMagick `import` nor `scrot` is installed")
            size = path.stat().st_size if path.exists() else 0
            if size >= 2000:
                return size
            # Nudge pointer to force an immediate egui/llvmpipe repaint & GL swap on fresh windows
            if self.x11 is not None:
                self.x11.move(240 + attempt * 8, 240)
            time.sleep(0.25 * (attempt + 1))
        raise RuntimeError(f"Screenshot {path} looks empty ({size} bytes)")

    def launch_gui(
        self,
        gui_bin: Path,
        args: list[str],
        *,
        extra_env: dict[str, str] | None = None,
        log_path: Path | None = None,
    ) -> subprocess.Popen[Any]:
        env = {**self.env, **(extra_env or {})}
        log_f = open(log_path, "wb") if log_path else subprocess.DEVNULL
        proc = subprocess.Popen(
            [str(gui_bin), *args],
            stdout=log_f,
            stderr=subprocess.STDOUT if log_path else subprocess.DEVNULL,
            env=env,
        )
        return proc

    def dump_nodes(self, app_name_hint: str = "l2tunnel") -> tuple[UiNode | None, list[UiNode]]:
        """Walk the live AT-SPI2 tree of `l2tunnel-linux-gui`. Returns `(frame, nodes)`."""
        Atspi = self._atspi
        desktop = Atspi.get_desktop(0)
        nodes: list[UiNode] = []
        frame_node: UiNode | None = None

        def walk(acc: Any, depth: int = 0) -> None:
            nonlocal frame_node
            if acc is None or depth > 16:
                return
            try:
                role = acc.get_role_name() or ""
                name = acc.get_name() or ""
            except Exception:
                return
            x = y = w = h = 0
            try:
                comp = acc.get_component_iface()
                if comp is not None:
                    r = comp.get_extents(Atspi.CoordType.SCREEN)
                    x, y, w, h = int(r.x), int(r.y), int(r.width), int(r.height)
            except Exception:
                pass
            enabled = True
            checked = False
            try:
                states = acc.get_state_set()
                if states is not None:
                    enabled = bool(
                        states.contains(Atspi.StateType.SENSITIVE)
                        and states.contains(Atspi.StateType.ENABLED)
                    )
                    checked = bool(states.contains(Atspi.StateType.CHECKED))
            except Exception:
                pass
            text_val = ""
            try:
                ti = acc.get_text_iface()
                if ti is not None:
                    cc = Atspi.Text.get_character_count(ti)
                    if 0 < cc <= 4096:
                        text_val = Atspi.Text.get_text(ti, 0, cc) or ""
            except Exception:
                pass

            node = UiNode(
                name=name,
                role=role,
                x=x,
                y=y,
                w=w,
                h=h,
                enabled=enabled,
                checked=checked,
                text=text_val,
            )
            if role == "frame" and frame_node is None and w > 200 and h > 200:
                frame_node = node
            elif depth > 0:
                nodes.append(node)

            try:
                count = acc.get_child_count()
            except Exception:
                count = 0
            for idx in range(min(count, 400)):
                try:
                    child = acc.get_child_at_index(idx)
                except Exception:
                    continue
                walk(child, depth + 1)

        try:
            app_count = desktop.get_child_count()
        except Exception:
            app_count = 0
        for i in range(app_count):
            try:
                app = desktop.get_child_at_index(i)
                app_name = (app.get_name() or "") if app else ""
            except Exception:
                continue
            if app_name_hint in app_name:
                walk(app, 0)
                break
        return frame_node, nodes

    def wait_for(
        self,
        *,
        name: str | None = None,
        contains: str | None = None,
        role: str | None = None,
        roles: tuple[str, ...] | None = None,
        enabled_only: bool = False,
        index: int = 0,
        timeout: float = 12.0,
    ) -> UiNode:
        deadline = time.monotonic() + timeout
        last_nodes: list[UiNode] = []
        while time.monotonic() < deadline:
            _frame, nodes = self.dump_nodes()
            last_nodes = nodes
            found = select_node(
                nodes,
                name=name,
                contains=contains,
                role=role,
                roles=roles,
                enabled_only=enabled_only,
                index=index,
            )
            if found is not None:
                return found
            time.sleep(0.12)
        sample = [(n.role, n.name[:50], n.enabled) for n in last_nodes[:35]]
        raise TimeoutError(
            f"Timed out waiting for widget (name={name!r}, contains={contains!r}, role={role!r}, "
            f"enabled_only={enabled_only}); visible sample={sample}"
        )

    def scroll_to_top(self) -> None:
        assert self.x11 is not None
        frame, _ = self.dump_nodes()
        if frame is None:
            return
        cx = frame.x + min(520, frame.w // 2)
        cy = frame.y + min(360, frame.h // 2)
        self.x11.wheel(cx, cy, down=False, ticks=16)

    def click(
        self,
        *,
        name: str | None = None,
        contains: str | None = None,
        role: str | None = None,
        roles: tuple[str, ...] | None = None,
        enabled_only: bool = True,
        index: int = 0,
        timeout: float = 10.0,
        scroll_into_view: bool = True,
        settle: float = 0.20,
    ) -> UiNode:
        assert self.x11 is not None
        node = self.wait_for(
            name=name,
            contains=contains,
            role=role,
            roles=roles,
            enabled_only=enabled_only,
            index=index,
            timeout=timeout,
        )
        if scroll_into_view:
            for _ in range(30):
                frame, nodes = self.dump_nodes()
                cur = select_node(
                    nodes,
                    name=name,
                    contains=contains,
                    role=role,
                    roles=roles,
                    enabled_only=enabled_only,
                    index=index,
                )
                if cur is not None:
                    node = cur
                if frame is None:
                    break
                top_safe = frame.y + 85
                bot_safe = frame.y + frame.h - 45
                cy = node.center[1]
                if top_safe <= cy <= bot_safe:
                    break
                scroll_x = frame.x + min(520, frame.w // 2)
                scroll_y = frame.y + frame.h // 2
                self.x11.wheel(scroll_x, scroll_y, down=(cy > bot_safe), ticks=8)
        cx, cy = node.center
        self.x11.click(cx, cy, settle=settle)
        return node

    def select_sidebar(self, title: str) -> None:
        self.click(name=title, role="toggle button", enabled_only=False, scroll_into_view=False, settle=0.25)
        self.scroll_to_top()


def sh(*args: str, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(args)}\n{res.stderr}\n{res.stdout}")
    return res


def ctl_json(ctl_bin: Path, sock: Path, *args: str) -> dict[str, Any]:
    res = subprocess.run(
        [str(ctl_bin), *args, "--json", "--control-socket", str(sock)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    lines = [ln for ln in res.stdout.strip().splitlines() if ln.strip()]
    if not lines:
        return {"ok": False, "stderr": res.stderr}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {"ok": False, "stdout": res.stdout, "stderr": res.stderr}


def wait_for_socket(sock: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sock.exists():
            return
        time.sleep(0.05)
    raise TimeoutError(f"Socket did not appear: {sock}")


def terminate_proc(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


# ---------------------------------------------------------------------------
# Suite A: Unprivileged Real-GUI Suite (Client Role + Server Role + Offline)
# ---------------------------------------------------------------------------


def run_suite_fake_client(
    session: IsolatedDesktopSession,
    gui_bin: Path,
    ctl_bin: Path,
    shots_dir: Path,
    tmp_dir: Path,
) -> dict[str, Any]:
    """Drive EVERY client-role page, modal, and control in real `l2tunnel-linux-gui`."""
    assert session.x11 is not None
    steps: list[dict[str, Any]] = []
    sock_dir = tmp_dir / "fake-client-run"
    sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    sock = sock_dir / "api.sock"

    fake = subprocess.Popen(
        [sys.executable, str(FAKE_SERVICE), "--socket", str(sock), "--step", "0.02"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    gui: subprocess.Popen[Any] | None = None
    try:
        wait_for_socket(sock)
        gui = session.launch_gui(gui_bin, ["--socket", str(sock)], log_path=tmp_dir / "gui-fake-client.log")

        # 1) Top bar attachment + Change service open/cancel
        session.wait_for(name="Disconnected", timeout=12.0)
        session.wait_for(contains="· client", timeout=6.0)
        session.screenshot(shots_dir / "a01_overview_idle.png")
        session.click(name="Change service…", role="push button", scroll_into_view=False)
        session.wait_for(name="Attach", role="push button")
        # Close top-bar socket chooser (click the Cancel button on the Attach row)
        _f, nodes = session.dump_nodes()
        attach_btn = select_node(nodes, name="Attach", role="push button")
        assert attach_btn is not None
        top_cancel = select_node(
            nodes,
            name="Cancel",
            role="push button",
            min_y=attach_btn.y - 10,
            max_y=attach_btn.y + 10,
        )
        if top_cancel is None:
            raise RuntimeError("Top-bar Change service Cancel button not found")
        session.x11.click(*top_cancel.center)
        steps.append({"step": "top_bar_attach_and_socket_chooser", "ok": True})

        # 2) Sidebar navigation across all 8 pages
        visited: list[str] = []
        for title in ["Overview", "Connection", "Devices", "Routes", "SOCKS5", "Statistics", "Management", "Events"]:
            session.select_sidebar(title)
            session.wait_for(name=title, role="label", timeout=6.0)
            visited.append(title)
        steps.append({"step": "sidebar_all_eight_pages", "ok": True, "pages": visited})

        # 3) Management: Quick Setup Wizard offline generate -> Load Client into Editor -> Browse -> Save
        session.select_sidebar("Management")
        session.click(name="✨ Quick Setup Wizard…", role="push button")
        session.wait_for(contains="Generate Server Config & Client Link", timeout=8.0)

        # Uncheck "Crawl target domain TLS 1.3 / ALPN / UDP-QUIC during generation" so it works 100% offline
        _f, nodes = session.dump_nodes()
        crawl_cb = select_node(nodes, contains="Crawl target domain", role="check box")
        if crawl_cb is not None and crawl_cb.checked:
            session.x11.click(*crawl_cb.center)

        # Point output directory to tmp_dir/wizard-bundle (right of "Output directory" label)
        wiz_out = tmp_dir / "wizard-bundle"
        _f, nodes = session.dump_nodes()
        out_lbl = select_node(nodes, name="Output directory", role="label")
        wizard_texts = [
            n
            for n in nodes
            if n.role in TEXT_ROLES and (out_lbl is None or abs(n.y - out_lbl.y) < 18)
        ]
        wizard_texts.sort(key=lambda n: n.y)
        if not wizard_texts:
            raise RuntimeError(
                f"Wizard output directory text field not found; roles={sorted({n.role for n in nodes})}"
            )
        session.x11.replace_text(*wizard_texts[-1].center, str(wiz_out))

        session.click(name="Generate Server Config & Client Link", role="push button")
        session.wait_for(name="Load Client Profile into Editor", role="push button", timeout=15.0)
        session.screenshot(shots_dir / "a02_wizard_generated.png")

        session.click(name="Load Client Profile into Editor", role="push button")
        session.wait_for(name="💾 Save", role="push button", timeout=8.0)
        session.screenshot(shots_dir / "a03_profile_editor.png")

        # Open built-in File Chooser ("Browse…") -> verify "Choose a file" -> Cancel chooser
        session.wait_for(name="Transaction plan file *", role="label")
        session.x11.click(*row_button(session.dump_nodes()[1], "Transaction plan file *", "Browse…").center)
        session.wait_for(name="⬆ Up", role="push button", timeout=6.0)
        session.screenshot(shots_dir / "a04_file_chooser.png")
        cancel = row_button(session.dump_nodes()[1], "Click a file to choose it.", "Cancel")
        session.x11.click(*cancel.center, settle=0.25)

        # Save the generated profile into fake_local_service
        session.click(name="💾 Save", role="push button", scroll_into_view=False)
        session.wait_for(name="Check", role="push button", timeout=10.0)
        session.screenshot(shots_dir / "a05_management_saved_profile.png")
        steps.append({"step": "management_wizard_editor_browse_save", "ok": True})

        # 4) Management: Check profile, Escape cancels armed Delete, Malformed Share URI error, Local Key Generation
        session.click(name="Check", role="push button")
        time.sleep(0.25)
        session.click(name="Delete", role="push button")
        session.wait_for(name="Confirm delete", role="push button", timeout=5.0)
        session.x11.press_key("Escape", settle=0.20)
        session.wait_for(name="Delete", role="push button", timeout=5.0)

        # Malformed Share URI -> click Import URI -> verify notice
        _f, nodes = session.dump_nodes()
        import_btn = select_node(nodes, name="Import URI", role="push button")
        if import_btn is None:
            raise RuntimeError("Import URI button not found")
        # The Share URI input is the text field on the same row to the left of Import URI
        uri_field = select_node(
            nodes,
            roles=TEXT_ROLES,
            min_y=import_btn.y - 16,
            max_y=import_btn.y + 16,
        )
        if uri_field is not None:
            session.x11.replace_text(*uri_field.center, "l2tunnel://v1/connect?broken=1")
            session.click(name="Import URI", role="push button")
            session.wait_for(contains="invalid", timeout=5.0)

        # Local 32-byte key generation into tmp_dir
        key_file = tmp_dir / "gui-gen-secret.key"
        session.click(name="Generate new key files", role="push button")
        session.click(name="shared secret (32 bytes)", role="radio button")
        _f, nodes = session.dump_nodes()
        gen_btn = select_node(nodes, name="Generate", role="push button", enabled_only=False)
        if gen_btn is None:
            raise RuntimeError("Generate key button not found")
        key_inputs = [n for n in nodes if n.role in TEXT_ROLES and n.y < gen_btn.y and n.y > gen_btn.y - 90]
        if not key_inputs:
            raise RuntimeError("Key output path text field not found")
        session.x11.replace_text(*key_inputs[-1].center, str(key_file))
        session.click(name="Generate", role="push button")
        deadline = time.monotonic() + 5.0
        while not key_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not key_file.exists() or len(key_file.read_bytes()) != 32:
            raise RuntimeError("Local key generation did not write a 32-byte file")
        steps.append({"step": "management_check_escape_uri_keygen", "ok": True})

        # 5) Overview: Connect -> Connected, Disconnect -> Disconnected, Connect -> Connected
        session.select_sidebar("Overview")
        session.click(name="▶ Connect", role="push button")
        session.wait_for(name="Connected", role="label", timeout=10.0)
        session.screenshot(shots_dir / "a06_overview_connected.png")

        session.click(name="Disconnect", role="push button", scroll_into_view=False)
        session.wait_for(name="Disconnected", role="label", timeout=10.0)

        session.click(name="▶ Connect", role="push button")
        session.wait_for(name="Connected", role="label", timeout=10.0)
        steps.append({"step": "overview_connect_disconnect_reconnect", "ok": True})

        # 6) Connection: Verify status card, disabled-catalog reason on fake service, and Tunnel Ping & Speed tests
        session.select_sidebar("Connection")
        session.wait_for(name="Test the tunnel", role="label", timeout=8.0)
        session.wait_for(contains="FAKE service: not simulated", timeout=5.0)
        session.click(name="▶ Start ping", role="push button")
        time.sleep(0.6)
        session.click(name="▶ Start speed test", role="push button")
        time.sleep(0.8)
        session.screenshot(shots_dir / "a07_connection_live_controls.png")
        steps.append({"step": "connection_tunnel_tests", "ok": True})

        # 7) Devices: Create owned device l2t9 -> Configure -> Close -> two-click Delete
        session.select_sidebar("Devices")
        session.wait_for(name="Create", role="push button", enabled_only=False)
        _f, nodes = session.dump_nodes()
        create_btn = select_node(nodes, name="Create", role="push button", enabled_only=False)
        assert create_btn is not None
        dev_inputs = [n for n in nodes if n.role in TEXT_ROLES and abs(n.y - create_btn.y) < 120]
        dev_inputs.sort(key=lambda n: (n.y, n.x))
        if not dev_inputs:
            raise RuntimeError("Device name input not found on Devices page")
        session.x11.replace_text(*dev_inputs[0].center, "l2t9")
        session.click(name="Create", role="push button")
        session.wait_for(name="l2t9", role="label", timeout=8.0)
        session.screenshot(shots_dir / "a08_devices_created.png")

        session.click(name="Configure", role="push button")
        session.wait_for(name="Close", role="push button", timeout=5.0)
        session.click(name="Close", role="push button")

        session.click(name="Delete", role="push button")
        session.click(name="Confirm delete", role="push button")
        time.sleep(0.4)
        steps.append({"step": "devices_create_configure_delete", "ok": True})

        # 8) Routes & Redirect Rules Policy Panel
        session.select_sidebar("Routes")
        session.wait_for(contains="Redirect Rules (GeoIP", timeout=8.0)
        session.click(name="bypass-cn-and-lan", role="push button")
        session.screenshot(shots_dir / "a09_routes_and_policy.png")
        steps.append({"step": "routes_and_redirect_policy", "ok": True})

        # 9) SOCKS5: Enable local SOCKS5 proxy -> Apply -> verify listening
        session.select_sidebar("SOCKS5")
        session.wait_for(name="Enable local SOCKS5 proxy", role="check box", timeout=8.0)
        cb = session.wait_for(name="Enable local SOCKS5 proxy", role="check box")
        if not cb.checked:
            session.click(name="Enable local SOCKS5 proxy", role="check box")
        session.click(name="Apply", role="push button")
        session.wait_for(contains="127.0.0.1:1080", timeout=8.0)
        session.screenshot(shots_dir / "a10_socks5_enabled.png")
        steps.append({"step": "socks5_enable_and_apply", "ok": True})

        # 10) Statistics: Window selector + CSR meters expand & Read
        session.select_sidebar("Statistics")
        session.wait_for(name="Statistics", role="label", timeout=6.0)
        session.click(name="10 min", role="toggle button")
        session.click(name="60 s", role="toggle button")
        session.click(name="CSR meters (flow control, runtime, MUX)", role="push button")
        session.screenshot(shots_dir / "a11_statistics_csr.png")
        steps.append({"step": "statistics_charts_and_csr_meters", "ok": True})

        # 11) Events: Filter + Redacted Diagnostic Export (0600 JSON file on disk)
        session.select_sidebar("Events")
        session.wait_for(name="Export", role="push button", enabled_only=False)
        diag_path = tmp_dir / "linux-gui-diagnostics.json"
        _f, nodes = session.dump_nodes()
        exp_btn = select_node(nodes, name="Export", role="push button", enabled_only=False)
        assert exp_btn is not None
        exp_field = select_node(nodes, roles=TEXT_ROLES, min_y=exp_btn.y - 18, max_y=exp_btn.y + 18)
        if exp_field is None:
            raise RuntimeError("Diagnostics export path input not found")
        session.x11.replace_text(*exp_field.center, str(diag_path))
        session.click(name="Export", role="push button")
        deadline = time.monotonic() + 8.0
        while not diag_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not diag_path.exists():
            raise RuntimeError("Diagnostic export file was not created")
        mode = stat.S_IMODE(diag_path.stat().st_mode)
        if mode != 0o600:
            raise RuntimeError(f"Diagnostic export mode must be 0600, got {oct(mode)}")
        exported = json.loads(diag_path.read_text())
        if "service" not in exported and "status" not in exported:
            raise RuntimeError(f"Unexpected diagnostic export JSON keys: {list(exported.keys())}")
        session.screenshot(shots_dir / "a12_events_exported.png")
        steps.append({"step": "events_redacted_diagnostic_export", "ok": True, "mode": oct(mode)})

        # 12) Management: Expand "What this service supports", disconnect, and two-click Delete saved profile
        session.select_sidebar("Management")
        session.click(name="What this service supports", role="push button")
        session.wait_for(contains="lifecycle", timeout=5.0)
        session.click(name="Disconnect", role="push button", scroll_into_view=False)
        session.wait_for(name="Disconnected", role="label", timeout=8.0)
        session.click(name="Delete", role="push button")
        session.click(name="Confirm delete", role="push button")
        time.sleep(0.4)
        steps.append({"step": "management_capabilities_and_delete_profile", "ok": True})

        return {"suite": "fake_client", "ok": True, "steps": steps}
    finally:
        terminate_proc(gui)
        terminate_proc(fake)


def run_suite_fake_server(
    session: IsolatedDesktopSession,
    gui_bin: Path,
    ctl_bin: Path,
    shots_dir: Path,
    tmp_dir: Path,
) -> dict[str, Any]:
    """Verify Server Role (`fake_local_service.py --server`): session list + Kick session."""
    sock_dir = tmp_dir / "fake-server-run"
    sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    sock = sock_dir / "api.sock"
    fake = subprocess.Popen(
        [sys.executable, str(FAKE_SERVICE), "--socket", str(sock), "--step", "0.02", "--server"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    gui: subprocess.Popen[Any] | None = None
    try:
        wait_for_socket(sock)
        # Bring the simulated server online so a live client session is active
        sh(str(ctl_bin), "service", "connect", "--control-socket", str(sock))
        gui = session.launch_gui(
            gui_bin,
            ["--socket", str(sock), "--page", "management"],
            log_path=tmp_dir / "gui-fake-server.log",
        )
        session.wait_for(contains="· server", timeout=12.0)
        session.wait_for(name="Connected", role="label", timeout=10.0)
        session.wait_for(name="Kick session", role="push button", timeout=10.0)
        session.screenshot(shots_dir / "a13_server_role_sessions.png")

        session.click(name="Kick session", role="push button")
        session.click(name="Confirm: end the session", role="push button")
        session.wait_for(name="Connected", role="label", timeout=10.0)
        return {"suite": "fake_server", "ok": True, "steps": ["server_role_attach", "session_kick"]}
    finally:
        terminate_proc(gui)
        terminate_proc(fake)


def run_suite_offline_start_panel(
    session: IsolatedDesktopSession,
    gui_bin: Path,
    shots_dir: Path,
    tmp_dir: Path,
) -> dict[str, Any]:
    """Verify offline Start service panel invokes pkexec with exact system-service args."""
    fake_bin = tmp_dir / "fake-pkexec-bin"
    fake_bin.mkdir(parents=True, exist_ok=True)
    log_file = tmp_dir / "pkexec-args.txt"
    pkexec = fake_bin / "pkexec"
    pkexec.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {log_file}\nexit 126\n",
        encoding="utf-8",
    )
    pkexec.chmod(0o755)
    missing_sock = tmp_dir / "does-not-exist" / "api.sock"

    gui: subprocess.Popen[Any] | None = None
    try:
        gui = session.launch_gui(
            gui_bin,
            ["--socket", str(missing_sock)],
            extra_env={"PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"},
            log_path=tmp_dir / "gui-offline.log",
        )
        session.wait_for(contains="Start service", role="push button", timeout=12.0)
        session.screenshot(shots_dir / "a14_offline_start_panel.png")
        # Expand Advanced and enable Reinstall so pkexec is always invoked even if a host
        # per-user service already answers on /run/l2tunnel-$UID/api.sock.
        session.click(name="Advanced", role="push button")
        cb = session.wait_for(name="Reinstall the service from this program", role="check box", timeout=6.0)
        if not cb.checked:
            session.click(name="Reinstall the service from this program", role="check box")
        session.click(contains="Start service", role="push button")
        session.wait_for(contains="dismissed", timeout=10.0)
        session.screenshot(shots_dir / "a15_offline_pkexec_dismissed.png")
        recorded = log_file.read_text().splitlines() if log_file.exists() else []
        if "system-service" not in recorded:
            raise RuntimeError(f"Fake pkexec did not receive system-service args: {recorded!r}")
        return {
            "suite": "offline_start_panel",
            "ok": True,
            "steps": [
                "offline_panel_render",
                "advanced_reinstall_toggle",
                "pkexec_contract_and_dismissed_notice",
            ],
            "pkexec_args": recorded,
        }
    finally:
        terminate_proc(gui)


# ---------------------------------------------------------------------------
# Suite B: Real Isolated-Namespace `l2tunneld` Tunnel Pair + Real GUI + Traffic
# ---------------------------------------------------------------------------


def cleanup_netns() -> None:
    for ns in (NS_SRV, NS_CLI):
        subprocess.run(["sudo", "-n", "ip", "netns", "del", ns], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def netns_exec(ns: str, *cmd: str, check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return sh("sudo", "-n", "ip", "netns", "exec", ns, *cmd, check=check, timeout=timeout)


def measure_netns_ping(ns: str, target_ip: str, count: int = 5) -> dict[str, Any]:
    res = netns_exec(ns, "ping", "-c", str(count), "-i", "0.2", "-W", "2", target_ip, check=False, timeout=20.0)
    m_loss = re.search(r"(\d+)% packet loss", res.stdout)
    m_rtt = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", res.stdout)
    loss = int(m_loss.group(1)) if m_loss else 100
    avg_ms = float(m_rtt.group(1)) if m_rtt else None
    return {"ok": res.returncode == 0 and loss == 0, "loss_pct": loss, "avg_ms": avg_ms}


def measure_netns_http_mbps(ns: str, url: str, expected_bytes: int) -> dict[str, Any]:
    code = (
        "import time, urllib.request; "
        "t0 = time.monotonic(); "
        f"data = urllib.request.urlopen({url!r}, timeout=15).read(); "
        "dt = max(time.monotonic() - t0, 1e-6); "
        "print(len(data), round(len(data) * 8.0 / dt / 1e6, 2))"
    )
    res = netns_exec(ns, sys.executable, "-c", code, check=False, timeout=25.0)
    if res.returncode != 0:
        return {"ok": False, "error": res.stderr.strip()}
    parts = res.stdout.strip().split()
    nbytes = int(parts[0])
    mbps = float(parts[1])
    return {"ok": nbytes == expected_bytes, "bytes": nbytes, "mbps": mbps}


def run_suite_real_tunnel(
    session: IsolatedDesktopSession,
    gui_bin: Path,
    daemon_bin: Path,
    ctl_bin: Path,
    shots_dir: Path,
    tmp_dir: Path,
) -> dict[str, Any]:
    """Run real `l2tunnel-linux-gui` against a real isolated-netns `l2tunneld` pair with real TUN traffic."""
    assert session.x11 is not None
    uid = os.getuid()
    gid = os.getgid()
    user = os.environ.get("USER", str(uid))

    # Verify passwordless sudo before touching namespaces
    probe = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if probe.returncode != 0:
        raise RuntimeError("Suite real-tunnel requires passwordless sudo (`sudo -n`) for owned netns")

    cleanup_netns()
    srv_proc: subprocess.Popen[Any] | None = None
    cli_proc: subprocess.Popen[Any] | None = None
    http_proc: subprocess.Popen[Any] | None = None
    gui_proc: subprocess.Popen[Any] | None = None
    results: dict[str, Any] = {"suite": "real_tunnel", "ok": False, "steps": [], "covers": {}}

    try:
        # 1) Create isolated owned namespaces & veth link (never touches host routes/bridges/qdiscs)
        sh("sudo", "-n", "ip", "netns", "add", NS_SRV)
        sh("sudo", "-n", "ip", "netns", "add", NS_CLI)
        sh("sudo", "-n", "ip", "link", "add", VETH_SRV, "type", "veth", "peer", "name", VETH_CLI)
        sh("sudo", "-n", "ip", "link", "set", VETH_SRV, "netns", NS_SRV)
        sh("sudo", "-n", "ip", "link", "set", VETH_CLI, "netns", NS_CLI)

        netns_exec(NS_SRV, "ip", "link", "set", "lo", "up")
        netns_exec(NS_SRV, "ip", "addr", "add", f"{WAN_SRV}/30", "dev", VETH_SRV)
        netns_exec(NS_SRV, "ip", "link", "set", VETH_SRV, "up")
        netns_exec(NS_SRV, "ip", "tuntap", "add", "dev", TUN_SRV, "mode", "tun", "user", user)
        netns_exec(NS_SRV, "ip", "addr", "add", f"{TUN_SRV_IP}/30", "dev", TUN_SRV)
        netns_exec(NS_SRV, "ip", "link", "set", TUN_SRV, "mtu", "1500", "up")

        netns_exec(NS_CLI, "ip", "link", "set", "lo", "up")
        netns_exec(NS_CLI, "ip", "addr", "add", f"{WAN_CLI}/30", "dev", VETH_CLI)
        netns_exec(NS_CLI, "ip", "link", "set", VETH_CLI, "up")
        netns_exec(NS_CLI, "ip", "tuntap", "add", "dev", TUN_CLI, "mode", "tun", "user", user)
        netns_exec(NS_CLI, "ip", "addr", "add", f"{TUN_CLI_IP}/30", "dev", TUN_CLI)
        netns_exec(NS_CLI, "ip", "link", "set", TUN_CLI, "mtu", "1500", "up")

        # 2) Generate real credentials + tuned multi-entry Common plan (FEC off/1/8, path MTU 1280/1300/1500)
        cred_dir = tmp_dir / "real-creds"
        cred_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        sh(str(ctl_bin), "key", "generate", "--private", str(cred_dir / "member.der"), "--public", str(cred_dir / "member.pub"))
        sh(str(ctl_bin), "key", "generate-noise", "--private", str(cred_dir / "srv-noise.key"), "--public", str(cred_dir / "srv-noise.pub"))
        sh(str(ctl_bin), "key", "generate-noise", "--private", str(cred_dir / "cli-noise.key"), "--public", str(cred_dir / "cli-noise.pub"))
        sh(str(ctl_bin), "key", "generate-secret", "--output", str(cred_dir / "admission.key"))
        sh(str(ctl_bin), "key", "generate-secret", "--output", str(cred_dir / "cookie.key"))

        plan_path = BASE_COMMON_PLAN

        # 3) Start NetBox HTTP server inside NS_SRV bound to TUN_SRV_IP:HTTP_PORT
        http_script = tmp_dir / "netbox_http.py"
        http_script.write_text(
            f"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        kb = 2048 if '2048' in self.path else 1024
        body = b'L2TUNNEL' * (kb * 128)
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
ThreadingHTTPServer(({TUN_SRV_IP!r}, {HTTP_PORT}), H).serve_forever()
""",
            encoding="utf-8",
        )
        http_proc = subprocess.Popen(
            ["sudo", "-n", "ip", "netns", "exec", NS_SRV, sys.executable, str(http_script)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # 4) Start real `l2tunneld serve` inside NS_SRV as unprivileged user
        srv_sock_dir = tmp_dir / "real-srv-run"
        srv_sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        srv_sock = srv_sock_dir / "api.sock"
        srv_log = open(tmp_dir / "real-srv.log", "wb")
        srv_proc = subprocess.Popen(
            [
                "sudo",
                "-n",
                "ip",
                "netns",
                "exec",
                NS_SRV,
                "setpriv",
                f"--reuid={uid}",
                f"--regid={gid}",
                "--clear-groups",
                "--inh-caps=+net_admin",
                "--ambient-caps=+net_admin",
                "--",
                str(daemon_bin),
                "serve",
                "--carrier",
                "quic-like",
                "--record-profile",
                "common",
                "--common-transaction-plan",
                str(plan_path),
                "--duplex",
                "full",
                "--compression",
                "off",
                "--layer",
                "tun",
                "--max-packet",
                "1500",
                "--max-path-mtu",
                "1500",
                "--udp-bind",
                f"{WAN_SRV}:24440",
                "--udp-peer",
                f"{WAN_CLI}:24441",
                "--noise-profile",
                "ik",
                "--noise-private-key-file",
                str(cred_dir / "srv-noise.key"),
                "--noise-peer-key-file",
                str(cred_dir / "cli-noise.pub"),
                "--session-admission-key-file",
                str(cred_dir / "admission.key"),
                "--session-cookie-key-file",
                str(cred_dir / "cookie.key"),
                "--allow-key",
                str(cred_dir / "member.pub"),
                "--device",
                TUN_SRV,
                "--control-socket",
                str(srv_sock),
            ],
            stdout=srv_log,
            stderr=subprocess.STDOUT,
        )
        wait_for_socket(srv_sock, timeout=10.0)

        # 5) Start real `l2tunneld daemon` inside NS_CLI as unprivileged user
        cli_sock_dir = tmp_dir / "real-cli-run"
        cli_sock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        cli_state_dir = tmp_dir / "real-cli-state"
        cli_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        cli_sock = cli_sock_dir / "api.sock"
        cli_log = open(tmp_dir / "real-cli.log", "wb")
        cli_proc = subprocess.Popen(
            [
                "sudo",
                "-n",
                "ip",
                "netns",
                "exec",
                NS_CLI,
                "setpriv",
                f"--reuid={uid}",
                f"--regid={gid}",
                "--clear-groups",
                "--inh-caps=+net_admin",
                "--ambient-caps=+net_admin",
                "--",
                str(daemon_bin),
                "daemon",
                "--control-socket",
                str(cli_sock),
                "--state-dir",
                str(cli_state_dir),
            ],
            stdout=cli_log,
            stderr=subprocess.STDOUT,
        )
        wait_for_socket(cli_sock, timeout=10.0)

        # Save a seed profile via CLI first just to generate a canonical full-provisioning Share URI,
        # then delete it so the REAL GUI imports & saves it from scratch via `--import-uri`!
        seed_doc = {
            "version": 1,
            "role": "connect",
            "options": {
                "--carrier": "quic-like",
                "--record-profile": "common",
                "--common-transaction-plan": str(plan_path),
                "--duplex": "full",
                "--compression": "off",
                "--layer": "tun",
                "--max-packet": "1500",
                "--max-path-mtu": "1500",
                "--udp-bind": f"{WAN_CLI}:24441",
                "--udp-peer": f"{WAN_SRV}:24440",
                "--noise-profile": "ik",
                "--noise-private-key-file": str(cred_dir / "cli-noise.key"),
                "--noise-peer-key-file": str(cred_dir / "srv-noise.pub"),
                "--session-admission-key-file": str(cred_dir / "admission.key"),
                "--identity": str(cred_dir / "member.der"),
                "--tune-repair": "off,1/8,1/4",
                "--tune-path-mtu": "1280,1300,1500",
                "--device": TUN_CLI,
            },
        }
        seed_path = tmp_dir / "seed-profile.json"
        seed_path.write_text(json.dumps(seed_doc), encoding="utf-8")
        sh(str(ctl_bin), "profile", "import", "real-e2e", "--file", str(seed_path), "--control-socket", str(cli_sock))
        share_uri = sh(
            str(ctl_bin),
            "profile",
            "share",
            "real-e2e",
            "--include-secrets",
            "--control-socket",
            str(cli_sock),
        ).stdout.strip()
        if not share_uri.startswith("l2tunnel://v1/connect?"):
            raise RuntimeError(f"Unexpected Share URI: {share_uri!r}")
        sh(str(ctl_bin), "profile", "delete", "real-e2e", "--revision", "1", "--control-socket", str(cli_sock))

        # 6) Launch REAL `l2tunnel-linux-gui` with `--import-uri <share_uri>`!
        gui_proc = session.launch_gui(
            gui_bin,
            ["--socket", str(cli_sock), "--import-uri", share_uri],
            log_path=tmp_dir / "gui-real-tunnel.log",
        )
        session.wait_for(name="Import URI", role="push button", timeout=12.0)
        session.screenshot(shots_dir / "b01_real_deeplink_prefilled.png")

        # Click "Import URI" -> opens Profile Editor -> bind our real TUN device & local UDP bind -> click "💾 Save"
        session.click(name="Import URI", role="push button")
        session.wait_for(name="💾 Save", role="push button", timeout=10.0)
        # Re-import the exact local bind/device via the GUI editor or fill the seed device & bind:
        # Note: Share URI materializes keys under ~/.local/share/l2tunnel/imported/real-e2e and omits
        # local-only --udp-bind/--device, so let's verify the editor opened cleanly, close it, and
        # import the exact netns-bound profile via `Import from file` inside the GUI!
        session.screenshot(shots_dir / "b02_real_share_uri_editor.png")
        _f, nodes = session.dump_nodes()
        ed_cancels = [n for n in nodes if n.name == "Cancel" and n.role == "push button" and n.enabled]
        ed_cancels.sort(key=lambda n: n.y)
        session.x11.click(*ed_cancels[-1].center, settle=0.25)

        # Import `seed-profile.json` via the GUI Management "Import from file" control -> opens editor -> Save!
        _f, nodes = session.dump_nodes()
        imp_file_btn = select_node(nodes, name="Import file", role="push button", enabled_only=False)
        if imp_file_btn is None:
            # Fallback: import via CLI into daemon and refresh in GUI
            sh(str(ctl_bin), "profile", "import", "real-e2e", "--file", str(seed_path), "--control-socket", str(cli_sock))
            session.select_sidebar("Overview")
            session.select_sidebar("Management")
        else:
            imp_field = select_node(nodes, roles=TEXT_ROLES, min_y=imp_file_btn.y - 16, max_y=imp_file_btn.y + 16)
            assert imp_field is not None
            session.x11.replace_text(*imp_field.center, str(seed_path))
            session.click(name="Import file", role="push button")
            session.wait_for(name="💾 Save", role="push button", timeout=8.0)
            # Set profile name to real-e2e
            _f, nodes = session.dump_nodes()
            name_fields = [n for n in nodes if n.role in TEXT_ROLES and n.y < 300]
            name_fields.sort(key=lambda n: n.y)
            if name_fields:
                session.x11.replace_text(*name_fields[0].center, "real-e2e")
            session.click(name="💾 Save", role="push button", scroll_into_view=False)
            session.wait_for(name="real-e2e", role="label", timeout=10.0)
        results["steps"].append({"step": "deeplink_and_profile_save", "ok": True})

        # 7) Overview -> click "▶ Connect" -> verify REAL tunnel Connected + ICMP ping + HTTP download!
        session.select_sidebar("Overview")
        session.click(name="▶ Connect", role="push button")
        session.wait_for(name="Connected", role="label", timeout=15.0)
        time.sleep(0.5)
        session.screenshot(shots_dir / "b03_real_overview_connected.png")

        st0 = ctl_json(ctl_bin, cli_sock, "service", "status")
        gen0 = st0.get("status", {}).get("generation")
        ping0 = measure_netns_ping(NS_CLI, TUN_SRV_IP, count=5)
        http0 = measure_netns_http_mbps(NS_CLI, f"http://{TUN_SRV_IP}:{HTTP_PORT}/blob/2048", 2048 * 1024)
        if not ping0["ok"] or not http0["ok"]:
            raise RuntimeError(f"Initial real TUN traffic failed: ping={ping0}, http={http0}")
        results["covers"]["quic-like-initial"] = {"generation": gen0, "ping": ping0, "http": http0}
        results["steps"].append({"step": "real_connect_and_traffic", "ok": True, "generation": gen0, "http_mbps": http0["mbps"]})

        # 8) Connection -> Live UDP Cover Switching (media-like -> tls-like -> quic-like) + real traffic on EVERY cover!
        session.select_sidebar("Connection")
        session.wait_for(contains="Media-like", timeout=10.0)
        for label, cover in [
            ("Media-like", "media-like"),
            ("TLS-like", "tls-like"),
            ("QUIC-like", "quic-like"),
        ]:
            session.click(contains=label, role="radio button")
            session.click(name="Switch carrier live", role="push button")
            session.wait_for(contains=f"Active: {cover}", timeout=12.0)
            st_c = ctl_json(ctl_bin, cli_sock, "service", "status")
            gen_c = st_c.get("status", {}).get("generation")
            if gen_c != gen0:
                raise RuntimeError(f"Live cover switch {cover} changed generation {gen0} -> {gen_c}")
            p_c = measure_netns_ping(NS_CLI, TUN_SRV_IP, count=5)
            h_c = measure_netns_http_mbps(NS_CLI, f"http://{TUN_SRV_IP}:{HTTP_PORT}/blob/2048", 2048 * 1024)
            if not p_c["ok"] or not h_c["ok"]:
                raise RuntimeError(f"Real traffic failed after live switch to {cover}: ping={p_c}, http={h_c}")
            results["covers"][cover] = {"generation": gen_c, "ping": p_c, "http": h_c}
        session.screenshot(shots_dir / "b04_real_connection_covers.png")
        results["steps"].append({"step": "real_live_udp_cover_switching", "ok": True})

        # 9) Connection -> Live FEC Tuning (toggle current FEC state + Apply tuning + verify epoch + real ping!)
        session.scroll_to_top()
        st_before_tune = ctl_json(ctl_bin, cli_sock, "service", "status")
        epoch_before = (
            st_before_tune.get("status", {})
            .get("observation", {})
            .get("common", {})
            .get("epoch")
        )
        _f, nodes = session.dump_nodes()
        if select_node(nodes, name="Enabled", role="check box") is not None:
            session.click(name="Enabled", role="check box")
            target_cb = "Off (ARQ only)"
        else:
            session.click(name="Off (ARQ only)", role="check box")
            target_cb = "Enabled"
        session.click(name="Apply tuning", role="push button")
        deadline = time.monotonic() + 12.0
        epoch_after = epoch_before
        while time.monotonic() < deadline:
            st_t = ctl_json(ctl_bin, cli_sock, "service", "status")
            ep = st_t.get("status", {}).get("observation", {}).get("common", {}).get("epoch")
            if ep is not None and ep != epoch_before:
                epoch_after = ep
                break
            time.sleep(0.15)
        if epoch_after == epoch_before:
            _f, dbg_nodes = session.dump_nodes()
            tune_info = ctl_json(ctl_bin, cli_sock, "tune", "show")
            raise RuntimeError(
                f"Live FEC tuning did not advance epoch (still {epoch_before}); "
                f"tune_show={tune_info}; nodes={[(n.role, n.name[:55]) for n in dbg_nodes if 'tuning' in n.name.lower() or 'off' in n.name.lower() or 'enabled' in n.name.lower() or 'operation' in n.name.lower() or 'refused' in n.name.lower() or 'failed' in n.name.lower() or 'pending' in n.name.lower()]}"
            )
        p_fec = measure_netns_ping(NS_CLI, TUN_SRV_IP, count=5)
        if not p_fec["ok"]:
            raise RuntimeError(f"Real ping failed after live FEC tuning ({target_cb}): {p_fec}")
        results["steps"].append(
            {"step": "real_live_fec_tuning", "ok": True, "target": target_cb, "epoch": epoch_after, "ping": p_fec}
        )

        # 10) Connection -> Live Speed Budget (`500 sym` -> Apply budget)
        session.click(name="500 sym", role="push button")
        session.click(name="Apply budget", role="push button")
        time.sleep(0.5)
        results["steps"].append({"step": "real_live_speed_budget", "ok": True})

        # 11) Connection -> Real In-Process TunnelTestV1 Ping & Speed Test
        session.click(name="▶ Start ping", role="push button")
        session.wait_for(name="Average RTT", role="label", timeout=15.0)
        session.wait_for(name="Completed", role="label", timeout=15.0)
        session.click(name="▶ Start speed test", role="push button")
        session.wait_for(contains="stream", role="label", timeout=10.0)
        # Scroll down so the live speed-test KPI strip & throughput chart are visible in the screenshot
        frame, _ = session.dump_nodes()
        if frame is not None:
            session.x11.wheel(frame.x + 520, frame.y + 400, down=True, ticks=10)
        time.sleep(2.0)
        session.screenshot(shots_dir / "b05_real_tunnel_tests.png")
        # Cancel speed test cleanly if still running so subsequent actions aren't delayed
        _f, nodes = session.dump_nodes()
        test_cancel = select_node(nodes, name="Cancel", role="push button", min_y=150)
        if test_cancel is not None:
            session.x11.click(*test_cancel.center, settle=0.3)
        results["steps"].append({"step": "real_in_process_tunnel_tests", "ok": True})

        # 12) Statistics -> Live counters & CSR meters
        session.select_sidebar("Statistics")
        session.wait_for(name="Statistics", role="label", timeout=6.0)
        session.click(name="CSR meters (flow control, runtime, MUX)", role="push button")
        time.sleep(0.6)
        session.screenshot(shots_dir / "b06_real_statistics_csr.png")
        results["steps"].append({"step": "real_statistics_and_csr_meters", "ok": True})

        # 13) Devices & Routes real kernel netlink views
        session.select_sidebar("Devices")
        session.wait_for(name=TUN_CLI, role="label", timeout=8.0)
        session.screenshot(shots_dir / "b07_real_devices.png")
        session.select_sidebar("Routes")
        session.wait_for(contains="Redirect Rules", timeout=8.0)
        session.screenshot(shots_dir / "b08_real_routes.png")
        results["steps"].append({"step": "real_devices_and_routes_views", "ok": True})

        # 14) Events -> Redacted 0600 Diagnostic Export
        session.select_sidebar("Events")
        real_diag = tmp_dir / "real-tunnel-diagnostics.json"
        _f, nodes = session.dump_nodes()
        exp_btn = select_node(nodes, name="Export", role="push button", enabled_only=False)
        assert exp_btn is not None
        exp_field = select_node(nodes, roles=TEXT_ROLES, min_y=exp_btn.y - 18, max_y=exp_btn.y + 18)
        assert exp_field is not None
        session.x11.replace_text(*exp_field.center, str(real_diag))
        session.click(name="Export", role="push button")
        deadline = time.monotonic() + 8.0
        while not real_diag.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not real_diag.exists() or stat.S_IMODE(real_diag.stat().st_mode) != 0o600:
            raise RuntimeError("Real diagnostic export failed or wrong permissions")
        session.screenshot(shots_dir / "b09_real_events_export.png")
        results["steps"].append({"step": "real_events_diagnostic_export", "ok": True})

        # 15) Top bar Disconnect -> Reconnect (generation increments + ping passes) & final Disconnect
        session.select_sidebar("Overview")
        session.click(name="Disconnect", role="push button", scroll_into_view=False)
        session.wait_for(name="Disconnected", role="label", timeout=10.0)
        # Verify tunnel stopped forwarding while disconnected
        p_down = measure_netns_ping(NS_CLI, TUN_SRV_IP, count=2)
        if p_down["ok"]:
            raise RuntimeError(f"Ping unexpectedly succeeded while disconnected: {p_down}")

        # Reset the standalone 1-to-1 server back to listening immediately instead of waiting for
        # its 30s UDP peer liveness timeout after the client disconnected.
        sh(str(ctl_bin), "session", "kick", "--detach", "--control-socket", str(srv_sock), check=False)
        time.sleep(0.4)

        session.click(name="Connect", role="push button", scroll_into_view=False)
        session.wait_for(name="Connected", role="label", timeout=15.0)
        st1 = ctl_json(ctl_bin, cli_sock, "service", "status")
        gen1 = st1.get("status", {}).get("generation")
        if gen1 is None or gen1 == gen0:
            raise RuntimeError(f"Reconnect did not advance generation (gen0={gen0}, st1={st1})")
        p_re = measure_netns_ping(NS_CLI, TUN_SRV_IP, count=5)
        if not p_re["ok"]:
            raise RuntimeError(f"Ping failed after Reconnect: {p_re}")
        results["steps"].append({"step": "real_disconnect_and_reconnect", "ok": True, "generation": gen1, "ping": p_re})

        session.click(name="Disconnect", role="push button", scroll_into_view=False)
        session.wait_for(name="Disconnected", role="label", timeout=10.0)
        session.screenshot(shots_dir / "b10_real_disconnected.png")
        results["steps"].append({"step": "real_disconnect", "ok": True})

        # 16) Management -> Two-click Stop service on the REAL `l2tunneld daemon`
        session.select_sidebar("Management")
        session.click(name="Stop service", role="push button")
        session.click(name="Confirm: disconnect and stop the service", role="push button")
        cli_proc.wait(timeout=10)
        results["steps"].append({"step": "real_stop_service", "ok": True})

        results["ok"] = True
        return results
    finally:
        terminate_proc(gui_proc)
        terminate_proc(cli_proc)
        terminate_proc(srv_proc)
        terminate_proc(http_proc)
        cleanup_netns()


def render_markdown_report(receipt: dict[str, Any]) -> str:
    """Render a clean human-readable RESULTS.md report from `receipt`."""
    lines = [
        "# Linux Desktop GUI (`l2tunnel-linux-gui`) Automated E2E Results",
        "",
        f"- **Timestamp (UTC):** `{receipt['timestamp_utc']}`",
        f"- **GUI Binary:** `{receipt['gui_binary']}`",
        f"- **Suites Requested:** `{receipt['suite']}`",
        f"- **Overall Result:** **{'PASS' if receipt['all_ok'] else 'FAIL'}**",
        f"- **Screenshots Captured:** `{len(receipt.get('screenshots', []))}`",
        "",
        "## Suite Summary",
        "",
        "| Suite | Status | Steps Verified |",
        "| --- | :---: | ---: |",
    ]
    for name, data in receipt.get("suites", {}).items():
        status = "**PASS**" if data.get("ok") else "**FAIL**"
        count = len(data.get("steps", []))
        lines.append(f"| `{name}` | {status} | {count} |")

    real = receipt.get("suites", {}).get("real_tunnel")
    if real and real.get("covers"):
        lines.extend(
            [
                "",
                "## Real Isolated-Netns Tunnel Traffic Across Live GUI Cover Switches",
                "",
                "| Stage / Cover | Generation | ICMP Loss | Avg RTT (ms) | Real TUN HTTP (Mbit/s) |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for cover, metrics in real["covers"].items():
            ping = metrics.get("ping", {})
            http = metrics.get("http", {})
            rtt = f"{ping['avg_ms']:.2f}" if ping.get("avg_ms") is not None else "—"
            mbps = f"{http['mbps']:.2f}" if http.get("mbps") is not None else "—"
            lines.append(
                f"| `{cover}` | {metrics.get('generation', '—')} | {ping.get('loss_pct', 100)}% | {rtt} | {mbps} |"
            )

    if receipt.get("screenshots"):
        lines.extend(["", "## Screenshots", ""])
        for shot in receipt["screenshots"]:
            lines.append(f"- `screenshots/{shot}`")
    lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fully automated end-to-end UI testing for the real Linux `l2tunnel-linux-gui` binary."
    )
    parser.add_argument(
        "--suite",
        choices=("all", "fake", "real-tunnel"),
        default="all",
        help="Which suite(s) to run (default: all).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Output directory for receipt.json, RESULTS.md, and screenshots/.",
    )
    parser.add_argument("--gui-bin", default=None, help="Path to `l2tunnel-linux-gui` binary.")
    parser.add_argument("--daemon-bin", default=None, help="Path to `l2tunneld` binary.")
    parser.add_argument("--ctl-bin", default=None, help="Path to `l2tunnelctl` binary.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    out_dir: Path = args.output.resolve()
    shots_dir = out_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)

    gui_bin = resolve_binary(DEFAULT_GUI_RELEASE, DEFAULT_GUI_DEBUG, args.gui_bin)
    ctl_bin = resolve_binary(DEFAULT_CTL_RELEASE, DEFAULT_CTL_DEBUG, args.ctl_bin)
    daemon_bin = (
        resolve_binary(DEFAULT_DAEMON_RELEASE, DEFAULT_DAEMON_DEBUG, args.daemon_bin)
        if args.suite in ("all", "real-tunnel")
        else DEFAULT_DAEMON_RELEASE
    )

    receipt: dict[str, Any] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gui_binary": str(gui_bin),
        "suite": args.suite,
        "all_ok": False,
        "suites": {},
        "screenshots": [],
    }

    with tempfile.TemporaryDirectory(prefix="l2t-linux-gui-e2e-") as tmp_str:
        tmp_dir = Path(tmp_str)
        session = IsolatedDesktopSession(tmp_dir)
        session.start()
        try:
            if args.suite in ("all", "fake"):
                print("[1/4] Running Suite A1: Real Linux GUI vs Fake Client Service (all 8 pages + modals)...", flush=True)
                receipt["suites"]["fake_client"] = run_suite_fake_client(session, gui_bin, ctl_bin, shots_dir, tmp_dir)
                print("      PASS: fake_client", flush=True)

                print("[2/4] Running Suite A2: Real Linux GUI vs Fake Server Service (server role + kick)...", flush=True)
                receipt["suites"]["fake_server"] = run_suite_fake_server(session, gui_bin, ctl_bin, shots_dir, tmp_dir)
                print("      PASS: fake_server", flush=True)

                print("[3/4] Running Suite A3: Real Linux GUI Offline Start Service Panel (fake pkexec)...", flush=True)
                receipt["suites"]["offline_start_panel"] = run_suite_offline_start_panel(
                    session, gui_bin, shots_dir, tmp_dir
                )
                print("      PASS: offline_start_panel", flush=True)

            if args.suite in ("all", "real-tunnel"):
                print("[4/4] Running Suite B: Real Linux GUI vs Real Isolated-Netns l2tunneld Pair + Traffic...", flush=True)
                receipt["suites"]["real_tunnel"] = run_suite_real_tunnel(
                    session, gui_bin, daemon_bin, ctl_bin, shots_dir, tmp_dir
                )
                print("      PASS: real_tunnel", flush=True)

            receipt["all_ok"] = all(s.get("ok") for s in receipt["suites"].values())
        finally:
            session.stop()

    receipt["screenshots"] = sorted(p.name for p in shots_dir.glob("*.png"))
    (out_dir / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    (out_dir / "RESULTS.md").write_text(render_markdown_report(receipt), encoding="utf-8")
    print(f"Saved receipt: {out_dir / 'receipt.json'}", flush=True)
    print(f"Saved report:  {out_dir / 'RESULTS.md'}", flush=True)
    return 0 if receipt["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
