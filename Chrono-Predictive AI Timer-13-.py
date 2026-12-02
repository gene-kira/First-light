# === AUTO-ELEVATION CHECK ===
import ctypes
import os
import sys

def ensure_admin():
    try:
        # If not running as admin, relaunch with elevation
        if not ctypes.windll.shell32.IsUserAnAdmin():
            script = os.path.abspath(sys.argv[0])
            params = " ".join([f'"{arg}"' for arg in sys.argv[1:]])
            ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                sys.executable,
                f'"{script}" {params}',
                None,
                1
            )
            sys.exit()
    except Exception as e:
        print(f"[Codex Sentinel] Elevation failed: {e}")
        sys.exit()

if sys.platform != "win32":
    raise RuntimeError("This program requires Windows (ntdll.dll / kernel32.dll / user32.dll).")

ensure_admin()

# Configure TensorFlow / oneDNN log verbosity BEFORE importing tensorflow
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
os.environ.setdefault("TF_ENABLE_ONEDNN_OPTS", "0")

import argparse
import cmath
import concurrent.futures
from ctypes import wintypes
from datetime import datetime
import json
import math
from pathlib import Path
import socket
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    import numpy as np
except ImportError:
    np = None

try:
    from skopt import gp_minimize
    from skopt.space import Real
    HAS_SKOPT = True
except ImportError:
    gp_minimize = None
    Real = None
    HAS_SKOPT = False

try:
    import tensorflow as tf
    from tensorflow.keras import Sequential
    from tensorflow.keras.layers import Dense, Input
    from tensorflow.keras.optimizers import Adam
    HAS_TF = True
except ImportError:
    tf = None
    HAS_TF = False

ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
try:
    winmm = ctypes.WinDLL("winmm", use_last_error=True)
except Exception:
    winmm = None
try:
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
except Exception:
    iphlpapi = None

STATUS_SUCCESS = 0
c_int_type = getattr(ctypes, "c_int", getattr(wintypes, "INT", ctypes.c_long))

# Process & Power Throttling Constants (Win11 24H2+ compatibility)
PROCESS_SET_INFORMATION = 0x0200
PROCESS_SET_QUOTA = 0x0100
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ProcessPowerThrottling = 4
PROCESS_POWER_THROTTLING_CURRENT_VERSION = 1
PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION = 0x4

ntdll.NtQueryTimerResolution.argtypes = [
    ctypes.POINTER(wintypes.ULONG),
    ctypes.POINTER(wintypes.ULONG),
    ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtQueryTimerResolution.restype = wintypes.LONG

ntdll.NtSetTimerResolution.argtypes = [
    wintypes.ULONG,
    wintypes.BOOLEAN,
    ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtSetTimerResolution.restype = wintypes.LONG

if winmm is not None:
    try:
        winmm.timeBeginPeriod.argtypes = [wintypes.UINT]
        winmm.timeBeginPeriod.restype = wintypes.UINT
        winmm.timeEndPeriod.argtypes = [wintypes.UINT]
        winmm.timeEndPeriod.restype = wintypes.UINT
    except Exception:
        winmm = None


class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", wintypes.DWORD),
        ("Status", wintypes.DWORD),
        ("RoundTripTime", wintypes.DWORD),
        ("DataSize", wintypes.USHORT),
        ("Reserved", wintypes.USHORT),
        ("DataPointer", ctypes.c_void_p),
        ("Options", IP_OPTION_INFORMATION),
    ]


if iphlpapi is not None:
    try:
        iphlpapi.IcmpCreateFile.argtypes = []
        iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE

        iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
        iphlpapi.IcmpCloseHandle.restype = wintypes.BOOL

        iphlpapi.IcmpSendEcho.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.WORD,
            ctypes.POINTER(IP_OPTION_INFORMATION),
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        iphlpapi.IcmpSendEcho.restype = wintypes.DWORD
    except Exception:
        iphlpapi = None

kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = wintypes.HANDLE

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.SetPriorityClass.restype = wintypes.BOOL

kernel32.GetTickCount.argtypes = []
kernel32.GetTickCount.restype = wintypes.DWORD

_QueryFullProcessImageNameW = getattr(kernel32, "QueryFullProcessImageNameW", None)
if _QueryFullProcessImageNameW is not None:
    _QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _QueryFullProcessImageNameW.restype = wintypes.BOOL


class FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", wintypes.BYTE),
        ("BatteryFlag", wintypes.BYTE),
        ("BatteryLifePercent", wintypes.BYTE),
        ("SystemStatusFlag", wintypes.BYTE),
        ("BatteryLifeTime", wintypes.DWORD),
        ("BatteryFullLifeTime", wintypes.DWORD),
    ]


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


class PROCESS_POWER_THROTTLING_STATE(ctypes.Structure):
    _fields_ = [
        ("Version", wintypes.ULONG),
        ("ControlMask", wintypes.ULONG),
        ("StateMask", wintypes.ULONG),
    ]


kernel32.GetSystemTimes.argtypes = [
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
    ctypes.POINTER(FILETIME),
]
kernel32.GetSystemTimes.restype = wintypes.BOOL

kernel32.GetSystemPowerStatus.argtypes = [ctypes.POINTER(SYSTEM_POWER_STATUS)]
kernel32.GetSystemPowerStatus.restype = wintypes.BOOL

kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL

user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = wintypes.HWND

user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, c_int_type]
user32.GetWindowTextW.restype = c_int_type

user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, wintypes.LPDWORD]
user32.GetWindowThreadProcessId.restype = wintypes.DWORD

user32.GetLastInputInfo.argtypes = [ctypes.POINTER(LASTINPUTINFO)]
user32.GetLastInputInfo.restype = wintypes.BOOL

_SetProcessInformation = getattr(kernel32, "SetProcessInformation", None)
if _SetProcessInformation is not None:
    _SetProcessInformation.argtypes = [
        wintypes.HANDLE,
        c_int_type,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _SetProcessInformation.restype = wintypes.BOOL

PRIORITY_LEVELS = [
    ("Idle", 0x00000040),
    ("Below Normal", 0x00004000),
    ("Normal", 0x00000020),
    ("Above Normal", 0x00008000),
    ("High", 0x00000080),
]

PRIORITY_NAME_TO_IDX = {name: i for i, (name, _) in enumerate(PRIORITY_LEVELS)}

STRATEGY_PROFILES = [
    "AI + Chrono-Resonance",
    "Gaming / Real-Time",
    "Audio / DSP",
    "AI / Compute",
    "Battery Saver",
]

HARMONIC_GRID_MS = (0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 15.625)
ALL_WEIGHT_KEYS = (
    "w_jitter",
    "w_trend",
    "w_burst",
    "w_resonance",
    "w_causal",
    "w_thermo",
    "w_echo",
)

FACTORY_DEFAULT_MS = 15.625
FACTORY_DEFAULT_PRIORITY_IDX = 2
BASE_DIR = Path(__file__).resolve().parent
SESSION_STATE_FILE = BASE_DIR / "timer_policy_session.json"
REBOOT_MEMORY_FILE = BASE_DIR / "timer_policy_memory.json"
TELEMETRY_EXPORT_FILE = BASE_DIR / "timer_policy_telemetry.json"


def ns100_to_ms(val_100ns: int) -> float:
    return val_100ns / 10_000.0


def ms_to_ns100(val_ms: float) -> int:
    return int(round(val_ms * 10_000.0))


def clamp(val: float, low: float, high: float) -> float:
    return max(low, min(high, val))


def _filetime_to_int(ft: FILETIME) -> int:
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def is_admin_user() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_hwnd_process_exe(hwnd: int) -> str:
    """Resolve the executable filename (e.g. 'Valorant-Win64-Shipping.exe') for a window HWND."""
    if not hwnd or _QueryFullProcessImageNameW is None:
        return ""
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
    if not pid.value or pid.value == os.getpid():
        return ""
    h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    if not h_proc:
        return ""
    try:
        buf_len = wintypes.DWORD(512)
        buf = ctypes.create_unicode_buffer(512)
        if _QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(buf_len)):
            return os.path.basename(buf.value)
        return ""
    finally:
        kernel32.CloseHandle(h_proc)


def set_win11_ignore_timer_throttling(disable_throttling: bool) -> bool:
    """
    Explicitly opt out of Windows 11 timer-resolution throttling when minimized/occluded
    by setting ControlMask=PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION and StateMask=0.
    """
    if _SetProcessInformation is None:
        return False
    state = PROCESS_POWER_THROTTLING_STATE(
        Version=PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask=PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION if disable_throttling else 0,
        StateMask=0,
    )
    ok = _SetProcessInformation(
        kernel32.GetCurrentProcess(),
        ProcessPowerThrottling,
        ctypes.byref(state),
        ctypes.sizeof(state),
    )
    return bool(ok)


def bind_foreground_process_priority(hwnd: int, priority_idx: int) -> bool:
    """Bind a priority class to the process owning the foreground HWND."""
    if not hwnd:
        return False
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(wintypes.HWND(hwnd), ctypes.byref(pid))
    if not pid.value or pid.value == os.getpid():
        return False
    priority_idx = int(clamp(float(priority_idx), 0.0, float(len(PRIORITY_LEVELS) - 1)))
    _, prio_flag = PRIORITY_LEVELS[priority_idx]
    h_proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_SET_INFORMATION, False, pid.value)
    if not h_proc:
        h_proc = kernel32.OpenProcess(PROCESS_SET_INFORMATION, False, pid.value)
    if not h_proc:
        return False
    try:
        return bool(kernel32.SetPriorityClass(h_proc, prio_flag))
    finally:
        kernel32.CloseHandle(h_proc)


class NetworkSignalMonitor:
    """Monitors round-trip ping latency, jitter, packet loss, and connection quality."""

    def __init__(self, host: str = "1.1.1.1"):
        self.host = host or "1.1.1.1"
        self.last_ping_ms = 0.0
        self.last_jitter_ms = 0.0
        self.last_loss_pct = 0.0
        self.signal_quality = "READY"
        self._prev_ping_ms = None
        self._recent_pings = []

    def _icmp_probe_once(self, target_ip_u32: int, timeout_ms: int = 450):
        if iphlpapi is None:
            return None
        h_icmp = iphlpapi.IcmpCreateFile()
        if not h_icmp or h_icmp == wintypes.HANDLE(-1).value:
            return None
        try:
            payload = b"TAC-GAME-PING-01"
            reply_buf_size = ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 16
            reply_buf = ctypes.create_string_buffer(reply_buf_size)
            count = iphlpapi.IcmpSendEcho(
                h_icmp,
                wintypes.DWORD(target_ip_u32),
                payload,
                wintypes.WORD(len(payload)),
                None,
                reply_buf,
                wintypes.DWORD(reply_buf_size),
                wintypes.DWORD(timeout_ms),
            )
            if count and count > 0:
                reply = ctypes.cast(reply_buf, ctypes.POINTER(ICMP_ECHO_REPLY)).contents
                if reply.Status == 0:
                    return float(reply.RoundTripTime)
            return None
        finally:
            iphlpapi.IcmpCloseHandle(h_icmp)

    def _tcp_probe_once(self, host: str, port: int = 443, timeout_s: float = 0.45):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                return (time.perf_counter() - t0) * 1000.0
        except Exception:
            return None

    def sample(self, host: str | None = None, burst_count: int = 3) -> dict:
        target = (host or self.host or "1.1.1.1").strip()
        self.host = target
        resolved_ip = None
        ip_u32 = None
        try:
            resolved_ip = socket.gethostbyname(target)
            packed = socket.inet_aton(resolved_ip)
            ip_u32 = int.from_bytes(packed, byteorder="little")
        except Exception:
            resolved_ip = target

        rtts = []
        drops = 0
        for _ in range(max(1, burst_count)):
            rtt = self._icmp_probe_once(ip_u32, timeout_ms=450) if ip_u32 is not None else None
            if rtt is None:
                rtt = self._tcp_probe_once(resolved_ip or target, port=443, timeout_s=0.45)
            if rtt is not None:
                rtts.append(float(rtt))
            else:
                drops += 1

        loss_pct = (drops / max(1, burst_count)) * 100.0
        if rtts:
            avg_rtt = sum(rtts) / len(rtts)
            spread_jit = (max(rtts) - min(rtts)) if len(rtts) > 1 else 0.0
            step_jit = abs(avg_rtt - self._prev_ping_ms) if self._prev_ping_ms is not None else 0.0
            net_jit = max(spread_jit, step_jit)
            self._prev_ping_ms = avg_rtt
            self._recent_pings.append(avg_rtt)
            if len(self._recent_pings) > 30:
                self._recent_pings = self._recent_pings[-30:]
        else:
            avg_rtt = 999.0
            net_jit = max(self.last_jitter_ms, 25.0)

        self.last_ping_ms = round(avg_rtt, 1)
        self.last_jitter_ms = round(net_jit, 1)
        self.last_loss_pct = round(loss_pct, 1)

        if loss_pct >= 50.0 or avg_rtt >= 180.0:
            self.signal_quality = "DEGRADED"
        elif avg_rtt <= 35.0 and net_jit <= 8.0 and loss_pct == 0.0:
            self.signal_quality = "OPTIMAL"
        elif avg_rtt <= 75.0 and net_jit <= 18.0:
            self.signal_quality = "GOOD"
        else:
            self.signal_quality = "CHOPPY"

        return {
            "host": target,
            "ping_ms": self.last_ping_ms,
            "jitter_ms": self.last_jitter_ms,
            "loss_pct": self.last_loss_pct,
            "quality": self.signal_quality,
        }


class DnsAutoSelector:
    """
    Performs a fast pre-game DNS scan across candidate resolvers, locks in the lowest-latency
    DNS server for the game session without mid-match thrashing, and restores DHCP on release.
    """

    CANDIDATES = (
        ("1.1.1.1", "1.0.0.1"),       # Cloudflare
        ("8.8.8.8", "8.8.4.4"),       # Google
        ("9.9.9.9", "149.112.112.112"),  # Quad9
        ("208.67.222.222", "208.67.220.220"),  # OpenDNS
    )

    def __init__(self, monitor: NetworkSignalMonitor):
        self.monitor = monitor
        self.locked_dns = None
        self.locked_secondary = None
        self.last_scan_ping_ms = 0.0
        self._applied_adapters = []

    @staticmethod
    def _active_adapters() -> list:
        try:
            out = subprocess.check_output(
                ["netsh", "interface", "show", "interface"],
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            names = []
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "Enabled" and parts[1] == "Connected":
                    iface = " ".join(parts[3:]).strip()
                    if iface and "loopback" not in iface.lower():
                        names.append(iface)
            return names
        except Exception:
            return []

    def quick_scan_best(self) -> tuple:
        best_pair = self.CANDIDATES[0]
        best_score = float("inf")
        best_ping = 999.0

        for primary, secondary in self.CANDIDATES:
            res = self.monitor.sample(host=primary, burst_count=2)
            ping = float(res.get("ping_ms", 999.0))
            jit = float(res.get("jitter_ms", 0.0))
            loss = float(res.get("loss_pct", 0.0))
            score = ping + (jit * 1.5) + (loss * 12.0)
            if score < best_score:
                best_score = score
                best_pair = (primary, secondary)
                best_ping = ping

        return best_pair[0], best_pair[1], round(best_ping, 1)

    def lock_best_for_game(self) -> tuple:
        primary_ip, secondary_ip, best_ping = self.quick_scan_best()
        self.locked_dns = primary_ip
        self.locked_secondary = secondary_ip
        self.last_scan_ping_ms = best_ping
        self.monitor.host = primary_ip
        self._applied_adapters.clear()

        if is_admin_user():
            for iface in self._active_adapters():
                try:
                    r1 = subprocess.run(
                        [
                            "netsh", "interface", "ipv4", "set", "dnsservers",
                            f"name={iface}", "source=static", f"address={primary_ip}", "validate=no",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=4,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    subprocess.run(
                        [
                            "netsh", "interface", "ipv4", "add", "dnsservers",
                            f"name={iface}", f"address={secondary_ip}", "index=2", "validate=no",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=4,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                    if r1.returncode == 0:
                        self._applied_adapters.append(iface)
                except Exception:
                    pass
            try:
                subprocess.run(
                    ["ipconfig", "/flushdns"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except Exception:
                pass

        return primary_ip, best_ping, list(self._applied_adapters)

    def release_to_dhcp(self):
        if is_admin_user() and self._applied_adapters:
            for iface in self._applied_adapters:
                try:
                    subprocess.run(
                        [
                            "netsh", "interface", "ipv4", "set", "dnsservers",
                            f"name={iface}", "source=dhcp",
                        ],
                        capture_output=True,
                        text=True,
                        timeout=4,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                except Exception:
                    pass
            try:
                subprocess.run(
                    ["ipconfig", "/flushdns"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except Exception:
                pass
        self._applied_adapters.clear()
        self.locked_dns = None
        self.locked_secondary = None


class GameNetBooster:
    """Applies and reverts safe Windows network, MMCSS & QoS boosts during online gaming."""

    def __init__(self):
        self.active = False
        self.last_status = "Standby"
        self.locked_dns_ip = ""
        self._applied_qos_apps = set()

    @staticmethod
    def _run_powershell(cmd: str, timeout_s: int = 6) -> tuple:
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return proc.returncode == 0, (proc.stdout or proc.stderr or "").strip()
        except Exception as exc:
            return False, str(exc)

    def engage(self, game_title: str = "", game_exe: str = "", locked_dns: str = "") -> str:
        notes = []
        set_win11_ignore_timer_throttling(True)
        notes.append("Win11-TimerGuard")

        if locked_dns:
            self.locked_dns_ip = locked_dns
            notes.append(f"DNS:{locked_dns}")

        if is_admin_user():
            tcp_cmd = (
                "netsh interface tcp set global autotuninglevel=normal >$null; "
                "netsh interface tcp set global timestamps=disabled >$null; "
                "netsh interface tcp set global ecncapability=disabled >$null; "
                "netsh interface tcp set global rss=enabled >$null"
            )
            ok_tcp, _ = self._run_powershell(tcp_cmd)
            if ok_tcp:
                notes.append("TCP-LowLat")

            reg_cmd = (
                "$p='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile'; "
                "if (Test-Path $p) { "
                "Set-ItemProperty -Path $p -Name 'NetworkThrottlingIndex' -Value 0xffffffff -Type DWord -ErrorAction SilentlyContinue; "
                "Set-ItemProperty -Path $p -Name 'SystemResponsiveness' -Value 0 -Type DWord -ErrorAction SilentlyContinue "
                "}; "
                "$g=Join-Path $p 'Tasks\\Games'; "
                "if (Test-Path $g) { "
                "Set-ItemProperty -Path $g -Name 'GPU Priority' -Value 8 -Type DWord -ErrorAction SilentlyContinue; "
                "Set-ItemProperty -Path $g -Name 'Priority' -Value 6 -Type DWord -ErrorAction SilentlyContinue; "
                "Set-ItemProperty -Path $g -Name 'Scheduling Category' -Value 'High' -Type String -ErrorAction SilentlyContinue "
                "}"
            )
            ok_reg, _ = self._run_powershell(reg_cmd)
            if ok_reg:
                notes.append("MMCSS-Games")

            clean_exe = (game_exe or "").strip()
            if not clean_exe and game_title:
                for token in game_title.replace("-", " ").replace(":", " ").split():
                    if token.lower().endswith(".exe") and len(token) <= 48:
                        clean_exe = token
                        break
            if clean_exe and clean_exe.lower() not in ("explorer.exe", "python.exe", "pythonw.exe") and clean_exe not in self._applied_qos_apps:
                policy_name = f"TAC_Boost_{clean_exe[:24]}"
                qos_cmd = (
                    f"Remove-NetQosPolicy -Name '{policy_name}' -Confirm:$false -ErrorAction SilentlyContinue; "
                    f"New-NetQosPolicy -Name '{policy_name}' -AppPathNameMatchCondition '{clean_exe}' "
                    f"-DSCPAction 46 -NetworkProfile All -ErrorAction SilentlyContinue | Out-Null"
                )
                ok_qos, _ = self._run_powershell(qos_cmd)
                if ok_qos:
                    self._applied_qos_apps.add(clean_exe)
                    notes.append(f"DSCP46({clean_exe})")
        else:
            notes.append("UserMode")

        self.active = True
        self.last_status = " + ".join(notes) if notes else "Active"
        return self.last_status

    def disengage(self) -> str:
        notes = []
        if is_admin_user():
            self._run_powershell(
                "netsh interface tcp set global timestamps=default >$null; "
                "netsh interface tcp set global ecncapability=default >$null"
            )
            self._run_powershell(
                "$p='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile'; "
                "if (Test-Path $p) { "
                "Set-ItemProperty -Path $p -Name 'NetworkThrottlingIndex' -Value 10 -Type DWord -ErrorAction SilentlyContinue; "
                "Set-ItemProperty -Path $p -Name 'SystemResponsiveness' -Value 20 -Type DWord -ErrorAction SilentlyContinue "
                "}"
            )
            for exe_name in list(self._applied_qos_apps):
                self._run_powershell(
                    f"Remove-NetQosPolicy -Name 'TAC_Boost_{exe_name[:24]}' -Confirm:$false -ErrorAction SilentlyContinue"
                )
            self._applied_qos_apps.clear()
            notes.append("NetRestored")
        self.active = False
        self.locked_dns_ip = ""
        self.last_status = "Standby (" + (", ".join(notes) if notes else "Timer Released") + ")"
        return self.last_status


class WorkloadDetector:
    """Automatically infers the best workload profile & detects active gameplay from telemetry & window/exe."""

    GAME_TOKENS = (
        "game", "steam", "epic", "valorant", "fortnite", "minecraft", "cs2", "cs:go",
        "overwatch", "apex", "cod", "warzone", "roblox", "unity", "unreal", "retroarch",
        "dota", "league of legends", "lol", "pubg", "destiny", "helldivers", "halo",
        "rocket league", "battlefield", "elden ring", "cyberpunk", "starfield", "escapefromtarkov",
        "tarkov", "rainbow six", "r6", "genshin", "honkai", "marvel rivals", "deadlock",
    )
    LAUNCHER_ONLY_EXES = (
        "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "riotclientservices.exe",
        "riotclientux.exe", "battle.net.exe", "upc.exe", "eadestination.exe", "galaxyclient.exe",
    )
    AUDIO_TOKENS = (
        "ableton", "fl studio", "cubase", "reaper", "pro tools", "logic",
        "audacity", "daw", "asio", "mixer", "studio one", "obs", "spotify",
    )
    COMPUTE_TOKENS = (
        "python", "jupyter", "colab", "pytorch", "tensorflow", "blender",
        "docker", "wsl", "compiler", "gcc", "clang", "cargo", "rustc", "render",
    )

    @classmethod
    def is_game_playing(cls, fg_title: str, fg_exe: str, cpu_pct: float, ping_ms: float) -> bool:
        title_low = (fg_title or "").lower()
        exe_low = (fg_exe or "").lower()

        if exe_low in cls.LAUNCHER_ONLY_EXES:
            return False

        combined = f"{title_low} {exe_low}"
        has_game_tok = any(tok in combined for tok in cls.GAME_TOKENS)
        if has_game_tok:
            return True

        # Heuristic for fullscreen/active 3D or multiplayer game executables not in token list
        if exe_low.endswith(".exe") and any(tag in exe_low for tag in ("shipping", "win64", "dx11", "dx12", "vulkan", "client")):
            if cpu_pct >= 18.0:
                return True

        has_active_net = 0.0 < ping_ms < 900.0
        if has_active_net and cpu_pct >= 42.0 and any(
            w in title_low for w in ("online", "match", "lobby", "ranked", "multiplayer", "server")
        ):
            return True

        return False

    @classmethod
    def detect(
        cls,
        cpu_pct: float,
        cpu_delta: float,
        fg_title: str,
        fg_exe: str,
        on_ac: bool,
        battery_pct: int,
        mem_load_pct: float,
        excess_jitter_ms: float,
        ping_ms: float = 0.0,
    ) -> tuple:
        title_low = (fg_title or "").lower()
        exe_low = (fg_exe or "").lower()
        combined = f"{title_low} {exe_low}"

        if any(tok in combined for tok in cls.AUDIO_TOKENS):
            return "Audio / DSP", f"Audio/media '{fg_title[:22]}'"

        if cls.is_game_playing(fg_title, fg_exe, cpu_pct, ping_ms) or (
            cpu_pct >= 65.0 and (excess_jitter_ms >= 0.6 or ping_ms >= 45.0)
        ):
            return "Gaming / Real-Time", f"Game/RT load (CPU {cpu_pct:.1f}%, ping {ping_ms:.0f}ms)"

        if any(tok in combined for tok in cls.COMPUTE_TOKENS) or (
            cpu_pct >= 50.0 and mem_load_pct >= 70.0
        ):
            return "AI / Compute", f"Compute/RAM load (CPU {cpu_pct:.1f}%, RAM {mem_load_pct:.0f}%)"

        if (not on_ac and battery_pct <= 40 and cpu_pct < 35.0) or (
            not on_ac and cpu_pct < 20.0 and abs(cpu_delta) < 10.0
        ):
            return "Battery Saver", f"Battery ({battery_pct}%), light CPU ({cpu_pct:.1f}%)"

        return "AI + Chrono-Resonance", f"Adaptive cadence (CPU {cpu_pct:.1f}%)"


class WindowsActivityMonitor:
    """Samples CPU %, DPC/interrupt ratio, input idle ms, foreground window/exe, AC/Battery, and RAM."""

    def __init__(self):
        self._prev_idle = None
        self._prev_kernel = None
        self._prev_user = None
        self._last_hwnd = None
        self._last_title = ""
        self._last_input_tick = None
        self.last_cpu_pct = 0.0
        self.last_cpu_delta = 0.0
        self.last_kernel_ratio = 0.0
        self.last_input_idle_ms = 9999
        self.last_input_burst = False
        self.last_fg_changed = False
        self.last_fg_title = ""
        self.last_fg_exe = ""
        self.last_hwnd_int = 0
        self.on_ac_power = True
        self.battery_pct = 100
        self.mem_load_pct = 0.0

    def reset(self):
        self._prev_idle = None
        self._prev_kernel = None
        self._prev_user = None
        self._last_hwnd = None
        self._last_title = ""
        self._last_input_tick = None
        self.last_cpu_pct = 0.0
        self.last_cpu_delta = 0.0
        self.last_kernel_ratio = 0.0
        self.last_fg_changed = False
        self.last_input_burst = False

    def sample(self) -> dict:
        idle_ft = FILETIME()
        kernel_ft = FILETIME()
        user_ft = FILETIME()

        cpu_pct = self.last_cpu_pct
        kernel_ratio = self.last_kernel_ratio
        if kernel32.GetSystemTimes(
            ctypes.byref(idle_ft), ctypes.byref(kernel_ft), ctypes.byref(user_ft)
        ):
            idle = _filetime_to_int(idle_ft)
            kernel = _filetime_to_int(kernel_ft)
            user = _filetime_to_int(user_ft)
            if self._prev_idle is not None:
                d_idle = max(0, idle - self._prev_idle)
                d_kernel = max(0, kernel - self._prev_kernel)
                d_user = max(0, user - self._prev_user)
                total = d_kernel + d_user
                if total > 0:
                    busy = max(0, total - d_idle)
                    cpu_pct = clamp((busy / total) * 100.0, 0.0, 100.0)
                    active_kernel = max(0, d_kernel - d_idle)
                    kernel_ratio = clamp(active_kernel / max(1, busy), 0.0, 1.0)
            self._prev_idle = idle
            self._prev_kernel = kernel
            self._prev_user = user

        self.last_cpu_delta = cpu_pct - self.last_cpu_pct
        self.last_cpu_pct = cpu_pct
        self.last_kernel_ratio = kernel_ratio

        hwnd = user32.GetForegroundWindow()
        self.last_hwnd_int = int(hwnd or 0)
        buf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, buf, 256)
        title = buf.value.strip() or f"HWND_{hwnd}"
        fg_exe = get_hwnd_process_exe(self.last_hwnd_int)

        fg_changed = False
        if self._last_hwnd is not None:
            if hwnd != self._last_hwnd or title != self._last_title:
                fg_changed = True
        self._last_hwnd = hwnd
        self._last_title = title
        self.last_fg_changed = fg_changed
        self.last_fg_title = title
        self.last_fg_exe = fg_exe

        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        input_burst = False
        idle_ms = self.last_input_idle_ms
        if user32.GetLastInputInfo(ctypes.byref(lii)):
            now_tick = int(kernel32.GetTickCount()) & 0xFFFFFFFF
            last_tick = int(lii.dwTime) & 0xFFFFFFFF
            idle_ms = (now_tick - last_tick) & 0xFFFFFFFF
            if idle_ms > 0x7FFFFFFF:
                idle_ms = 0
            if self._last_input_tick is not None and last_tick != self._last_input_tick and idle_ms < 1200:
                input_burst = True
            self._last_input_tick = last_tick
        self.last_input_idle_ms = int(idle_ms)
        self.last_input_burst = input_burst

        pwr = SYSTEM_POWER_STATUS()
        if kernel32.GetSystemPowerStatus(ctypes.byref(pwr)):
            self.on_ac_power = bool(pwr.ACLineStatus == 1)
            if pwr.BatteryLifePercent <= 100:
                self.battery_pct = int(pwr.BatteryLifePercent)

        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            self.mem_load_pct = float(mem.dwMemoryLoad)

        return {
            "cpu_pct": round(cpu_pct, 1),
            "cpu_delta": round(self.last_cpu_delta, 1),
            "kernel_ratio": round(kernel_ratio, 3),
            "input_idle_ms": self.last_input_idle_ms,
            "input_burst": input_burst,
            "fg_changed": fg_changed,
            "fg_title": title[:48],
            "fg_exe": fg_exe[:48],
            "hwnd": self.last_hwnd_int,
            "on_ac": self.on_ac_power,
            "battery_pct": self.battery_pct,
            "mem_load_pct": round(self.mem_load_pct, 1),
        }


def _single_sleep_probe_ms(probe_s: float = 0.0015) -> float:
    t0 = time.perf_counter()
    time.sleep(probe_s)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return max(0.0, elapsed_ms - (probe_s * 1000.0))


def parallel_jitter_sample(workers: int = 3, probe_s: float = 0.0015) -> float:
    samples = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(_single_sleep_probe_ms, probe_s) for _ in range(max(1, workers))]
        for fut in concurrent.futures.as_completed(futures):
            samples.append(fut.result())
    samples.sort()
    return samples[len(samples) // 2]


class JitterKalmanFilter:
    """1D constant-velocity Kalman filter tracking jitter level and jitter velocity."""

    def __init__(self, q_pos: float = 0.02, q_vel: float = 0.04, r_meas: float = 0.12):
        self.x_pos = None
        self.x_vel = 0.0
        self.p00 = 1.0
        self.p01 = 0.0
        self.p10 = 0.0
        self.p11 = 1.0
        self.q_pos = q_pos
        self.q_vel = q_vel
        self.r_meas = r_meas

    def reset(self):
        self.x_pos = None
        self.x_vel = 0.0
        self.p00 = 1.0
        self.p01 = 0.0
        self.p10 = 0.0
        self.p11 = 1.0

    def update(self, z_ms: float) -> tuple:
        if self.x_pos is None:
            self.x_pos = float(z_ms)
            self.x_vel = 0.0
            return self.x_pos, self.x_vel

        pred_pos = self.x_pos + self.x_vel
        pred_vel = self.x_vel

        p00 = self.p00 + self.p10 + self.p01 + self.p11 + self.q_pos
        p01 = self.p01 + self.p11
        p10 = self.p10 + self.p11
        p11 = self.p11 + self.q_vel

        innovation = float(z_ms) - pred_pos
        s = p00 + self.r_meas
        k0 = p00 / s
        k1 = p10 / s

        self.x_pos = max(0.0, pred_pos + k0 * innovation)
        self.x_vel = pred_vel + k1 * innovation

        self.p00 = (1.0 - k0) * p00
        self.p01 = (1.0 - k0) * p01
        self.p10 = -k1 * p00 + p10
        self.p11 = -k1 * p01 + p11
        return self.x_pos, self.x_vel


class BifurcationEchoEngine:
    """Phase-Space Bifurcation Index & Echo-Chamber Resonance Predictor."""

    ECHO_LAGS = (1, 2, 3, 6)

    def __init__(self):
        self._echo_buffer = []
        self.last_bifurcation_index = 0.0
        self.last_bifurcation_alert = False
        self.last_echo_score = 0.0
        self.last_dominant_lag = 1

    def evaluate(
        self,
        excess_jitter_ms: float,
        vel_ms: float,
        acc_ms: float,
        cpu_pct: float,
    ) -> tuple:
        stress = clamp(excess_jitter_ms / 1.5 + (cpu_pct / 100.0) * 0.5, 0.0, 2.5)
        self._echo_buffer.append(stress)
        if len(self._echo_buffer) > 28:
            self._echo_buffer = self._echo_buffer[-28:]

        bif_raw = (abs(acc_ms) / 0.65) * 0.55 + (abs(vel_ms) / 0.85) * 0.35 + (0.25 if excess_jitter_ms > 1.1 else 0.0)
        bif_idx = round(clamp(bif_raw, 0.0, 2.0), 3)
        bif_alert = bool(bif_idx >= 1.15)

        best_lag = 1
        best_echo = 0.0
        cur_s = self._echo_buffer[-1]
        for lag in self.ECHO_LAGS:
            if len(self._echo_buffer) > lag + 2:
                past_s = self._echo_buffer[-(1 + lag)]
                prev_past_s = self._echo_buffer[-(2 + lag)]
                if past_s > 0.55 and (cur_s >= prev_past_s * 0.75):
                    echo_val = clamp((past_s * 0.65) + (abs(vel_ms) * 0.25), 0.0, 1.8)
                    if echo_val > best_echo:
                        best_echo = echo_val
                        best_lag = lag

        self.last_bifurcation_index = bif_idx
        self.last_bifurcation_alert = bif_alert
        self.last_echo_score = round(best_echo, 3)
        self.last_dominant_lag = best_lag
        return self.last_bifurcation_index, bif_alert, self.last_echo_score, best_lag


class CausalThermodynamicEngine:
    """Cross-Modal Causality & Thermodynamic Free-Energy Scheduler."""

    def __init__(self):
        self.lag_weights = [0.45, 0.30, 0.15, 0.10]
        self._precursor_buf = []
        self.last_causal_score = 0.0
        self.last_precursor_active = False
        self.last_free_energy = 0.0
        self.last_temperature = 0.5
        self.last_internal_u = 0.0
        self.last_entropy_s = 1.0

    def step_causality(self, input_burst: bool, fg_changed: bool, cpu_delta: float, excess_jitter_ms: float) -> tuple:
        precursor = (
            (0.65 if input_burst else 0.0)
            + (0.55 if fg_changed else 0.0)
            + clamp(max(0.0, cpu_delta) / 25.0, 0.0, 0.6)
        )
        self._precursor_buf.append(precursor)
        if len(self._precursor_buf) > 8:
            self._precursor_buf = self._precursor_buf[-8:]

        if len(self._precursor_buf) >= 2 and excess_jitter_ms > 0.55:
            for lag_idx in range(min(4, len(self._precursor_buf) - 1)):
                past_p = self._precursor_buf[-(2 + lag_idx)]
                if past_p > 0.25:
                    self.lag_weights[lag_idx] = clamp(self.lag_weights[lag_idx] + 0.02, 0.05, 1.2)
        else:
            for i in range(4):
                self.lag_weights[i] = clamp(self.lag_weights[i] * 0.998 + 0.002 * (0.45 - i * 0.1), 0.05, 1.2)

        weighted_pre = 0.0
        for i in range(min(4, len(self._precursor_buf))):
            weighted_pre += self.lag_weights[i] * self._precursor_buf[-(1 + i)]

        causal_score = clamp(weighted_pre, 0.0, 2.0)
        precursor_active = bool(causal_score >= 0.45 or ((input_burst or fg_changed) and cpu_delta >= 5.0))
        self.last_causal_score = round(causal_score, 3)
        self.last_precursor_active = precursor_active
        return self.last_causal_score, precursor_active

    def free_energy_target(
        self,
        candidates: list,
        finest_ms: float,
        coarsest_ms: float,
        excess_jitter_ms: float,
        kernel_ratio: float,
        entropy_index: float,
        cpu_pct: float,
        on_ac: bool,
        battery_pct: int,
        w_thermo: float,
    ) -> tuple:
        span = max(0.5, coarsest_ms - finest_ms)
        u_base = clamp(excess_jitter_ms / 1.5 + kernel_ratio * 0.85, 0.0, 2.0)
        s_val = clamp(entropy_index, 0.0, 1.0)

        temp = 0.45 + (cpu_pct / 100.0) * 0.35
        if not on_ac:
            temp += 0.35 + ((100 - clamp(battery_pct, 0, 100)) / 100.0) * 0.35
        else:
            temp -= 0.10
        temp = clamp(temp, 0.15, 1.35)

        best_ms = candidates[0] if candidates else finest_ms
        best_f = float("inf")
        for cand in candidates:
            norm_ms = clamp((cand - finest_ms) / span, 0.0, 1.0)
            latency_term = u_base * (0.25 + 0.75 * norm_ms)
            power_relief = temp * (1.0 - norm_ms) * 0.65
            f_val = (latency_term + power_relief) * max(0.1, w_thermo) - (temp * s_val * 0.25)
            if f_val < best_f:
                best_f = f_val
                best_ms = cand

        self.last_free_energy = round(best_f, 3)
        self.last_temperature = round(temp, 3)
        self.last_internal_u = round(u_base, 3)
        self.last_entropy_s = round(s_val, 3)
        return best_ms, self.last_free_energy, temp


class QuantumSynapticLattice:
    """Complex-phasor harmonic lattice for Destructive Jitter Cancellation."""

    def __init__(self):
        self.synaptic_weights = {h: 1.0 for h in HARMONIC_GRID_MS}
        self.last_coherence = 0.5
        self.last_cancellation_ms = 1.0

    def evaluate(
        self,
        cpu_pct: float,
        excess_jitter_ms: float,
        fg_changed: bool,
        finest_ms: float,
        coarsest_ms: float,
    ) -> tuple:
        pert_amp = clamp(
            (cpu_pct / 100.0) * 0.7
            + clamp(excess_jitter_ms / 1.5, 0.0, 0.8)
            + (0.25 if fg_changed else 0.0),
            0.05,
            1.75,
        )
        pert_phase = (
            (cpu_pct * 0.0314) + (excess_jitter_ms * 1.15) + (0.8 if fg_changed else 0.0)
        ) % (2.0 * math.pi)
        pert_phasor = cmath.rect(pert_amp, pert_phase)

        lattice_sum = complex(0.0, 0.0)
        best_cancel_ms = clamp(1.0, finest_ms, coarsest_ms)
        lowest_interference = float("inf")

        for h in HARMONIC_GRID_MS:
            h_clamped = clamp(h, finest_ms, coarsest_ms)
            w_syn = self.synaptic_weights.get(h, 1.0)
            h_phase = ((2.0 * math.pi) / max(0.25, h_clamped)) * 0.35
            h_phasor = cmath.rect(w_syn, h_phase)
            lattice_sum += h_phasor

            interf_mag = abs(h_phasor + pert_phasor)
            energy_bias = (pert_amp * 0.35) * (
                (h_clamped - finest_ms) / max(0.25, coarsest_ms - finest_ms)
            )
            score = interf_mag + energy_bias
            if score < lowest_interference:
                lowest_interference = score
                best_cancel_ms = h_clamped

            if interf_mag < 1.35:
                self.synaptic_weights[h] = clamp(w_syn + 0.03, 0.4, 2.2)
            else:
                self.synaptic_weights[h] = clamp(w_syn - 0.02, 0.4, 2.2)

        denom = sum(self.synaptic_weights.values()) or 1.0
        coherence = clamp(abs(lattice_sum) / denom, 0.0, 1.0)
        self.last_coherence = round(coherence, 3)
        self.last_cancellation_ms = round(best_cancel_ms, 3)
        return self.last_coherence, self.last_cancellation_ms


class NeuralJitterForecaster:
    """Lightweight Keras forecaster with throttled training to keep per-tick CPU low."""

    def __init__(self, fit_every_n_ticks: int = 16):
        self.enabled = HAS_TF and (np is not None)
        self.model = None
        self.x_hist = []
        self.y_hist = []
        self.fit_every_n_ticks = max(1, int(fit_every_n_ticks))
        self._call_count = 0
        if self.enabled:
            try:
                tf.get_logger().setLevel("ERROR")
                self.model = Sequential([
                    Input(shape=(3,)),
                    Dense(16, activation="relu"),
                    Dense(8, activation="relu"),
                    Dense(1, activation="linear"),
                ])
                self.model.compile(optimizer=Adam(learning_rate=0.01), loss="mse")
            except Exception:
                self.enabled = False
                self.model = None

    def predict_and_update(self, jitter_ms: float, ema_ms: float, vel_ms: float) -> float:
        if not self.enabled or self.model is None:
            return clamp((ema_ms + 0.5 * max(0.0, vel_ms)) / 1.5, 0.0, 2.0)
        try:
            self._call_count += 1
            feat = np.array([[jitter_ms, ema_ms, vel_ms]], dtype=np.float32)
            pred = float(self.model.predict(feat, verbose=0)[0][0])
            self.x_hist.append([jitter_ms, ema_ms, vel_ms])
            self.y_hist.append([clamp(jitter_ms / 1.5, 0.0, 2.5)])
            if len(self.x_hist) > 64:
                self.x_hist = self.x_hist[-64:]
                self.y_hist = self.y_hist[-64:]
            if len(self.x_hist) >= 8 and (self._call_count % self.fit_every_n_ticks == 0):
                x_arr = np.array(self.x_hist[-32:], dtype=np.float32)
                y_arr = np.array(self.y_hist[-32:], dtype=np.float32)
                self.model.fit(x_arr, y_arr, epochs=2, batch_size=8, verbose=0)
            return clamp(pred, 0.0, 2.5)
        except Exception:
            return clamp((ema_ms + 0.5 * max(0.0, vel_ms)) / 1.5, 0.0, 2.0)


class PhaseLockLedger:
    """Tracks recurring cadence phases (minute mod 15) and jitter Entropy Stability Score."""

    def __init__(self):
        self.phase_spikes = {}
        self.entropy_index = 1.0

    def update(self, is_high_activity: bool, jitter_deltas: list) -> tuple:
        phase_key = str(datetime.now().minute % 15)
        if is_high_activity:
            self.phase_spikes[phase_key] = self.phase_spikes.get(phase_key, 0) + 1
        phase_hits = self.phase_spikes.get(phase_key, 0)
        phase_anticipatory_boost = clamp(phase_hits * 0.08, 0.0, 0.40)

        if len(jitter_deltas) >= 3:
            mean_abs = sum(abs(d) for d in jitter_deltas[-8:]) / len(jitter_deltas[-8:])
            self.entropy_index = round(clamp(1.0 - (mean_abs / 1.5), 0.0, 1.0), 2)
        else:
            self.entropy_index = 1.0

        return phase_key, phase_hits, phase_anticipatory_boost, self.entropy_index


class CollaborativeDialogueEngine:
    """Two-way background dialogue between SecondOpinionCritic and ChronoPredictiveEngine."""

    @staticmethod
    def exchange(snapshot: dict) -> dict:
        jitter_hist = snapshot.get("jitter_history", [])
        events = snapshot.get("events", [])
        cot_steps = snapshot.get("cot_steps", [])
        entropy = float(snapshot.get("entropy_index", 1.0))
        spike_streak = int(snapshot.get("spike_streak", 0))
        active_profile = snapshot.get("active_profile", "AI + Chrono-Resonance")
        recalled = snapshot.get("recalled_regime")
        hold_ticks = int(snapshot.get("hold_ticks", 3))
        hold_remaining = int(snapshot.get("spike_hold_remaining", 0))
        target_ms = float(snapshot.get("target_ms", 1.0))
        finest_ms = float(snapshot.get("finest_ms", 0.25))
        coarsest_ms = float(snapshot.get("coarsest_ms", 15.625))
        pressure = float(snapshot.get("predicted_pressure", 0.0))
        causal_score = float(snapshot.get("causal_score", 0.0))
        free_energy = float(snapshot.get("free_energy", 0.0))
        bif_idx = float(snapshot.get("bifurcation_index", 0.0))
        echo_score = float(snapshot.get("echo_score", 0.0))
        ping_ms = float(snapshot.get("ping_ms", 0.0))
        net_jit = float(snapshot.get("net_jitter_ms", 0.0))
        loss_pct = float(snapshot.get("loss_pct", 0.0))
        game_boost_active = bool(snapshot.get("game_boost_active", False))
        locked_dns = snapshot.get("locked_dns") or ""

        recent_jitter = jitter_hist[-12:] if jitter_hist else []
        avg_jitter = (sum(recent_jitter) / len(recent_jitter)) if recent_jitter else 0.0
        max_jitter = max(recent_jitter) if recent_jitter else 0.0

        spike_drops = sum(1 for e in events[-20:] if e.get("level") == "SPIKE-DROP")
        fallbacks = sum(1 for e in events[-20:] if e.get("level") == "FALLBACK")

        if game_boost_active and loss_pct == 0.0 and ping_ms < 60.0:
            dns_tag = f" DNS {locked_dns}" if locked_dns else ""
            good_msg = f"GOOD: Game+Net boost locked ({dns_tag.strip()} ping {ping_ms:.0f}ms, {target_ms:.2f}ms timer)."
        elif entropy >= 0.65 and avg_jitter < 0.65:
            good_msg = f"GOOD: Steady cadence (avg jit {avg_jitter:.2f} ms, F={free_energy:.2f}) in {active_profile}."
        elif spike_drops > 0 or hold_remaining > 0:
            good_msg = f"GOOD: Fast-drop guard active ({spike_drops} drops, hold={hold_remaining}/{hold_ticks}t)."
        else:
            good_msg = f"GOOD: Bounds [{finest_ms:.2f}..{coarsest_ms:.2f} ms] intact at {target_ms:.2f} ms."

        if fallbacks > 0:
            bad_msg = "BAD: Recent fallback event; risk of instability if AI pushes too fast."
            reply_msg = "Engine: Agreed — keeping fallback guard armed and stepping conservatively."
        elif loss_pct > 0.0 or ping_ms >= 90.0 or net_jit >= 15.0:
            bad_msg = f"BAD: Link stress (ping {ping_ms:.0f}ms, jit {net_jit:.1f}ms, loss {loss_pct:.0f}%) — tighten timer & boost signal."
            reply_msg = f"Engine: Prioritizing low-latency timer ({min(target_ms, 0.50):.2f} ms) & active DNS/network boost."
        elif bif_idx >= 1.15:
            bad_msg = f"BAD: Bifurcation tipping point ({bif_idx:.2f}) — phase-space curvature rising."
            reply_msg = f"Engine: Damping curvature — smoothing step around {target_ms:.2f} ms."
        elif echo_score >= 0.75:
            bad_msg = f"BAD: Echo-chamber resonance ({echo_score:.2f}) — periodic background wakeups."
            reply_msg = "Engine: Anticipating echo — pre-aligning harmonic cadence ahead of lag."
        elif spike_streak >= 3 or spike_drops >= 3:
            next_hold = min(6, hold_ticks + 1)
            bad_msg = f"BAD: Repeat spikes (streak {spike_streak}, max {max_jitter:.2f} ms) — raise Hold to {next_hold}t?"
            reply_msg = f"Engine: Noted — holding {hold_remaining}t now; consider {next_hold}t if spikes persist."
        elif causal_score >= 0.70:
            bad_msg = f"BAD: High causal precursor ({causal_score:.2f}) — incoming input/FG jitter wave."
            reply_msg = f"Engine: Pre-empting — tightening toward {target_ms:.2f} ms ahead of lag spike."
        elif entropy < 0.45:
            bad_msg = f"BAD: Low entropy ({entropy:.2f}) — jitter swinging; avoid sharp jumps."
            reply_msg = "Engine: Copy — damping step size and leaning on Kalman + causal trend."
        elif avg_jitter < 0.35 and recalled and target_ms > recalled.get("target_ms", 1.0) + 0.5:
            bad_msg = f"BAD: Calm jitter ({avg_jitter:.2f} ms) — leaving power on table vs {recalled.get('target_ms', 1.0):.2f} ms."
            reply_msg = "Engine: Pushing back slightly — keeping a safety buffer until pressure stays low."
        else:
            cot_hint = cot_steps[3].split("|")[0].strip() if len(cot_steps) >= 4 else f"F={free_energy:.2f}"
            bad_msg = f"BAD: Watch pressure ({pressure:.2f}) & {cot_hint} for sudden load shifts."
            reply_msg = f"Engine: Balanced — holding {target_ms:.2f} ms with shadow regret guard active."

        summary_line = f"{good_msg} | {bad_msg} -> {reply_msg}"
        transcript = f"Critic -> {good_msg}\nCritic -> {bad_msg}\n{reply_msg}"
        return {
            "good": good_msg,
            "bad": bad_msg,
            "reply": reply_msg,
            "summary_line": summary_line,
            "transcript": transcript,
        }


class ChronoPredictiveEngine:
    """Core predictive timer controller with 7 weights, bifurcation+echo engine, 3-tier self-heal & 14-stage CoT."""

    def __init__(self):
        self.weights = {
            "w_jitter": 1.15,
            "w_trend": 0.65,
            "w_burst": 0.45,
            "w_resonance": 0.35,
            "w_causal": 0.50,
            "w_thermo": 0.45,
            "w_echo": 0.40,
        }
        self.learning_rate = 0.08
        self._pos_regret_streak = 0
        self._band_quarantine = {}
        self.last_drift_ms = 0.0
        self.prev_jitter_ms = None
        self.prev_vel_ms = 0.0
        self.jitter_ema_ms = 0.0
        self.velocity_ema_ms = 0.0
        self.accel_ema_ms = 0.0
        self.spike_streak = 0
        self.spike_hold_remaining = 0
        self.history_targets = []
        self.jitter_history = []
        self.jitter_deltas = []
        self.regime_vault = []
        self.app_profiles = {}
        self.keyword_rules = []
        self.last_predicted_pressure = 0.0
        self.last_forecast_cone = [0.0, 0.0, 0.0, 0.0, 0.0]
        self.last_shadow_regret = 0.0
        self.last_resonance_score = 1.0
        self.last_hypothesis = "Harmonic Cruise"
        self.last_root_cause = "Nominal baseline"
        self.last_detected_profile = "AI + Chrono-Resonance"
        self.last_profile_reason = "Default cadence"
        self.last_cot_steps = []
        self.event_log = []
        self.kalman = JitterKalmanFilter()
        self.causal_thermo = CausalThermodynamicEngine()
        self.bifurcation_echo = BifurcationEchoEngine()
        self.quantum_lattice = QuantumSynapticLattice()
        self.neural_forecaster = NeuralJitterForecaster(fit_every_n_ticks=16)
        self.phase_ledger = PhaseLockLedger()

    def log_event(self, level: str, message: str):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.event_log.append({"time": stamp, "level": level, "message": message})
        if len(self.event_log) > 150:
            self.event_log = self.event_log[-150:]

    @staticmethod
    def chrono_harmonic_score(candidate_ms: float) -> float:
        grid = 0.25
        nearest = round(candidate_ms / grid) * grid
        dist = abs(candidate_ms - nearest)
        return clamp(1.0 - (dist / (grid * 0.5)), 0.0, 1.0)

    def _detect_oscillation(self) -> bool:
        if len(self.history_targets) < 5:
            return False
        recent = self.history_targets[-5:]
        sign_flips = 0
        for i in range(2, len(recent)):
            d1 = recent[i - 1] - recent[i - 2]
            d2 = recent[i] - recent[i - 1]
            if abs(d1) > 1e-6 and abs(d2) > 1e-6 and ((d1 > 0) != (d2 > 0)):
                sign_flips += 1
        return sign_flips >= 2

    def _band_key(self, ms_val: float) -> str:
        return f"{round(ms_val * 4.0) / 4.0:.2f}"

    def _tick_quarantine_and_check(self, candidate_ms: float, excess_jitter_ms: float, cpu_pct: float) -> bool:
        expired = [k for k, rem in self._band_quarantine.items() if rem <= 1]
        for k in expired:
            del self._band_quarantine[k]
        for k in list(self._band_quarantine.keys()):
            self._band_quarantine[k] -= 1

        bkey = self._band_key(candidate_ms)
        if excess_jitter_ms > 1.35 and cpu_pct < 85.0:
            prev_rem = self._band_quarantine.get(bkey, 0)
            if prev_rem == 0:
                self._band_quarantine[bkey] = 60
                self.log_event("QUARANTINE", f"Tier-3 isolated {bkey} ms band for 60 ticks (jit {excess_jitter_ms:.2f} ms)")
        return bkey in self._band_quarantine

    def match_keyword_rule(self, fg_title: str, fg_exe: str = ""):
        low_t = f"{fg_title or ''} {fg_exe or ''}".lower()
        for rule in self.keyword_rules:
            tokens = [tok.strip().lower() for tok in str(rule.get("pattern", "")).split("|") if tok.strip()]
            if tokens and any(tok in low_t for tok in tokens):
                return rule
        return None

    def record_regime_memory(self, target_ms: float, excess_jitter_ms: float):
        entry = {
            "target_ms": round(float(target_ms), 3),
            "jitter_ms": round(float(excess_jitter_ms), 4),
            "weights": {k: round(float(v), 4) for k, v in self.weights.items()},
            "recorded_at": datetime.now().isoformat(),
        }
        self.regime_vault.append(entry)
        self.regime_vault.sort(key=lambda r: r["jitter_ms"])
        self.regime_vault = self.regime_vault[:10]

    def update_app_profile(self, fg_title: str, target_ms: float):
        key = (fg_title or "UnknownApp").strip()[:40]
        if not key:
            return
        cur = self.app_profiles.get(key)
        if cur is None:
            self.app_profiles[key] = {"target_ms": round(float(target_ms), 3), "samples": 1}
        else:
            n = int(cur.get("samples", 1))
            blended = (0.75 * float(cur.get("target_ms", target_ms))) + (0.25 * float(target_ms))
            self.app_profiles[key] = {"target_ms": round(blended, 3), "samples": min(500, n + 1)}
        if len(self.app_profiles) > 40:
            oldest_key = next(iter(self.app_profiles))
            del self.app_profiles[oldest_key]

    def best_recalled_regime(self):
        for entry in self.regime_vault:
            if self._band_key(entry.get("target_ms", 1.0)) not in self._band_quarantine:
                return entry
        return self.regime_vault[0] if self.regime_vault else None

    def staged_self_repair(self) -> str:
        self.spike_hold_remaining = 0
        self.spike_streak = 0
        self._pos_regret_streak = 0
        self.learning_rate = 0.08
        self._band_quarantine.clear()
        self.kalman.reset()
        self.velocity_ema_ms *= 0.25
        self.accel_ema_ms = 0.0
        self.weights["w_trend"] = clamp(self.weights["w_trend"] * 0.8, 0.1, 2.5)
        self.weights["w_burst"] = clamp(self.weights["w_burst"] * 0.85, 0.1, 2.5)
        best = self.best_recalled_regime()
        if best:
            self.log_event("REPAIR", f"Recalled regime {best['target_ms']:.2f} ms & reset Kalman")
            return f"Recalled {best['target_ms']:.2f} ms regime & reset Kalman"
        self.log_event("REPAIR", "Reset Kalman & dampened trend/burst weights")
        return "Reset Kalman & dampened weights"

    def reset_for_fallback(self, reason: str):
        self.spike_streak = 0
        self.spike_hold_remaining = 0
        self._pos_regret_streak = 0
        self.learning_rate = 0.08
        self._band_quarantine.clear()
        self.kalman.reset()
        self.velocity_ema_ms = 0.0
        self.accel_ema_ms = 0.0
        self.history_targets.clear()
        defaults = {
            "w_jitter": 1.15,
            "w_trend": 0.65,
            "w_burst": 0.45,
            "w_resonance": 0.35,
            "w_causal": 0.50,
            "w_thermo": 0.45,
            "w_echo": 0.40,
        }
        for k, d_val in defaults.items():
            low = 0.05 if k == "w_resonance" else 0.1
            high = 3.0 if k == "w_jitter" else 2.5
            self.weights[k] = clamp(0.85 * self.weights.get(k, d_val) + 0.15 * d_val, low, high)
        self.log_event("FALLBACK", f"Factory fallback ({reason})")

    def optimize_weights_bayesian(self, n_calls: int = 15) -> dict:
        history = list(self.jitter_history[-24:])
        if len(history) < 4:
            history = [0.4, 0.8, 1.4, 0.6, 1.1, 0.3]

        def loss_fn(params):
            wj, wt, wb, wc, wth, we = params
            err = 0.0
            for i in range(1, len(history)):
                j_cur = history[i]
                j_prev = history[i - 1]
                vel = j_cur - j_prev
                burst = max(0.0, j_cur - j_prev - 0.3)
                causal_proxy = abs(vel) * 0.4
                thermo_proxy = (j_cur / 2.0) * 0.3
                echo_proxy = (history[max(0, i - 2)] / 1.5) * 0.35
                pred = (
                    wj * (j_cur / 1.5)
                    + wt * (vel / 0.8)
                    + wb * (burst / 1.0)
                    + wc * causal_proxy
                    + wth * thermo_proxy
                    + we * echo_proxy
                )
                target = clamp(j_cur / 1.5, 0.0, 2.0)
                err += (pred - target) ** 2
            return err / max(1, len(history) - 1)

        if HAS_SKOPT and gp_minimize is not None and Real is not None:
            space = [
                Real(0.2, 3.0, name="w_jitter"),
                Real(0.1, 2.5, name="w_trend"),
                Real(0.1, 2.5, name="w_burst"),
                Real(0.1, 2.0, name="w_causal"),
                Real(0.1, 2.0, name="w_thermo"),
                Real(0.1, 2.0, name="w_echo"),
            ]
            res = gp_minimize(loss_fn, space, n_calls=max(8, n_calls), random_state=42)
            best_wj, best_wt, best_wb, best_wc, best_wth, best_we = [float(x) for x in res.x]
            method = "skopt-7w"
        else:
            best_loss = float("inf")
            best_wj = self.weights["w_jitter"]
            best_wt = self.weights["w_trend"]
            best_wb = self.weights["w_burst"]
            best_wc = self.weights["w_causal"]
            best_wth = self.weights["w_thermo"]
            best_we = self.weights["w_echo"]
            for wj in (0.7, 1.15, 1.6):
                for wt in (0.35, 0.65, 1.0):
                    for wb in (0.25, 0.45, 0.8):
                        for wc in (0.3, 0.6):
                            for wth in (0.3, 0.6):
                                for we in (0.25, 0.55):
                                    val = loss_fn([wj, wt, wb, wc, wth, we])
                                    if val < best_loss:
                                        best_loss = val
                                        best_wj, best_wt, best_wb, best_wc, best_wth, best_we = wj, wt, wb, wc, wth, we
            method = "grid-7w"

        self.weights["w_jitter"] = clamp(best_wj, 0.2, 3.0)
        self.weights["w_trend"] = clamp(best_wt, 0.1, 2.5)
        self.weights["w_burst"] = clamp(best_wb, 0.1, 2.5)
        self.weights["w_causal"] = clamp(best_wc, 0.1, 2.0)
        self.weights["w_thermo"] = clamp(best_wth, 0.1, 2.0)
        self.weights["w_echo"] = clamp(best_we, 0.1, 2.0)
        self.log_event(
            "BAYES-OPT",
            f"{method}: jit={self.weights['w_jitter']:.2f}, cau={self.weights['w_causal']:.2f}, "
            f"thm={self.weights['w_thermo']:.2f}, echo={self.weights['w_echo']:.2f}",
        )
        return dict(self.weights)

    def step(
        self,
        raw_sleep_jitter_ms: float,
        actual_timer_ms: float,
        current_target_ms: float,
        finest_ms: float,
        coarsest_ms: float,
        aggressiveness: float,
        auto_heal: bool,
        auto_profile: bool,
        strategy_mode: str,
        activity_info: dict,
        cpu_spike_threshold: float,
        spike_auto_drop: bool,
        spike_hold_ticks: int,
        auto_recall_regime: bool,
        snap_harmonic: bool = True,
        fast_target_mode: bool = True,
        game_boost_active: bool = False,
        net_info: dict | None = None,
        locked_dns: str = "",
    ):
        cpu_pct = float(activity_info.get("cpu_pct", 0.0))
        cpu_delta = float(activity_info.get("cpu_delta", 0.0))
        kernel_ratio = float(activity_info.get("kernel_ratio", 0.0))
        input_idle_ms = int(activity_info.get("input_idle_ms", 9999))
        input_burst = bool(activity_info.get("input_burst", False))
        fg_changed = bool(activity_info.get("fg_changed", False))
        fg_title = str(activity_info.get("fg_title", ""))
        fg_exe = str(activity_info.get("fg_exe", ""))
        on_ac = bool(activity_info.get("on_ac", True))
        battery_pct = int(activity_info.get("battery_pct", 100))
        mem_load_pct = float(activity_info.get("mem_load_pct", 0.0))

        net_info = net_info or {}
        ping_ms = float(net_info.get("ping_ms", 0.0))
        net_jitter_ms = float(net_info.get("jitter_ms", 0.0))
        loss_pct = float(net_info.get("loss_pct", 0.0))

        drift_ms = abs(float(actual_timer_ms) - float(current_target_ms))
        self.last_drift_ms = round(drift_ms, 3)
        drift_detected = bool(drift_ms > 0.85 and current_target_ms < coarsest_ms - 0.5)
        if auto_heal and drift_detected:
            self.log_event("DRIFT-FIX", f"Timer drift {drift_ms:.2f} ms (actual {actual_timer_ms:.2f} vs req {current_target_ms:.2f} ms)")

        expected_tick_floor = max(0.0, actual_timer_ms - 1.5)
        excess_jitter_ms = max(0.0, raw_sleep_jitter_ms - expected_tick_floor)

        kf_pos, kf_vel = self.kalman.update(excess_jitter_ms)

        if self.prev_jitter_ms is None:
            raw_vel = 0.0
            raw_acc = 0.0
            self.jitter_ema_ms = kf_pos
        else:
            raw_vel = 0.6 * kf_vel + 0.4 * (excess_jitter_ms - self.prev_jitter_ms)
            raw_acc = raw_vel - self.prev_vel_ms
            self.jitter_ema_ms = 0.65 * self.jitter_ema_ms + 0.35 * kf_pos

        self.velocity_ema_ms = 0.6 * self.velocity_ema_ms + 0.4 * raw_vel
        self.accel_ema_ms = 0.6 * self.accel_ema_ms + 0.4 * raw_acc
        self.prev_vel_ms = raw_vel
        self.prev_jitter_ms = excess_jitter_ms

        self.jitter_history.append(round(excess_jitter_ms, 4))
        if len(self.jitter_history) > 120:
            self.jitter_history = self.jitter_history[-120:]
        self.jitter_deltas.append(raw_vel)
        if len(self.jitter_deltas) > 60:
            self.jitter_deltas = self.jitter_deltas[-60:]

        self.record_regime_memory(current_target_ms, excess_jitter_ms)

        detected_profile, profile_reason = WorkloadDetector.detect(
            cpu_pct=cpu_pct,
            cpu_delta=cpu_delta,
            fg_title=fg_title,
            fg_exe=fg_exe,
            on_ac=on_ac,
            battery_pct=battery_pct,
            mem_load_pct=mem_load_pct,
            excess_jitter_ms=excess_jitter_ms,
            ping_ms=ping_ms,
        )
        self.last_detected_profile = detected_profile
        self.last_profile_reason = profile_reason
        if game_boost_active:
            active_profile = "Gaming / Real-Time"
        else:
            active_profile = detected_profile if auto_profile else strategy_mode

        net_stress = (loss_pct > 0.0) or (ping_ms >= 85.0) or (net_jitter_ms >= 14.0)
        dns_note = f" DNS {locked_dns}" if locked_dns else ""
        if cpu_pct >= cpu_spike_threshold or cpu_delta >= 20.0:
            root_cause = f"CPU surge ({cpu_pct:.1f}%, {cpu_delta:+.1f}%)"
        elif game_boost_active and net_stress:
            root_cause = f"Game net lag{dns_note} (ping {ping_ms:.0f}ms, jit {net_jitter_ms:.1f}ms, loss {loss_pct:.0f}%)"
        elif game_boost_active:
            root_cause = f"Game boost ('{fg_exe or fg_title[:18]}',{dns_note} ping {ping_ms:.0f}ms)"
        elif input_burst and fg_changed:
            root_cause = f"Input+FG wave -> '{fg_title[:18]}'"
        elif input_burst:
            root_cause = f"Input burst (idle {input_idle_ms} ms)"
        elif fg_changed:
            root_cause = f"FG switch -> '{fg_title[:20]}'"
        elif mem_load_pct >= 85.0:
            root_cause = f"RAM load ({mem_load_pct:.0f}%)"
        elif excess_jitter_ms > 1.2:
            root_cause = f"Timer jitter ({excess_jitter_ms:.2f} ms)"
        elif not on_ac:
            root_cause = "Battery mode"
        else:
            root_cause = "Steady cadence"
        self.last_root_cause = root_cause

        burst_excess = max(0.0, excess_jitter_ms - (self.jitter_ema_ms + 0.4))
        if burst_excess > 0.35 or excess_jitter_ms > 1.5 or cpu_pct >= cpu_spike_threshold or (game_boost_active and net_stress):
            self.spike_streak += 1
        else:
            self.spike_streak = max(0, self.spike_streak - 1)

        causal_score, precursor_active = self.causal_thermo.step_causality(
            input_burst=input_burst,
            fg_changed=fg_changed,
            cpu_delta=cpu_delta,
            excess_jitter_ms=excess_jitter_ms,
        )

        bif_idx, bif_alert, echo_score, dom_lag = self.bifurcation_echo.evaluate(
            excess_jitter_ms=excess_jitter_ms,
            vel_ms=self.velocity_ema_ms,
            acc_ms=self.accel_ema_ms,
            cpu_pct=cpu_pct,
        )

        if auto_heal and self.last_shadow_regret > 0.05:
            self._pos_regret_streak += 1
            if self._pos_regret_streak >= 3:
                self.learning_rate = clamp(self.learning_rate * 0.5, 0.01, 0.15)
                self.weights["w_trend"] = clamp(self.weights["w_trend"] * 0.85, 0.1, 2.5)
                self._pos_regret_streak = 0
                self.log_event("LR-DECAY", f"Tier-1 lr->{self.learning_rate:.3f}, w_trend dampened")
        else:
            self._pos_regret_streak = 0
            self.learning_rate = clamp(self.learning_rate + 0.004, 0.01, 0.08)

        actual_pressure = clamp(
            (self.jitter_ema_ms - 0.5) / 2.0 + (cpu_pct / 100.0) * 0.6 + (0.35 if game_boost_active else 0.0),
            -1.0,
            2.0,
        )
        prediction_err = actual_pressure - self.last_predicted_pressure
        grad_scale = clamp(prediction_err * self.learning_rate, -0.06, 0.06)

        self.weights["w_jitter"] = clamp(
            self.weights["w_jitter"] + grad_scale * clamp(self.jitter_ema_ms, 0.0, 3.0),
            0.2,
            3.0,
        )
        self.weights["w_trend"] = clamp(
            self.weights["w_trend"] + grad_scale * clamp(self.velocity_ema_ms, -2.0, 2.0),
            0.1,
            2.5,
        )
        self.weights["w_burst"] = clamp(
            self.weights["w_burst"] + grad_scale * clamp(burst_excess, 0.0, 3.0),
            0.1,
            2.5,
        )
        self.weights["w_causal"] = clamp(
            self.weights["w_causal"] + grad_scale * clamp(causal_score, 0.0, 2.0),
            0.1,
            2.0,
        )
        self.weights["w_echo"] = clamp(
            self.weights["w_echo"] + grad_scale * clamp(echo_score, 0.0, 1.8),
            0.1,
            2.0,
        )

        spike_reasons = []
        if cpu_pct >= cpu_spike_threshold:
            spike_reasons.append(f"CPU {cpu_pct:.1f}%>={cpu_spike_threshold:.0f}%")
        if cpu_delta >= 20.0:
            spike_reasons.append(f"CPU +{cpu_delta:.1f}%")
        if game_boost_active and net_stress:
            spike_reasons.append(f"Net {ping_ms:.0f}ms/jit{net_jitter_ms:.0f}ms")
        if fg_changed and (cpu_pct >= max(25.0, cpu_spike_threshold * 0.5) or cpu_delta >= 8.0):
            spike_reasons.append(f"FG '{fg_title[:16]}' under load")
        elif fg_changed:
            spike_reasons.append(f"FG -> '{fg_title[:16]}'")

        is_high_activity = bool(spike_reasons) or (cpu_pct >= cpu_spike_threshold) or game_boost_active
        phase_key, phase_hits, phase_boost, entropy_idx = self.phase_ledger.update(
            is_high_activity=is_high_activity,
            jitter_deltas=self.jitter_deltas,
        )

        coherence_score, cancel_target_ms = self.quantum_lattice.evaluate(
            cpu_pct=cpu_pct,
            excess_jitter_ms=excess_jitter_ms,
            fg_changed=fg_changed,
            finest_ms=finest_ms,
            coarsest_ms=coarsest_ms,
        )

        norm_jitter = clamp(self.jitter_ema_ms / 1.5, 0.0, 2.0)
        norm_trend = clamp(self.velocity_ema_ms / 0.8, -1.0, 1.5)
        norm_burst = clamp(burst_excess / 1.0, 0.0, 2.0)
        cpu_factor = clamp(cpu_pct / 100.0, 0.0, 1.0)
        mem_factor = 0.25 if mem_load_pct >= 85.0 else 0.0
        net_factor = 0.35 if (game_boost_active and net_stress) else (0.15 if game_boost_active else 0.0)
        neural_hint = self.neural_forecaster.predict_and_update(
            excess_jitter_ms, self.jitter_ema_ms, self.velocity_ema_ms
        )

        w = self.weights
        weighted_core = (
            w["w_jitter"] * norm_jitter
            + w["w_trend"] * norm_trend
            + w["w_burst"] * norm_burst
            + w["w_causal"] * clamp(causal_score, 0.0, 1.5)
            + w["w_echo"] * clamp(echo_score, 0.0, 1.5)
            + 0.75 * cpu_factor
            + phase_boost
            + mem_factor
            + net_factor
        )
        predicted_pressure = (0.85 * weighted_core + 0.15 * neural_hint) * aggressiveness
        self.last_predicted_pressure = predicted_pressure

        cone = []
        for h in (1, 2, 3, 4, 5):
            proj_jitter = max(
                0.0,
                self.jitter_ema_ms
                + h * self.velocity_ema_ms
                + 0.5 * (h ** 2) * self.accel_ema_ms
                + (causal_score * 0.25 if h <= 2 else 0.0)
                + (echo_score * 0.20 if h == dom_lag else 0.0),
            )
            cone_val = clamp(
                (proj_jitter / 1.5) * w["w_jitter"] * aggressiveness + cpu_factor * 0.5 + phase_boost + net_factor,
                0.0,
                3.0,
            )
            cone.append(round(cone_val, 2))
        self.last_forecast_cone = cone

        hypotheses = {
            "Causal Pre-Emption": clamp(
                (1.1 if precursor_active else 0.1) + causal_score * 0.5,
                0.0,
                1.6,
            ),
            "Spike/RT Burst": clamp(
                (1.15 if game_boost_active else 0.0)
                + (0.95 if spike_reasons else 0.0)
                + (0.5 if cpu_pct >= cpu_spike_threshold else 0.0)
                + (0.35 if bif_alert else 0.0),
                0.0,
                1.6,
            ),
            "Harmonic Cruise": clamp(
                (0.95 if (0.25 <= predicted_pressure <= 0.95 and not precursor_active and not spike_reasons and not game_boost_active) else 0.2)
                + coherence_score * 0.35 + echo_score * 0.25,
                0.0,
                1.6,
            ),
            "Thermal/Battery Drift": clamp(
                (1.15 if (not game_boost_active and cpu_pct < cpu_spike_threshold and predicted_pressure < 0.35 and not spike_reasons and not precursor_active) else 0.15)
                + (0.25 if not on_ac else 0.0),
                0.0,
                1.6,
            ),
        }
        chosen_hyp = max(hypotheses.items(), key=lambda kv: kv[1])[0]
        self.last_hypothesis = chosen_hyp

        oscillating = self._detect_oscillation()
        healed_notes = []
        damping_multiplier = 1.0

        if drift_detected:
            healed_notes.append(f"Drift {drift_ms:.2f}ms recalibrated")

        if auto_heal and (oscillating or entropy_idx < 0.35 or bif_alert):
            damping_multiplier = 0.35 if not game_boost_active else 0.65
            w["w_trend"] = clamp(w["w_trend"] * 0.85, 0.1, 2.5)
            tag = "bifurcation" if bif_alert else ("oscillation" if oscillating else f"entropy {entropy_idx:.2f}")
            healed_notes.append(f"Damped {tag}")
            self.log_event("SELF-HEAL", f"Dampened step ({tag})")

        if auto_heal and self.spike_streak >= 4:
            predicted_pressure += 0.65
            healed_notes.append(f"Spike streak ({self.spike_streak}) -> fine bias")
            self.log_event("SELF-HEAL", f"Fine bias after {self.spike_streak} spikes")

        if spike_auto_drop and spike_reasons:
            self.spike_hold_remaining = max(self.spike_hold_remaining, int(spike_hold_ticks))

        fast_drop_active = bool(spike_auto_drop and (spike_reasons or self.spike_hold_remaining > 0))
        if not spike_reasons and self.spike_hold_remaining > 0:
            self.spike_hold_remaining -= 1
            spike_reasons.append(f"Hold ({self.spike_hold_remaining} left)")

        span = max(0.25, coarsest_ms - finest_ms)
        speed_boost = 1.55 if fast_target_mode else 1.0
        step_size = clamp((0.35 + 0.65 * aggressiveness) * speed_boost, 0.25, 2.25) * damping_multiplier

        kw_rule = self.match_keyword_rule(fg_title, fg_exe)
        if game_boost_active:
            raw_candidate = clamp(finest_ms if (fast_target_mode or net_stress) else min(0.50, finest_ms + 0.25), finest_ms, coarsest_ms)
            decision_why = (
                f"[Game+Net Boost] {root_cause} -> ultra-low-latency {raw_candidate:.2f} ms timer + locked DNS."
            )
        elif kw_rule is not None and not fast_drop_active:
            raw_candidate = clamp(float(kw_rule["target_ms"]), finest_ms, coarsest_ms)
            decision_why = f"[Rule '{kw_rule['pattern']}'] Matched '{fg_title[:20]}' -> {raw_candidate:.2f} ms."
        elif fast_drop_active:
            fast_floor = clamp(finest_ms, 0.25, 1.0)
            fast_ceil = clamp(max(fast_floor, 1.0), finest_ms, coarsest_ms)
            intensity = clamp((cpu_pct / 100.0) * 0.7 + (0.3 if fg_changed else 0.0), 0.0, 1.0)
            raw_candidate = fast_ceil - intensity * (fast_ceil - fast_floor)
            raw_candidate = clamp(raw_candidate, fast_floor, fast_ceil)
            decision_why = (
                f"[{active_profile}] {root_cause}. Spike/hold ({'; '.join(spike_reasons)}) -> "
                f"{fast_floor:.2f}-{fast_ceil:.2f} ms fast band ({raw_candidate:.2f} ms)."
            )
        elif precursor_active and active_profile in ("AI + Chrono-Resonance", "Gaming / Real-Time", "Audio / DSP"):
            raw_candidate = clamp(min(current_target_ms - step_size * 0.9, 1.0 if fast_target_mode else 1.5), finest_ms, coarsest_ms)
            decision_why = (
                f"[{active_profile}] Causal precursor ({causal_score:.2f}) pre-empting lag wave -> {raw_candidate:.2f} ms."
            )
        elif echo_score >= 0.75 and active_profile in ("AI + Chrono-Resonance", "Audio / DSP", "AI / Compute"):
            raw_candidate = clamp(min(current_target_ms - step_size * 0.6, cancel_target_ms), finest_ms, coarsest_ms)
            decision_why = (
                f"[{active_profile}] Echo lag-{dom_lag} ({echo_score:.2f}) -> pre-aligning at {raw_candidate:.2f} ms."
            )
        elif active_profile == "Gaming / Real-Time":
            raw_candidate = clamp(finest_ms if fast_target_mode else min(1.0, finest_ms + 0.25), finest_ms, coarsest_ms)
            decision_why = f"[{active_profile}] {profile_reason} -> low-latency {raw_candidate:.2f} ms."
        elif active_profile == "Audio / DSP":
            raw_candidate = clamp(min(0.75 if fast_target_mode else 1.0, cancel_target_ms), finest_ms, coarsest_ms)
            decision_why = f"[{active_profile}] {profile_reason} -> harmonic cadence {raw_candidate:.2f} ms."
        elif active_profile == "AI / Compute":
            raw_candidate = finest_ms + (0.25 if fast_target_mode else 0.5) if (cpu_pct >= 30.0 or predicted_pressure > 0.5) else min(1.5, coarsest_ms)
            decision_why = f"[{active_profile}] {profile_reason} -> balanced {raw_candidate:.2f} ms."
        elif active_profile == "Battery Saver":
            if predicted_pressure > 1.35 or cpu_pct >= cpu_spike_threshold:
                raw_candidate = current_target_ms - step_size * 0.4
                decision_why = f"[{active_profile}] Brief tighten due to load (CPU {cpu_pct:.1f}%)."
            else:
                raw_candidate = current_target_ms + step_size * 0.9
                decision_why = f"[{active_profile}] {profile_reason} -> relaxing toward {coarsest_ms:.2f} ms."
        else:
            if predicted_pressure > 0.75 or cone[0] > 1.0:
                raw_candidate = current_target_ms - step_size
                decision_why = (
                    f"[{active_profile}] {root_cause}. Press {predicted_pressure:.2f} / t+1 {cone[0]:.2f} "
                    f"-> tightening toward {finest_ms:.2f} ms."
                )
            elif predicted_pressure < 0.25 and self.velocity_ema_ms <= 0.15 and cone[2] < 0.55 and not bif_alert:
                if auto_recall_regime and self.best_recalled_regime() and current_target_ms > 2.5:
                    best_ms = clamp(self.best_recalled_regime()["target_ms"], finest_ms, coarsest_ms)
                    raw_candidate = clamp(current_target_ms + step_size * 0.5, finest_ms, best_ms)
                else:
                    raw_candidate = current_target_ms + step_size * 0.75
                decision_why = (
                    f"[{active_profile}] {root_cause}. Calm load (CPU {cpu_pct:.1f}%, t+3={cone[2]:.2f}) "
                    f"-> relaxing toward {coarsest_ms:.2f} ms."
                )
            else:
                raw_candidate = current_target_ms
                decision_why = (
                    f"[{active_profile}] {root_cause}. Steady deadband (press {predicted_pressure:.2f}) "
                    f"-> holding {current_target_ms:.2f} ms."
                )

        raw_candidate = clamp(raw_candidate, finest_ms, coarsest_ms)

        if not game_boost_active and not fast_drop_active and kw_rule is None and active_profile in ("AI + Chrono-Resonance", "Audio / DSP"):
            blend_w = 0.28 if fast_target_mode else 0.18
            raw_candidate = clamp((1.0 - blend_w) * raw_candidate + blend_w * cancel_target_ms, finest_ms, coarsest_ms)

        neighbors = [
            clamp(raw_candidate - 0.25, finest_ms, coarsest_ms),
            raw_candidate,
            clamp(raw_candidate + 0.25, finest_ms, coarsest_ms),
        ]
        if game_boost_active:
            neighbors = [clamp(c, finest_ms, max(finest_ms, 0.50)) for c in neighbors]
        elif fast_drop_active:
            neighbors = [clamp(c, finest_ms, max(finest_ms, 1.0)) for c in neighbors]

        fe_target, fe_val, temp_val = self.causal_thermo.free_energy_target(
            candidates=neighbors,
            finest_ms=finest_ms,
            coarsest_ms=coarsest_ms,
            excess_jitter_ms=excess_jitter_ms,
            kernel_ratio=kernel_ratio,
            entropy_index=entropy_idx,
            cpu_pct=cpu_pct,
            on_ac=on_ac,
            battery_pct=battery_pct,
            w_thermo=w["w_thermo"],
        )

        best_target = raw_candidate
        best_utility = -1e9
        for cand in neighbors:
            res_score = self.chrono_harmonic_score(cand) if snap_harmonic else 0.5
            proximity_to_coarser = (cand - finest_ms) / span
            desired_pos = 0.0 if game_boost_active else clamp(1.0 - (predicted_pressure * (0.80 if fast_target_mode else 0.65)), 0.0, 1.0)
            fit_penalty = abs(proximity_to_coarser - desired_pos)
            fe_bonus = (w["w_thermo"] * 0.35) if abs(cand - fe_target) < 0.05 else 0.0
            quar_pen = 1.2 if (auto_heal and not fast_drop_active and not game_boost_active and self._band_key(cand) in self._band_quarantine) else 0.0
            util = (w["w_resonance"] * res_score) + fe_bonus - fit_penalty - quar_pen
            if util > best_utility:
                best_utility = util
                best_target = cand

        if game_boost_active:
            best_target = clamp(best_target, finest_ms, max(finest_ms, 0.50))
        elif fast_drop_active:
            best_target = clamp(best_target, finest_ms, max(finest_ms, 1.0))

        quarantined_hit = self._tick_quarantine_and_check(best_target, excess_jitter_ms, cpu_pct) if (auto_heal and not game_boost_active) else False
        if quarantined_hit and not fast_drop_active:
            for alt in (fe_target, cancel_target_ms, clamp(best_target - 0.5, finest_ms, coarsest_ms)):
                alt_c = clamp(alt, finest_ms, coarsest_ms)
                if self._band_key(alt_c) not in self._band_quarantine:
                    best_target = alt_c
                    break

        self.update_app_profile(fg_title, best_target)

        shadow_target = (
            clamp(best_target + 0.5, finest_ms, coarsest_ms)
            if predicted_pressure > 0.5
            else clamp(best_target - 0.5, finest_ms, coarsest_ms)
        )
        active_res = self.chrono_harmonic_score(best_target)
        shadow_res = self.chrono_harmonic_score(shadow_target)
        self.last_resonance_score = active_res
        self.last_shadow_regret = round(shadow_res - active_res, 3)

        w["w_resonance"] = clamp(
            w["w_resonance"] + 0.02 * clamp(self.last_shadow_regret, -1.0, 1.0),
            0.05,
            2.0,
        )
        w["w_thermo"] = clamp(
            w["w_thermo"] + self.learning_rate * 0.25 * clamp(-self.last_shadow_regret, -1.0, 1.0),
            0.1,
            2.0,
        )

        self.history_targets.append(round(best_target, 3))
        if len(self.history_targets) > 16:
            self.history_targets = self.history_targets[-16:]

        delta_ms = best_target - current_target_ms
        if game_boost_active:
            action_summary = f"GAME+NET BOOST -> {best_target:.2f} ms (ping {ping_ms:.0f}ms)"
            next_expectation = f"Next: Locks ultra-low latency {best_target:.2f} ms & locked DNS while gaming."
        elif fast_drop_active:
            action_summary = f"FAST-DROP -> {best_target:.2f} ms (hold={self.spike_hold_remaining})"
            next_expectation = f"Next: Holds {finest_ms:.2f}-1.00 ms during spike/hold, then relaxes below {cpu_spike_threshold:.0f}% CPU."
            self.log_event("SPIKE-DROP", f"{best_target:.2f} ms ({spike_reasons[0]})")
        elif abs(best_target - coarsest_ms) < 0.02 and delta_ms >= 0:
            action_summary = f"IDLE CEILING ({best_target:.2f} ms)"
            next_expectation = f"Next: Parks at {coarsest_ms:.2f} ms while idle; drops on spike."
        elif abs(best_target - finest_ms) < 0.02 and delta_ms <= 0:
            action_summary = f"SPEED FLOOR ({best_target:.2f} ms)"
            next_expectation = f"Next: Holds {finest_ms:.2f} ms under load; relaxes when calm."
        elif delta_ms > 0.005:
            action_summary = f"RELAXING -> {best_target:.2f} ms (+{delta_ms:.2f} ms)"
            next_expectation = f"Next: Glides toward {coarsest_ms:.2f} ms while steady."
        elif delta_ms < -0.005:
            action_summary = f"TIGHTENING -> {best_target:.2f} ms ({delta_ms:.2f} ms)"
            next_expectation = f"Next: Tightens toward {finest_ms:.2f} ms until load settles."
        else:
            action_summary = f"HOLDING {best_target:.2f} ms"
            next_expectation = f"Next: Holds {best_target:.2f} ms until load or jitter shifts."

        plain_explanation = (
            f"Action: {action_summary} [{chosen_hyp} | F:{fe_val:.2f} | Bif:{bif_idx:.2f} | Echo:{echo_score:.2f}]\n"
            f"Why: {decision_why}\n"
            f"{next_expectation}"
        )

        recalled = self.best_recalled_regime()
        recall_str = (
            f"mem={recalled['target_ms']:.2f}ms@{recalled['jitter_ms']:.2f}ms"
            if recalled
            else "mem=none"
        )
        nn_tag = f"KerasNN(/{self.neural_forecaster.fit_every_n_ticks}t)" if self.neural_forecaster.enabled else "HeuristicNN"
        pwr_tag = "AC" if on_ac else f"BAT({battery_pct}%)"
        q_bands = ",".join(sorted(self._band_quarantine.keys())) or "none"

        cot_lines = [
            f"1. Telemetry: CPU={cpu_pct:.1f}% ({cpu_delta:+.1f}%), kRatio={kernel_ratio:.2f}, RAM={mem_load_pct:.0f}%, {pwr_tag}, idle={input_idle_ms}ms",
            f"2. Causal Pre-Cursor: score={causal_score:.2f}, active={precursor_active}, inputBurst={input_burst}, fgChg={fg_changed}, lag={[round(x,2) for x in self.causal_thermo.lag_weights]}",
            f"3. Kalman & Ledger: jit={excess_jitter_ms:.2f}ms [KF={kf_pos:.2f}, v={kf_vel:+.2f}, a={self.accel_ema_ms:+.2f}], ent={entropy_idx:.2f}, ph={phase_key}({phase_hits})",
            f"4. Bifurcation & Echo: bifIdx={bif_idx:.2f} (alert={bif_alert}), echo={echo_score:.2f}@lag{dom_lag}",
            f"5. Free-Energy (F=U-TS): F={fe_val:.2f}, U={self.causal_thermo.last_internal_u:.2f}, T={temp_val:.2f}, S={entropy_idx:.2f}, feTarget={fe_target:.2f}ms",
            f"6. Quantum Lattice: coh={coherence_score:.2f}, cancel={cancel_target_ms:.2f}ms, res={active_res:.2f}",
            f"7. Forecast Cone [t+1..t+5]: {cone} | press={predicted_pressure:.2f} ({nn_tag}={neural_hint:.2f})",
            f"8. App, Exe & Net: fg='{fg_title[:16]}' ({fg_exe or 'n/a'}) | dns='{locked_dns or 'auto'}' ping={ping_ms:.0f}ms/jit{net_jitter_ms:.1f}ms/loss{loss_pct:.0f}% | boost={game_boost_active} | {recall_str}",
            f"9. Tournament: '{chosen_hyp}' (pre={hypotheses['Causal Pre-Emption']:.2f}, rt={hypotheses['Spike/RT Burst']:.2f}, hrm={hypotheses['Harmonic Cruise']:.2f}, thm={hypotheses['Thermal/Battery Drift']:.2f})",
            f"10. Shadow Twin: target={best_target:.2f}ms vs shadow={shadow_target:.2f}ms | regret={self.last_shadow_regret:+.2f} (streak={self._pos_regret_streak})",
            f"11. 7-Weight & LR: lr={self.learning_rate:.3f} | w=[jit={w['w_jitter']:.2f}, trd={w['w_trend']:.2f}, bst={w['w_burst']:.2f}, res={w['w_resonance']:.2f}, cau={w['w_causal']:.2f}, thm={w['w_thermo']:.2f}, ech={w['w_echo']:.2f}]",
            f"12. Self-Heal & Quar: {'; '.join(healed_notes) if healed_notes else 'Nominal'} | quar=[{q_bands}] | hold={self.spike_hold_remaining}",
            f"13. Harmony & Grid: snap={'ON' if snap_harmonic else 'OFF'}, fast={'ON' if fast_target_mode else 'OFF'}, profile={active_profile} ({'auto' if auto_profile else 'man'})",
            f"14. Safety Envelope: bounds=[{finest_ms:.2f}..{coarsest_ms:.2f}ms], drift={drift_ms:.2f}ms, fallback=Factory",
        ]
        self.last_cot_steps = cot_lines

        return {
            "next_target_ms": round(best_target, 3),
            "active_profile": active_profile,
            "coherence_score": coherence_score,
            "plain_explanation": plain_explanation,
            "cot_text": "\n".join(cot_lines),
            "predicted_pressure": predicted_pressure,
            "forecast_cone": cone,
            "resonance_score": active_res,
            "shadow_regret": self.last_shadow_regret,
            "cpu_pct": cpu_pct,
            "fg_title": fg_title,
            "fg_exe": fg_exe,
            "hwnd": int(activity_info.get("hwnd", 0) or 0),
        }


class AITimerPolicyGUI:
    def __init__(self, root: tk.Tk, autostart_ai: bool = False):
        self.root = root
        self.root.title("TAC-TIMER // Chrono-Predictive AI Scheduler Console [ADMIN]")
        self.root.geometry("760x790")
        self.root.minsize(660, 580)
        self.root.resizable(True, True)

        self.active_request = False
        self.last_requested_100ns = 0
        self.mm_period_active_ms = 0
        self.ai_enabled = False
        self.ai_timer_id = None
        self.collab_timer_id = None
        self.ai_target_ms = 1.0
        self.simulate_failure_next = False
        self.recovered_from_crash = False
        self.crash_info_text = ""
        self._opt_running = False
        self._sample_running = False
        self._collab_running = False
        self._dns_scan_running = False
        self._was_in_game = False
        self._tick_counter = 0
        self._last_net_sample = {"host": "1.1.1.1", "ping_ms": 0.0, "jitter_ms": 0.0, "loss_pct": 0.0, "quality": "READY"}
        self.last_dialogue_summary = "Waiting for automatic critic <-> engine dialogue..."

        self.cpu_series = []
        self.target_ms_series = []
        self.coherence_series = []

        self.engine = ChronoPredictiveEngine()
        self.dialogue = CollaborativeDialogueEngine()
        self.activity_monitor = WindowsActivityMonitor()
        self.net_monitor = NetworkSignalMonitor()
        self.dns_selector = DnsAutoSelector(self.net_monitor)
        self.game_booster = GameNetBooster()
        self.saved_reboot_memory = self._load_reboot_memory()

        self.min_res_100ns = wintypes.ULONG(156250)
        self.max_res_100ns = wintypes.ULONG(5000)
        self.cur_res_100ns = wintypes.ULONG(0)

        self._check_previous_session_crash()
        self.query_resolution()
        self._build_ui()
        self._apply_loaded_reboot_memory_if_safe()
        self.refresh_status()

        if self.recovered_from_crash:
            self.apply_factory_fallback(reason=self.crash_info_text)

        should_autostart = bool(autostart_ai) or bool(
            self.saved_reboot_memory.get("auto_start_ai", True) and not self.recovered_from_crash
        )
        if should_autostart and not self.ai_enabled:
            self.ai_toggle_var.set(True)
            self.toggle_ai_mode()

        self._schedule_auto_collaboration(delay_ms=1200)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def _get_effective_finest_ms(self) -> float:
        hw_finest = ns100_to_ms(self.max_res_100ns.value) if self.max_res_100ns.value else 0.5
        return max(0.25, min(0.50, hw_finest)) if hw_finest > 0 else 0.25

    def sync_boost_button_visual(self):
        """Lights up the Boost Now button whenever Game & Net Boost is active (auto or manual)."""
        if not hasattr(self, "boost_now_btn"):
            return
        if self.game_booster.active:
            self.boost_now_btn.configure(
                text="● BOOSTED",
                bg="#16a34a",
                fg="#ffffff",
                activebackground="#15803d",
                activeforeground="#ffffff",
                relief="sunken",
            )
        else:
            self.boost_now_btn.configure(
                text="Boost Now",
                bg="#1e293b",
                fg="#e2e8f0",
                activebackground="#334155",
                activeforeground="#ffffff",
                relief="raised",
            )

    def _set_ping_host_display(self, host_ip: str):
        if hasattr(self, "ping_host_entry"):
            self.ping_host_entry.delete(0, "end")
            self.ping_host_entry.insert(0, host_ip)

    def _schedule_auto_collaboration(self, delay_ms: int = 4500):
        if self.collab_timer_id is not None:
            self.root.after_cancel(self.collab_timer_id)
            self.collab_timer_id = None
        self.collab_timer_id = self.root.after(delay_ms, self._auto_collab_tick)

    def _auto_collab_tick(self):
        self.collab_timer_id = None
        self.trigger_collaboration_async(log_entry=False)
        self._schedule_auto_collaboration(delay_ms=4500)

    def _set_collab_lamp(self, active: bool, text: str | None = None):
        if hasattr(self, "collab_lamp_lbl"):
            if active:
                self.collab_lamp_lbl.configure(
                    text=text or "● CRITIC <-> ENGINE LIVE",
                    foreground="#f59e0b",
                )
            else:
                self.collab_lamp_lbl.configure(
                    text=text or "○ CRITIC <-> ENGINE SYNCED",
                    foreground="#10b981",
                )

    def _record_telemetry_point(self, cpu_pct: float, target_ms: float, coherence: float):
        self.cpu_series.append(clamp(float(cpu_pct), 0.0, 100.0))
        self.target_ms_series.append(float(target_ms))
        self.coherence_series.append(clamp(float(coherence), 0.0, 1.0))
        if len(self.cpu_series) > 60:
            self.cpu_series = self.cpu_series[-60:]
            self.target_ms_series = self.target_ms_series[-60:]
            self.coherence_series = self.coherence_series[-60:]
        self.redraw_telemetry_graph()

    def redraw_telemetry_graph(self):
        if not hasattr(self, "telemetry_canvas"):
            return
        canvas = self.telemetry_canvas
        canvas.delete("all")

        w = max(240, canvas.winfo_width())
        h = max(140, canvas.winfo_height())

        pad_l, pad_r, pad_t, pad_b = 38, 12, 24, 22
        plot_w = max(20, w - pad_l - pad_r)
        plot_h = max(20, h - pad_t - pad_b)

        canvas.create_rectangle(0, 0, w, h, fill="#0f172a", outline="")
        canvas.create_rectangle(
            pad_l, pad_t, pad_l + plot_w, pad_t + plot_h,
            fill="#111827", outline="#334155"
        )

        for frac, lbl in ((0.0, "100%"), (0.5, "50%"), (1.0, "0%")):
            y = pad_t + frac * plot_h
            if 0.0 < frac < 1.0:
                canvas.create_line(pad_l, y, pad_l + plot_w, y, fill="#1e293b", dash=(3, 3))
            canvas.create_text(
                pad_l - 6, y, text=lbl, anchor="e", fill="#94a3b8", font=("Consolas", 7)
            )

        finest_ms = self._get_effective_finest_ms()
        coarsest_ms = max(finest_ms + 0.5, ns100_to_ms(self.min_res_100ns.value))
        span_ms = max(0.25, coarsest_ms - finest_ms)

        def _plot_line(values, norm_fn, color):
            n = len(values)
            if n == 0:
                return
            pts = []
            for i, val in enumerate(values):
                x = pad_l if n == 1 else pad_l + (i / (n - 1)) * plot_w
                norm = clamp(norm_fn(val), 0.0, 1.0)
                y = pad_t + (1.0 - norm) * plot_h
                pts.extend([x, y])
            if len(pts) >= 4:
                canvas.create_line(*pts, fill=color, width=2, smooth=False)
            else:
                px, py = pts[0], pts[1]
                canvas.create_oval(px - 3, py - 3, px + 3, py + 3, fill=color, outline="")

        _plot_line(self.cpu_series, lambda v: v / 100.0, "#38bdf8")
        _plot_line(self.target_ms_series, lambda v: (v - finest_ms) / span_ms, "#f59e0b")
        _plot_line(self.coherence_series, lambda v: v, "#34d399")

        cur_cpu = self.cpu_series[-1] if self.cpu_series else self.activity_monitor.last_cpu_pct
        cur_ms = self.target_ms_series[-1] if self.target_ms_series else float(self.res_ms_var.get())
        cur_coh = self.coherence_series[-1] if self.coherence_series else self.engine.quantum_lattice.last_coherence

        legend_str = (
            f"■ CPU {cur_cpu:.1f}%   "
            f"■ Timer {cur_ms:.2f}ms   "
            f"■ Coh {cur_coh:.2f}"
        )
        canvas.create_text(
            pad_l + 4, 12, text=legend_str, anchor="w", fill="#e2e8f0", font=("Consolas", 8, "bold")
        )
        canvas.create_text(
            pad_l, h - 9,
            text=f"Samples: {len(self.cpu_series)}/60 | Timer scale: {finest_ms:.2f}..{coarsest_ms:.2f} ms",
            anchor="w", fill="#94a3b8", font=("Consolas", 7)
        )

    def _build_collab_snapshot(self) -> dict:
        best = self.engine.best_recalled_regime()
        finest_ms = self._get_effective_finest_ms()
        coarsest_ms = max(finest_ms + 0.5, ns100_to_ms(self.min_res_100ns.value))
        return {
            "jitter_history": list(self.engine.jitter_history[-20:]),
            "events": list(self.engine.event_log[-25:]),
            "cot_steps": list(self.engine.last_cot_steps),
            "entropy_index": self.engine.phase_ledger.entropy_index,
            "spike_streak": self.engine.spike_streak,
            "spike_hold_remaining": self.engine.spike_hold_remaining,
            "active_profile": self.strategy_var.get() if hasattr(self, "strategy_var") else "AI + Chrono-Resonance",
            "recalled_regime": dict(best) if best else None,
            "hold_ticks": int(round(float(self.hold_ticks_var.get()))) if hasattr(self, "hold_ticks_var") else 3,
            "target_ms": float(self.res_ms_var.get()) if hasattr(self, "res_ms_var") else 1.0,
            "finest_ms": finest_ms,
            "coarsest_ms": coarsest_ms,
            "predicted_pressure": self.engine.last_predicted_pressure,
            "causal_score": self.engine.causal_thermo.last_causal_score,
            "free_energy": self.engine.causal_thermo.last_free_energy,
            "bifurcation_index": self.engine.bifurcation_echo.last_bifurcation_index,
            "echo_score": self.engine.bifurcation_echo.last_echo_score,
            "ping_ms": self._last_net_sample.get("ping_ms", 0.0),
            "net_jitter_ms": self._last_net_sample.get("jitter_ms", 0.0),
            "loss_pct": self._last_net_sample.get("loss_pct", 0.0),
            "game_boost_active": self.game_booster.active,
            "locked_dns": self.dns_selector.locked_dns or "",
        }

    def trigger_collaboration_async(self, log_entry: bool = False):
        if self._collab_running or not hasattr(self, "critic_var"):
            return
        self._collab_running = True
        self._set_collab_lamp(True, "● CRITIC <-> ENGINE TALKING")
        self.critic_var.set("Critic <-> Engine: Exchanging good/bad notes in background...")
        snapshot = self._build_collab_snapshot()

        def worker():
            try:
                time.sleep(0.10)
                exchange = self.dialogue.exchange(snapshot)
                self.root.after(0, lambda: self._on_collaboration_done(exchange, None, log_entry))
            except Exception as exc:
                self.root.after(0, lambda: self._on_collaboration_done(None, str(exc), log_entry))

        threading.Thread(target=worker, daemon=True).start()

    def _on_collaboration_done(self, exchange, err, log_entry: bool):
        self._collab_running = False
        if not hasattr(self, "critic_var"):
            return
        if err or not exchange:
            self._set_collab_lamp(False, "○ CRITIC <-> ENGINE ERR")
            self.critic_var.set(f"Critic <-> Engine: Unavailable ({err or 'no exchange'})")
            return
        self._set_collab_lamp(False, "○ CRITIC <-> ENGINE SYNCED")
        self.last_dialogue_summary = exchange["summary_line"]
        self.critic_var.set(exchange["transcript"])
        if log_entry:
            self.engine.log_event("DIALOGUE", f"{exchange['good']} | {exchange['bad']} | {exchange['reply']}")
            self._refresh_aux_views()

    def _parse_rules_text(self, raw_text: str) -> list:
        parsed = []
        for line in (raw_text or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(":")]
            pattern = parts[0]
            if not pattern:
                continue
            t_ms = 0.5
            p_idx = FACTORY_DEFAULT_PRIORITY_IDX
            if len(parts) >= 2:
                try:
                    t_ms = clamp(float(parts[1]), 0.25, 15.625)
                except ValueError:
                    t_ms = 0.5
            if len(parts) >= 3:
                p_str = parts[2]
                if p_str in PRIORITY_NAME_TO_IDX:
                    p_idx = PRIORITY_NAME_TO_IDX[p_str]
                else:
                    for name, idx in PRIORITY_NAME_TO_IDX.items():
                        if name.lower() == p_str.lower():
                            p_idx = idx
                            break
            parsed.append({"pattern": pattern, "target_ms": round(t_ms, 2), "priority_idx": p_idx})
        return parsed

    def _apply_keyword_rules_from_ui(self):
        if hasattr(self, "kw_rules_entry"):
            self.engine.keyword_rules = self._parse_rules_text(self.kw_rules_entry.get())
            self._save_reboot_memory()
            self.engine.log_event("RULES", f"Loaded {len(self.engine.keyword_rules)} keyword rule(s)")
            self._refresh_aux_views()

    def _apply_win11_throttling_toggle(self):
        disable_throttling = bool(self.win11_ignore_throttle_var.get()) if hasattr(self, "win11_ignore_throttle_var") else True
        ok = set_win11_ignore_timer_throttling(disable_throttling)
        self._save_reboot_memory()
        self.engine.log_event("WIN11-TMR", f"Timer-throttling guard={'ON' if disable_throttling else 'OFF'} ({'ok' if ok else 'n/a'})")
        self._refresh_aux_views()

    def _engage_game_boost_with_dns_async(self, reason_tag: str = "Manual"):
        if self._dns_scan_running:
            return
        self._dns_scan_running = True
        self.game_boost_var.set(True)
        if hasattr(self, "boost_now_btn"):
            self.boost_now_btn.configure(text="SCANNING DNS...", bg="#d97706", fg="#ffffff")
        if hasattr(self, "net_stats_var"):
            self.net_stats_var.set("Scanning DNS resolvers (1.1.1.1 / 8.8.8.8 / 9.9.9.9 / OpenDNS)...")

        fg_title = self.activity_monitor.last_fg_title or ""
        fg_exe = self.activity_monitor.last_fg_exe or ""
        hwnd = self.activity_monitor.last_hwnd_int

        def worker():
            try:
                best_ip, best_ping, adapters = self.dns_selector.lock_best_for_game()
                status_txt = self.game_booster.engage(
                    game_title=fg_title,
                    game_exe=fg_exe,
                    locked_dns=best_ip,
                )
                self.root.after(
                    0,
                    lambda: self._on_game_dns_boost_ready(
                        best_ip, best_ping, adapters, status_txt, reason_tag, hwnd
                    ),
                )
            except Exception as exc:
                self.root.after(0, lambda: self._on_game_dns_boost_err(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_game_dns_boost_ready(
        self,
        best_ip: str,
        best_ping: float,
        adapters: list,
        status_txt: str,
        reason_tag: str,
        hwnd: int,
    ):
        self._dns_scan_running = False
        self._set_ping_host_display(best_ip)
        self._last_net_sample["host"] = best_ip
        self._last_net_sample["ping_ms"] = best_ping

        finest_ms = self._get_effective_finest_ms()
        self.res_ms_var.set(round(finest_ms, 2))
        self.on_timer_slider_change(self.res_ms_var.get())
        self._set_timer_resolution_ns100(ms_to_ns100(finest_ms))
        self.prio_index_var.set(4)
        self.on_priority_slider_change(4)
        self._set_priority_index(4)
        if hwnd:
            bind_foreground_process_priority(hwnd, 4)
        if "Gaming / Real-Time" in STRATEGY_PROFILES:
            self.strategy_var.set("Gaming / Real-Time")

        self.sync_boost_button_visual()
        nic_info = ",".join(adapters) if adapters else "PingHost-Locked"
        self.engine.log_event(
            "GAME-DNS",
            f"[{reason_tag}] Locked DNS {best_ip} ({best_ping:.1f}ms) on [{nic_info}] | {status_txt}",
        )
        self.why_var.set(
            f"Action: Game & Net Boost ACTIVE ({finest_ms:.2f} ms, High priority, DNS {best_ip}).\n"
            f"Why: {reason_tag} scan selected fastest DNS {best_ip} ({best_ping:.1f} ms) & engaged {status_txt}.\n"
            f"Next: Holding DNS steady during gameplay and monitoring latency."
        )
        self._save_reboot_memory()
        self.refresh_status()
        self._refresh_aux_views()
        self.trigger_collaboration_async(log_entry=False)

    def _on_game_dns_boost_err(self, err_msg: str):
        self._dns_scan_running = False
        status_txt = self.game_booster.engage(
            game_title=self.activity_monitor.last_fg_title,
            game_exe=self.activity_monitor.last_fg_exe,
        )
        self.sync_boost_button_visual()
        self.engine.log_event("GAME-BOOST", f"Engaged ({status_txt}; DNS note: {err_msg})")
        self.refresh_status()
        self._refresh_aux_views()

    def _disengage_game_boost(self, reason_tag: str = "Released"):
        self.game_boost_var.set(False)
        self.dns_selector.release_to_dhcp()
        status_txt = self.game_booster.disengage()
        self.sync_boost_button_visual()
        self.engine.log_event("GAME-BOOST", f"[{reason_tag}] {status_txt} (DNS restored to DHCP)")
        self._save_reboot_memory()
        self.refresh_status()
        self._refresh_aux_views()

    def _on_game_boost_toggle(self):
        if bool(self.game_boost_var.get()):
            self._engage_game_boost_with_dns_async(reason_tag="Manual")
        else:
            self._disengage_game_boost(reason_tag="Manual Off")

    def _load_reboot_memory(self) -> dict:
        if not REBOOT_MEMORY_FILE.exists():
            return {}
        try:
            data = json.loads(REBOOT_MEMORY_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_reboot_memory(self):
        if hasattr(self, "remember_reboot_var") and not self.remember_reboot_var.get():
            return
        kw_raw = self.kw_rules_entry.get() if hasattr(self, "kw_rules_entry") else ""
        ping_host = self.ping_host_entry.get().strip() if hasattr(self, "ping_host_entry") else "1.1.1.1"
        payload = {
            "updated_at": datetime.now().isoformat(),
            "remember_on_reboot": bool(self.remember_reboot_var.get()) if hasattr(self, "remember_reboot_var") else True,
            "auto_start_ai": bool(self.auto_start_ai_var.get()) if hasattr(self, "auto_start_ai_var") else True,
            "fast_target_mode": bool(self.fast_target_var.get()) if hasattr(self, "fast_target_var") else True,
            "game_boost_mode": bool(self.game_boost_var.get()) if hasattr(self, "game_boost_var") else False,
            "auto_game_boost": bool(self.auto_game_boost_var.get()) if hasattr(self, "auto_game_boost_var") else True,
            "ping_host": ping_host or "1.1.1.1",
            "auto_heal": bool(self.auto_heal_var.get()) if hasattr(self, "auto_heal_var") else True,
            "use_default_fallback": bool(self.use_default_fallback_var.get()) if hasattr(self, "use_default_fallback_var") else True,
            "auto_watch_recover": bool(self.auto_watch_var.get()) if hasattr(self, "auto_watch_var") else False,
            "auto_export_on_fallback": bool(self.auto_export_fb_var.get()) if hasattr(self, "auto_export_fb_var") else False,
            "spike_auto_drop": bool(self.spike_drop_var.get()) if hasattr(self, "spike_drop_var") else True,
            "auto_profile": bool(self.auto_profile_var.get()) if hasattr(self, "auto_profile_var") else True,
            "auto_recall_regime": bool(self.auto_recall_var.get()) if hasattr(self, "auto_recall_var") else True,
            "auto_bayes": bool(self.auto_bayes_var.get()) if hasattr(self, "auto_bayes_var") else False,
            "snap_harmonic": bool(self.snap_harmonic_var.get()) if hasattr(self, "snap_harmonic_var") else True,
            "bind_fg_priority": bool(self.bind_fg_prio_var.get()) if hasattr(self, "bind_fg_prio_var") else True,
            "win11_ignore_throttle": bool(self.win11_ignore_throttle_var.get()) if hasattr(self, "win11_ignore_throttle_var") else True,
            "keyword_rules_raw": kw_raw,
            "keyword_rules": self.engine.keyword_rules,
            "ai_tick_ms": int(round(float(self.ai_tick_ms_var.get()))) if hasattr(self, "ai_tick_ms_var") else 1000,
            "cpu_spike_threshold": float(self.cpu_thresh_var.get()) if hasattr(self, "cpu_thresh_var") else 55.0,
            "spike_hold_ticks": int(round(float(self.hold_ticks_var.get()))) if hasattr(self, "hold_ticks_var") else 3,
            "strategy_mode": self.strategy_var.get() if hasattr(self, "strategy_var") else "AI + Chrono-Resonance",
            "aggressiveness": float(self.aggr_var.get()) if hasattr(self, "aggr_var") else 1.25,
            "target_ms": float(self.res_ms_var.get()) if hasattr(self, "res_ms_var") else 0.50,
            "priority_idx": int(self.prio_index_var.get()) if hasattr(self, "prio_index_var") else FACTORY_DEFAULT_PRIORITY_IDX,
            "weights": self.engine.weights,
            "lag_weights": self.engine.causal_thermo.lag_weights,
            "regime_vault": self.engine.regime_vault,
            "phase_spikes": self.engine.phase_ledger.phase_spikes,
            "app_profiles": self.engine.app_profiles,
            "synaptic_weights": self.engine.quantum_lattice.synaptic_weights,
        }
        try:
            REBOOT_MEMORY_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _clear_reboot_memory(self):
        try:
            REBOOT_MEMORY_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        self.saved_reboot_memory = {}
        self.engine.regime_vault.clear()
        self.engine.phase_ledger.phase_spikes.clear()
        self.engine.app_profiles.clear()
        self.engine._band_quarantine.clear()
        self.engine.quantum_lattice.synaptic_weights = {h: 1.0 for h in HARMONIC_GRID_MS}
        self.engine.causal_thermo.lag_weights = [0.45, 0.30, 0.15, 0.10]
        self.engine.log_event("MEMORY", "Cleared saved reboot memory")
        self.why_var.set(
            "Action: Cleared reboot memory, profiles, rules & lattice.\n"
            "Why: Reset requested.\n"
            "Next: Adapting fresh from live telemetry."
        )
        self._refresh_aux_views()

    def _apply_loaded_reboot_memory_if_safe(self):
        mem = self.saved_reboot_memory
        if not mem or self.recovered_from_crash:
            return
        if not mem.get("remember_on_reboot", True):
            return

        weights = mem.get("weights")
        if isinstance(weights, dict):
            for k in ALL_WEIGHT_KEYS:
                if k in weights:
                    try:
                        self.engine.weights[k] = float(weights[k])
                    except (TypeError, ValueError):
                        pass

        lag_w = mem.get("lag_weights")
        if isinstance(lag_w, list) and len(lag_w) == 4:
            try:
                self.engine.causal_thermo.lag_weights = [clamp(float(x), 0.05, 1.2) for x in lag_w]
            except (TypeError, ValueError):
                pass

        if isinstance(mem.get("keyword_rules"), list):
            self.engine.keyword_rules = list(mem["keyword_rules"])
        if "keyword_rules_raw" in mem and hasattr(self, "kw_rules_entry"):
            self.kw_rules_entry.delete(0, "end")
            self.kw_rules_entry.insert(0, str(mem["keyword_rules_raw"]))

        if "ping_host" in mem and hasattr(self, "ping_host_entry"):
            host_val = str(mem["ping_host"] or "1.1.1.1").strip()
            self.net_monitor.host = host_val
            self._set_ping_host_display(host_val)

        if "auto_game_boost" in mem and hasattr(self, "auto_game_boost_var"):
            self.auto_game_boost_var.set(bool(mem["auto_game_boost"]))

        if "game_boost_mode" in mem and hasattr(self, "game_boost_var"):
            gb = bool(mem["game_boost_mode"])
            self.game_boost_var.set(gb)
            if gb:
                self._engage_game_boost_with_dns_async(reason_tag="Startup-Restore")

        vault = mem.get("regime_vault")
        if isinstance(vault, list):
            self.engine.regime_vault = vault[:10]

        phase_spikes = mem.get("phase_spikes")
        if isinstance(phase_spikes, dict):
            self.engine.phase_ledger.phase_spikes = dict(phase_spikes)

        app_profiles = mem.get("app_profiles")
        if isinstance(app_profiles, dict):
            self.engine.app_profiles = dict(app_profiles)

        syn_w = mem.get("synaptic_weights")
        if isinstance(syn_w, dict):
            for h in HARMONIC_GRID_MS:
                val = syn_w.get(str(h), syn_w.get(h))
                if val is not None:
                    try:
                        self.engine.quantum_lattice.synaptic_weights[h] = float(val)
                    except (TypeError, ValueError):
                        pass

        if "auto_start_ai" in mem and hasattr(self, "auto_start_ai_var"):
            self.auto_start_ai_var.set(bool(mem["auto_start_ai"]))

        if "fast_target_mode" in mem and hasattr(self, "fast_target_var"):
            self.fast_target_var.set(bool(mem["fast_target_mode"]))

        if "auto_heal" in mem and hasattr(self, "auto_heal_var"):
            self.auto_heal_var.set(bool(mem["auto_heal"]))

        if "auto_export_on_fallback" in mem and hasattr(self, "auto_export_fb_var"):
            self.auto_export_fb_var.set(bool(mem["auto_export_on_fallback"]))

        if "snap_harmonic" in mem and hasattr(self, "snap_harmonic_var"):
            self.snap_harmonic_var.set(bool(mem["snap_harmonic"]))

        if "bind_fg_priority" in mem and hasattr(self, "bind_fg_prio_var"):
            self.bind_fg_prio_var.set(bool(mem["bind_fg_priority"]))

        if "win11_ignore_throttle" in mem and hasattr(self, "win11_ignore_throttle_var"):
            self.win11_ignore_throttle_var.set(bool(mem["win11_ignore_throttle"]))
            if self.win11_ignore_throttle_var.get():
                set_win11_ignore_timer_throttling(True)

        if "ai_tick_ms" in mem and hasattr(self, "ai_tick_ms_var"):
            try:
                tick = int(clamp(float(mem["ai_tick_ms"]), 250.0, 5000.0))
                self.ai_tick_ms_var.set(tick)
                self.ai_tick_label_var.set(f"{tick}ms")
            except (TypeError, ValueError):
                pass

        if "use_default_fallback" in mem and hasattr(self, "use_default_fallback_var"):
            self.use_default_fallback_var.set(bool(mem["use_default_fallback"]))

        if "spike_auto_drop" in mem and hasattr(self, "spike_drop_var"):
            self.spike_drop_var.set(bool(mem["spike_auto_drop"]))

        if "auto_profile" in mem and hasattr(self, "auto_profile_var"):
            self.auto_profile_var.set(bool(mem["auto_profile"]))
            self._sync_profile_combo_state()

        if "auto_recall_regime" in mem and hasattr(self, "auto_recall_var"):
            self.auto_recall_var.set(bool(mem["auto_recall_regime"]))

        if "auto_bayes" in mem and hasattr(self, "auto_bayes_var"):
            self.auto_bayes_var.set(bool(mem["auto_bayes"]))

        if "cpu_spike_threshold" in mem and hasattr(self, "cpu_thresh_var"):
            try:
                th = clamp(float(mem["cpu_spike_threshold"]), 15.0, 95.0)
                self.cpu_thresh_var.set(th)
                self.cpu_thresh_label_var.set(f"{th:.0f}%")
            except (TypeError, ValueError):
                pass

        if "spike_hold_ticks" in mem and hasattr(self, "hold_ticks_var"):
            try:
                ht = int(clamp(float(mem["spike_hold_ticks"]), 0.0, 6.0))
                self.hold_ticks_var.set(ht)
                self.hold_ticks_label_var.set(f"{ht}t")
            except (TypeError, ValueError):
                pass

        if "strategy_mode" in mem and mem["strategy_mode"] in STRATEGY_PROFILES:
            self.strategy_var.set(mem["strategy_mode"])

        if "aggressiveness" in mem:
            try:
                aggr = clamp(float(mem["aggressiveness"]), 0.3, 2.0)
                self.aggr_var.set(aggr)
                self.aggr_label_var.set(f"{aggr:.2f}x")
            except (TypeError, ValueError):
                pass

        if "priority_idx" in mem and hasattr(self, "prio_index_var"):
            try:
                p_idx = int(clamp(float(mem["priority_idx"]), 0.0, float(len(PRIORITY_LEVELS) - 1)))
                self.prio_index_var.set(p_idx)
                self.on_priority_slider_change(p_idx)
            except (TypeError, ValueError):
                pass

        if "target_ms" in mem:
            try:
                finest_ms = self._get_effective_finest_ms()
                coarsest_ms = max(finest_ms + 0.5, ns100_to_ms(self.min_res_100ns.value))
                t_ms = clamp(float(mem["target_ms"]), finest_ms, coarsest_ms)
                self.res_ms_var.set(round(t_ms, 2))
                self.on_timer_slider_change(self.res_ms_var.get())
            except (TypeError, ValueError):
                pass

        self.sync_boost_button_visual()
        self.engine.log_event("REBOOT-MEM", "Restored saved settings, gaming/DNS state, 7 weights & rules")

    def _check_previous_session_crash(self):
        if not SESSION_STATE_FILE.exists():
            return
        try:
            data = json.loads(SESSION_STATE_FILE.read_text(encoding="utf-8"))
            prev_pid = data.get("pid", "unknown")
            prev_mode = data.get("mode", "custom")
            self.recovered_from_crash = True
            self.crash_info_text = (
                f"Unclean shutdown detected from PID {prev_pid} ({prev_mode})"
            )
        except Exception:
            self.recovered_from_crash = True
            self.crash_info_text = "Corrupt or unclosed session file detected"
        finally:
            try:
                SESSION_STATE_FILE.unlink(missing_ok=True)
            except OSError:
                pass

    def _write_session_heartbeat(self, mode: str):
        payload = {
            "pid": os.getpid(),
            "mode": mode,
            "updated_at": time.time(),
        }
        try:
            SESSION_STATE_FILE.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass

    def _clear_session_heartbeat(self):
        try:
            SESSION_STATE_FILE.unlink(missing_ok=True)
        except OSError:
            pass

    def query_resolution(self):
        status = ntdll.NtQueryTimerResolution(
            ctypes.byref(self.min_res_100ns),
            ctypes.byref(self.max_res_100ns),
            ctypes.byref(self.cur_res_100ns),
        )
        if status != STATUS_SUCCESS:
            raise OSError(f"NtQueryTimerResolution failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}")

    def _sync_profile_combo_state(self):
        if hasattr(self, "strategy_combo") and hasattr(self, "auto_profile_var"):
            self.strategy_combo.configure(
                state="disabled" if self.auto_profile_var.get() else "readonly"
            )

    def _build_ui(self):
        root_pad = ttk.Frame(self.root, padding=8)
        root_pad.pack(fill="both", expand=True)

        # --- TOP STATUS HEADER ---
        top_bar = ttk.LabelFrame(root_pad, text="SECTOR 01 // TELEMETRY & STATUS [ELEVATED ADMIN]")
        top_bar.pack(fill="x", pady=(0, 6))

        status_grid = ttk.Frame(top_bar, padding=6)
        status_grid.pack(fill="x")
        for col in range(6):
            status_grid.columnconfigure(col, weight=1)

        self.pill_sys_var = tk.StringVar(value="SYS: MANUAL")
        self.pill_prof_var = tk.StringVar(value="PROF: AUTO")
        self.pill_timer_var = tk.StringVar(value="TMR: --")
        self.pill_cpu_var = tk.StringVar(value="CPU: --")
        self.pill_ram_var = tk.StringVar(value="RAM: --")
        self.pill_net_var = tk.StringVar(value="NET: --")

        for idx, var in enumerate([
            self.pill_sys_var,
            self.pill_prof_var,
            self.pill_timer_var,
            self.pill_cpu_var,
            self.pill_ram_var,
            self.pill_net_var,
        ]):
            ttk.Label(
                status_grid,
                textvariable=var,
                font=("Consolas", 8, "bold"),
                anchor="w",
            ).grid(row=0, column=idx, sticky="ew", padx=3)

        self.fg_bar_var = tk.StringVar(value="FG: (idle)  |  F: 0.00  |  REQ: Default  |  FB-DEF: ON")
        ttk.Label(
            top_bar,
            textvariable=self.fg_bar_var,
            font=("Consolas", 8),
            anchor="w",
        ).pack(fill="x", padx=9, pady=(0, 5))

        # --- MULTI-TAB WORKSPACE ---
        main_nb = ttk.Notebook(root_pad)
        main_nb.pack(fill="both", expand=True, pady=(0, 6))

        tab_console = ttk.Frame(main_nb, padding=6)
        tab_guard = ttk.Frame(main_nb, padding=6)
        tab_memory = ttk.Frame(main_nb, padding=6)
        tab_diag = ttk.Frame(main_nb, padding=6)

        main_nb.add(tab_console, text="Main Console")
        main_nb.add(tab_guard, text="Guard & Fallback")
        main_nb.add(tab_memory, text="Memory & Tuning")
        main_nb.add(tab_diag, text="Diagnostics")

        # === TAB 1: MAIN CONSOLE ===
        ai_box = ttk.LabelFrame(tab_console, text="AI Automation & Workload Profile", padding=6)
        ai_box.pack(fill="x", pady=(0, 5))

        r1 = ttk.Frame(ai_box)
        r1.pack(fill="x", pady=(0, 4))

        self.ai_toggle_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            r1, text="Enable AI", variable=self.ai_toggle_var, command=self.toggle_ai_mode
        ).pack(side="left")

        self.auto_profile_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_profile", True))
        )
        ttk.Checkbutton(
            r1,
            text="Auto-Detect Profile",
            variable=self.auto_profile_var,
            command=self._sync_profile_combo_state,
        ).pack(side="left", padx=10)

        ttk.Label(r1, text="Profile:").pack(side="left", padx=(6, 3))
        self.strategy_var = tk.StringVar(value="AI + Chrono-Resonance")
        self.strategy_combo = ttk.Combobox(
            r1,
            textvariable=self.strategy_var,
            values=STRATEGY_PROFILES,
            state="readonly",
            width=22,
        )
        self.strategy_combo.pack(side="left")
        self._sync_profile_combo_state()

        ttk.Label(r1, text="Aggr:").pack(side="left", padx=(12, 2))
        self.aggr_var = tk.DoubleVar(value=1.25)
        self.aggr_label_var = tk.StringVar(value="1.25x")
        ttk.Scale(
            r1,
            from_=0.3,
            to=2.0,
            variable=self.aggr_var,
            command=lambda v: self.aggr_label_var.set(f"{float(v):.2f}x"),
            length=80,
        ).pack(side="left")
        ttk.Label(r1, textvariable=self.aggr_label_var, width=5).pack(side="left")

        r2 = ttk.Frame(ai_box)
        r2.pack(fill="x")
        ttk.Label(r2, text="AI Tick Interval:").pack(side="left")
        default_tick = int(clamp(float(self.saved_reboot_memory.get("ai_tick_ms", 1000)), 250.0, 5000.0))
        self.ai_tick_ms_var = tk.DoubleVar(value=float(default_tick))
        self.ai_tick_label_var = tk.StringVar(value=f"{default_tick}ms")
        ttk.Scale(
            r2,
            from_=250.0,
            to=5000.0,
            variable=self.ai_tick_ms_var,
            command=lambda v: self.ai_tick_label_var.set(f"{int(round(float(v)))}ms"),
            length=130,
        ).pack(side="left", padx=6)
        ttk.Label(r2, textvariable=self.ai_tick_label_var, font=("Consolas", 8, "bold"), width=7).pack(side="left")

        self.fast_target_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("fast_target_mode", True))
        )
        ttk.Checkbutton(
            r2,
            text="Fast Target",
            variable=self.fast_target_var,
            command=self._save_reboot_memory,
        ).pack(side="left", padx=(8, 0))

        self.collab_lamp_lbl = ttk.Label(
            r2,
            text="○ CRITIC <-> ENGINE AUTO",
            font=("Consolas", 8, "bold"),
            foreground="#10b981",
        )
        self.collab_lamp_lbl.pack(side="right")

        # --- ONLINE GAMING, PRE-GAME DNS LOCK & CONNECTION BOOST CARD ---
        net_box = ttk.LabelFrame(tab_console, text="Online Gaming, Pre-Game DNS Lock & Signal Boost", padding=6)
        net_box.pack(fill="x", pady=(0, 5))

        nr1 = ttk.Frame(net_box)
        nr1.pack(fill="x", pady=(0, 3))

        self.game_boost_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("game_boost_mode", False))
        )
        ttk.Checkbutton(
            nr1,
            text="Game & Net Boost",
            variable=self.game_boost_var,
            command=self._on_game_boost_toggle,
        ).pack(side="left")

        self.auto_game_boost_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_game_boost", True))
        )
        ttk.Checkbutton(
            nr1,
            text="Auto-Detect Game & Lock Best DNS",
            variable=self.auto_game_boost_var,
            command=self._save_reboot_memory,
        ).pack(side="left", padx=(10, 8))

        ttk.Label(nr1, text="Ping Host / Locked DNS:").pack(side="left")
        self.ping_host_entry = ttk.Entry(nr1, width=14, font=("Consolas", 8, "bold"))
        self.ping_host_entry.pack(side="left", padx=4)
        self.ping_host_entry.insert(0, str(self.saved_reboot_memory.get("ping_host", "1.1.1.1")))

        self.boost_now_btn = tk.Button(
            nr1,
            text="Boost Now",
            font=("Segoe UI", 8, "bold"),
            bg="#1e293b",
            fg="#e2e8f0",
            activebackground="#334155",
            activeforeground="#ffffff",
            padx=10,
            pady=1,
            command=lambda: self._engage_game_boost_with_dns_async(reason_tag="Manual"),
        )
        self.boost_now_btn.pack(side="right")

        self.net_stats_var = tk.StringVar(
            value="Ping: -- ms  |  Jitter: -- ms  |  Loss: --%  |  Signal: READY  |  Boost: Standby"
        )
        ttk.Label(
            net_box,
            textvariable=self.net_stats_var,
            font=("Consolas", 8, "bold"),
        ).pack(anchor="w")

        spk_box = ttk.LabelFrame(tab_console, text="Spike Guard (Fast-Drop Low Latency)", padding=6)
        spk_box.pack(fill="x", pady=(0, 5))

        sr1 = ttk.Frame(spk_box)
        sr1.pack(fill="x")

        self.spike_drop_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("spike_auto_drop", True))
        )
        ttk.Checkbutton(sr1, text="Spike Auto-Drop", variable=self.spike_drop_var).pack(side="left")

        ttk.Label(sr1, text="CPU%:").pack(side="left", padx=(12, 2))
        self.cpu_thresh_var = tk.DoubleVar(
            value=float(self.saved_reboot_memory.get("cpu_spike_threshold", 55.0))
        )
        self.cpu_thresh_label_var = tk.StringVar(value=f"{self.cpu_thresh_var.get():.0f}%")
        ttk.Scale(
            sr1,
            from_=15.0,
            to=95.0,
            variable=self.cpu_thresh_var,
            command=lambda v: self.cpu_thresh_label_var.set(f"{float(v):.0f}%"),
            length=95,
        ).pack(side="left")
        ttk.Label(sr1, textvariable=self.cpu_thresh_label_var, width=4).pack(side="left", padx=(0, 8))

        ttk.Label(sr1, text="Hold:").pack(side="left", padx=(4, 2))
        self.hold_ticks_var = tk.DoubleVar(
            value=float(self.saved_reboot_memory.get("spike_hold_ticks", 3))
        )
        self.hold_ticks_label_var = tk.StringVar(value=f"{int(round(self.hold_ticks_var.get()))}t")
        ttk.Scale(
            sr1,
            from_=0.0,
            to=6.0,
            variable=self.hold_ticks_var,
            command=lambda v: self.hold_ticks_label_var.set(f"{int(round(float(v)))}t"),
            length=85,
        ).pack(side="left")
        ttk.Label(sr1, textvariable=self.hold_ticks_label_var, width=3).pack(side="left")

        tmr_box = ttk.LabelFrame(tab_console, text="Timer Resolution & Process Priority", padding=6)
        tmr_box.pack(fill="x", pady=(0, 5))

        finest_ms = self._get_effective_finest_ms()
        coarsest_ms = max(finest_ms + 0.5, ns100_to_ms(self.min_res_100ns.value))
        initial_ms = min(max(0.50, finest_ms), coarsest_ms)

        self.res_ms_var = tk.DoubleVar(value=initial_ms)
        self.res_label_var = tk.StringVar()

        tr_hdr = ttk.Frame(tmr_box)
        tr_hdr.pack(fill="x")
        ttk.Label(tr_hdr, text=f"Timer Target ({finest_ms:.2f} ms = Ultra-Fast  <--->  15.63 ms = Power Save):").pack(side="left")
        ttk.Label(tr_hdr, textvariable=self.res_label_var, font=("Consolas", 8, "bold")).pack(side="right")

        self.res_scale = ttk.Scale(
            tmr_box,
            from_=finest_ms,
            to=coarsest_ms,
            variable=self.res_ms_var,
            command=self.on_timer_slider_change,
        )
        self.res_scale.pack(fill="x", pady=(1, 5))
        self.on_timer_slider_change(initial_ms)

        self.prio_index_var = tk.IntVar(value=FACTORY_DEFAULT_PRIORITY_IDX)
        self.prio_label_var = tk.StringVar()

        pr_hdr = ttk.Frame(tmr_box)
        pr_hdr.pack(fill="x")
        ttk.Label(pr_hdr, text="Process Scheduler Priority:").pack(side="left")
        ttk.Label(pr_hdr, textvariable=self.prio_label_var, font=("Consolas", 8, "bold")).pack(side="right")

        self.prio_scale = ttk.Scale(
            tmr_box,
            from_=0,
            to=len(PRIORITY_LEVELS) - 1,
            variable=self.prio_index_var,
            command=self.on_priority_slider_change,
        )
        self.prio_scale.pack(fill="x", pady=(1, 0))
        self.on_priority_slider_change(FACTORY_DEFAULT_PRIORITY_IDX)

        brief_box = ttk.LabelFrame(tab_console, text="Live AI Decision Briefing & Back-and-Forth Dialogue", padding=6)
        brief_box.pack(fill="both", expand=True)

        self.why_var = tk.StringVar(
            value=(
                "Action: Standby (Elevated Admin Mode).\n"
                f"Why: Left = ultra-fast ({finest_ms:.2f} ms); Right = power save (15.63 ms).\n"
                "Next: AI automatically detects game launches, scans & locks fastest DNS, and lights up Boost Now."
            )
        )
        ttk.Label(
            brief_box,
            textvariable=self.why_var,
            justify="left",
            wraplength=700,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")

        self.critic_var = tk.StringVar(
            value="Critic <-> Engine: Starting automatic background dialogue..."
        )
        ttk.Label(
            brief_box,
            textvariable=self.critic_var,
            justify="left",
            wraplength=700,
            font=("Consolas", 8, "bold"),
        ).pack(anchor="w", pady=(5, 0))

        opt_pkgs = (
            f"skopt={'yes' if HAS_SKOPT else 'fb'} | "
            f"tf={'yes(16t)' if self.engine.neural_forecaster.enabled else 'fb'} | "
            f"np={'yes' if np is not None else 'no'}"
        )
        self.ai_status_var = tk.StringVar(value=f"Status: Ready | Backends: {opt_pkgs}")
        ttk.Label(
            brief_box,
            textvariable=self.ai_status_var,
            justify="left",
            wraplength=700,
            font=("Consolas", 8),
        ).pack(anchor="w", pady=(4, 0))

        # === TAB 2: GUARD & FALLBACK ===
        fb_box = ttk.LabelFrame(tab_guard, text="Default Fallback, Win11 Timer Guard & Safety Switches", padding=8)
        fb_box.pack(fill="x", pady=(0, 6))

        self.use_default_fallback_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("use_default_fallback", True))
        )
        ttk.Checkbutton(
            fb_box,
            text="Fallback to Windows Default (15.625 ms / Normal priority) on fault or reset",
            variable=self.use_default_fallback_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.auto_watch_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_watch_recover", False))
        )
        ttk.Checkbutton(
            fb_box,
            text="Auto-rearm AI 4s after fallback cooldown",
            variable=self.auto_watch_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.auto_heal_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_heal", True))
        )
        ttk.Checkbutton(
            fb_box,
            text="3-Tier Auto-Heal (LR decay, timer drift calibration, 60-tick band quarantine)",
            variable=self.auto_heal_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.auto_export_fb_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_export_on_fallback", False))
        )
        ttk.Checkbutton(
            fb_box,
            text="Auto-snapshot telemetry JSON whenever fallback triggers",
            variable=self.auto_export_fb_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.bind_fg_prio_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("bind_fg_priority", True))
        )
        ttk.Checkbutton(
            fb_box,
            text="Bind Foreground Process Priority (boost active game/window priority)",
            variable=self.bind_fg_prio_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.win11_ignore_throttle_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("win11_ignore_throttle", True))
        )
        ttk.Checkbutton(
            fb_box,
            text="Win11 24H2+ Disable Timer-Resolution Throttling (SetProcessInformation)",
            variable=self.win11_ignore_throttle_var,
            command=self._apply_win11_throttling_toggle,
        ).pack(anchor="w", pady=2)
        if self.win11_ignore_throttle_var.get():
            set_win11_ignore_timer_throttling(True)

        fb_btns = ttk.Frame(tab_guard)
        fb_btns.pack(fill="x")
        ttk.Button(
            fb_btns,
            text="Switch to Default Now",
            command=lambda: self.apply_factory_fallback(reason="Switched to default fallback"),
        ).pack(side="left", padx=(0, 6))
        ttk.Button(fb_btns, text="Staged Repair", command=self.run_staged_repair_action).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(fb_btns, text="Simulate Fault", command=self.arm_simulated_failure).pack(
            side="left"
        )

        # === TAB 3: MEMORY & TUNING ===
        mem_box = ttk.LabelFrame(tab_memory, text="Cross-Reboot Memory, Keyword Rules & 7-Weight Tuning", padding=8)
        mem_box.pack(fill="x", pady=(0, 6))

        self.remember_reboot_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("remember_on_reboot", True))
        )
        ttk.Checkbutton(
            mem_box,
            text="Remember all settings, 7 weights, causal lags, regime memory & app profiles",
            variable=self.remember_reboot_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.auto_start_ai_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_start_ai", True))
        )
        ttk.Checkbutton(
            mem_box,
            text="Auto-start AI loop on launch",
            variable=self.auto_start_ai_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.auto_recall_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_recall_regime", True))
        )
        ttk.Checkbutton(
            mem_box,
            text="Auto-recall best low-jitter regime during calm load",
            variable=self.auto_recall_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.auto_bayes_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("auto_bayes", False))
        )
        ttk.Checkbutton(
            mem_box,
            text="Auto-run Bayesian weight tuning every 12 AI ticks",
            variable=self.auto_bayes_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        self.snap_harmonic_var = tk.BooleanVar(
            value=bool(self.saved_reboot_memory.get("snap_harmonic", True))
        )
        ttk.Checkbutton(
            mem_box,
            text="Harmonic Phase-Grid Scoring (reward clean 0.25 ms harmonic cadence)",
            variable=self.snap_harmonic_var,
            command=self._save_reboot_memory,
        ).pack(anchor="w", pady=2)

        rule_row = ttk.Frame(mem_box)
        rule_row.pack(fill="x", pady=(4, 2))
        ttk.Label(rule_row, text="Keyword Rules (tok1|tok2:ms:Prio):").pack(side="left")
        self.kw_rules_entry = ttk.Entry(rule_row)
        self.kw_rules_entry.pack(side="left", fill="x", expand=True, padx=6)
        self.kw_rules_entry.insert(0, str(self.saved_reboot_memory.get("keyword_rules_raw", "blender|davinci:0.50:High")))
        ttk.Button(rule_row, text="Save Rules", command=self._apply_keyword_rules_from_ui).pack(side="left")
        self.engine.keyword_rules = self._parse_rules_text(self.kw_rules_entry.get())

        mem_btns = ttk.Frame(tab_memory)
        mem_btns.pack(fill="x")
        self.bayes_btn = ttk.Button(
            mem_btns, text="Run Bayes Tune Now", command=self.run_bayesian_tuning_async
        )
        self.bayes_btn.pack(side="left", padx=(0, 6))
        ttk.Button(mem_btns, text="Clear Reboot Memory", command=self._clear_reboot_memory).pack(
            side="left"
        )

        # === TAB 4: DIAGNOSTICS ===
        diag_nb = ttk.Notebook(tab_diag)
        diag_nb.pack(fill="both", expand=True)

        graph_tab = ttk.Frame(diag_nb, padding=4)
        cot_tab = ttk.Frame(diag_nb, padding=4)
        evt_tab = ttk.Frame(diag_nb, padding=4)
        app_tab = ttk.Frame(diag_nb, padding=4)

        diag_nb.add(graph_tab, text="Live Telemetry")
        diag_nb.add(cot_tab, text="14-Stage CoT")
        diag_nb.add(evt_tab, text="Event Log")
        diag_nb.add(app_tab, text="App Profiles")

        self.telemetry_canvas = tk.Canvas(
            graph_tab, bg="#0f172a", highlightthickness=0
        )
        self.telemetry_canvas.pack(fill="both", expand=True)
        self.telemetry_canvas.bind("<Configure>", lambda _e: self.redraw_telemetry_graph())

        self.cot_text = tk.Text(cot_tab, wrap="word", font=("Consolas", 8), state="disabled")
        self.cot_text.pack(fill="both", expand=True)
        self._set_cot_text(
            "1. Telemetry | 2. Causal Pre-Cursor | 3. Kalman & Ledger | 4. Bifurcation & Echo\n"
            "5. Free-Energy (F=U-TS) | 6. Quantum Lattice | 7. Forecast Cone | 8. App, Exe & Net\n"
            "9. 4-Way Tournament | 10. Shadow Twin | 11. 7-Weight & LR | 12. Self-Heal & Quar\n"
            "13. Harmony & Grid | 14. Safety Envelope"
        )

        self.evt_text = tk.Text(evt_tab, wrap="word", font=("Consolas", 8), state="disabled")
        self.evt_text.pack(fill="both", expand=True)

        self.app_text = tk.Text(app_tab, wrap="word", font=("Consolas", 8), state="disabled")
        self.app_text.pack(fill="both", expand=True)
        self._refresh_aux_views()

        # --- BOTTOM ACTION BAR ---
        act_bar = ttk.LabelFrame(root_pad, text="SECTOR 03 // EXECUTION & PRESETS", padding=5)
        act_bar.pack(fill="x")

        ttk.Button(act_bar, text="Apply Policy", command=self.apply_manual_policy).pack(side="left")
        ttk.Button(
            act_bar,
            text="Factory Reset",
            command=lambda: self.apply_factory_fallback(reason="Manual factory reset"),
        ).pack(side="left", padx=4)
        ttk.Button(act_bar, text="Telemetry", command=lambda: self.export_telemetry(silent=False)).pack(side="left")
        ttk.Button(act_bar, text="Save Preset", command=self.export_preset).pack(side="left", padx=(4, 0))
        ttk.Button(act_bar, text="Load Preset", command=self.import_preset).pack(side="left", padx=(4, 0))
        ttk.Button(act_bar, text="Refresh", command=self.refresh_status).pack(side="right")

    def _set_text_widget(self, widget: tk.Text, content: str):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def _set_cot_text(self, content: str):
        self._set_text_widget(self.cot_text, content)

    def _refresh_aux_views(self):
        if hasattr(self, "evt_text"):
            ev_lines = [
                f"[{e['time']}] {e['level']}: {e['message']}"
                for e in reversed(self.engine.event_log[-25:])
            ]
            self._set_text_widget(self.evt_text, "\n".join(ev_lines) if ev_lines else "No events yet.")

        if hasattr(self, "app_text"):
            items = list(self.engine.app_profiles.items())[-15:]
            app_lines = [
                f"{name[:28]:<28} -> {info['target_ms']:.2f} ms ({info['samples']}x)"
                for name, info in reversed(items)
            ]
            self._set_text_widget(
                self.app_text, "\n".join(app_lines) if app_lines else "No window profiles learned yet."
            )

    def on_timer_slider_change(self, value):
        ms_val = float(value)
        ns100_val = ms_to_ns100(ms_val)
        self.res_label_var.set(f"{ms_val:.2f} ms ({ns100_val} x100ns)")

    def on_priority_slider_change(self, value):
        idx = int(round(float(value)))
        idx = max(0, min(len(PRIORITY_LEVELS) - 1, idx))
        self.prio_index_var.set(idx)
        name, _ = PRIORITY_LEVELS[idx]
        self.prio_label_var.set(name)

    def _sync_multimedia_period(self, ms_val: float):
        if winmm is None:
            return
        want_ms = 1 if ms_val <= 1.001 else 0
        if want_ms == self.mm_period_active_ms:
            return
        try:
            if self.mm_period_active_ms > 0:
                winmm.timeEndPeriod(wintypes.UINT(self.mm_period_active_ms))
                self.mm_period_active_ms = 0
            if want_ms > 0:
                rc = winmm.timeBeginPeriod(wintypes.UINT(want_ms))
                if rc == 0:
                    self.mm_period_active_ms = want_ms
        except Exception:
            pass

    def _set_timer_resolution_ns100(self, desired_100ns: int) -> bool:
        desired_ms = ns100_to_ms(desired_100ns)
        self._sync_multimedia_period(desired_ms)
        actual_100ns = wintypes.ULONG(0)
        status = ntdll.NtSetTimerResolution(
            wintypes.ULONG(max(1000, int(desired_100ns))),
            wintypes.BOOLEAN(True),
            ctypes.byref(actual_100ns),
        )
        if status != STATUS_SUCCESS:
            return False
        self.active_request = True
        self.last_requested_100ns = int(desired_100ns)
        return True

    def _release_timer_resolution(self):
        if self.mm_period_active_ms > 0 and winmm is not None:
            try:
                winmm.timeEndPeriod(wintypes.UINT(self.mm_period_active_ms))
            except Exception:
                pass
            self.mm_period_active_ms = 0
        if self.active_request:
            actual_100ns = wintypes.ULONG(0)
            req_val = self.last_requested_100ns if self.last_requested_100ns > 0 else 0
            ntdll.NtSetTimerResolution(
                wintypes.ULONG(req_val),
                wintypes.BOOLEAN(False),
                ctypes.byref(actual_100ns),
            )
            self.active_request = False
            self.last_requested_100ns = 0

    def _set_priority_index(self, idx: int) -> bool:
        idx = max(0, min(len(PRIORITY_LEVELS) - 1, idx))
        _, prio_flag = PRIORITY_LEVELS[idx]
        return bool(kernel32.SetPriorityClass(kernel32.GetCurrentProcess(), prio_flag))

    def run_staged_repair_action(self):
        msg = self.engine.staged_self_repair()
        self._save_reboot_memory()
        self.why_var.set(
            f"Action: Staged repair ({msg}).\n"
            f"Why: Non-destructive recovery triggered.\n"
            f"Next: Running with dampened weights."
        )
        self.ai_status_var.set(f"Repair: {msg}")
        self._refresh_aux_views()
        self.trigger_collaboration_async(log_entry=True)

    def run_bayesian_tuning_async(self):
        if self._opt_running:
            return
        self._opt_running = True
        self.bayes_btn.configure(state="disabled")
        self.ai_status_var.set("Running 7-weight Bayesian tuning...")

        def worker():
            try:
                updated = self.engine.optimize_weights_bayesian(n_calls=15)
                self.root.after(0, lambda: self._on_bayes_done(updated, None))
            except Exception as exc:
                self.root.after(0, lambda: self._on_bayes_done(None, str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_bayes_done(self, updated, err):
        self._opt_running = False
        self.bayes_btn.configure(state="normal")
        if err:
            self.ai_status_var.set(f"Bayes note: {err}")
            return
        self._save_reboot_memory()
        self.ai_status_var.set(
            f"Tuned 7w: jit={updated['w_jitter']:.2f}, cau={updated['w_causal']:.2f}, "
            f"thm={updated['w_thermo']:.2f}, ech={updated['w_echo']:.2f}"
        )
        self._refresh_aux_views()

    def apply_manual_policy(self):
        if self.ai_enabled:
            self.ai_toggle_var.set(False)
            self.toggle_ai_mode()

        desired_100ns = ms_to_ns100(self.res_ms_var.get())
        if not self._set_timer_resolution_ns100(desired_100ns):
            self.apply_factory_fallback(reason="NtSetTimerResolution failed during manual apply")
            messagebox.showwarning(
                "Fallback Engaged",
                "Timer resolution update failed. Reverted to Factory Default protocol.",
            )
            return

        if not self._set_priority_index(self.prio_index_var.get()):
            messagebox.showwarning(
                "Priority Warning",
                "Timer resolution updated, but SetPriorityClass reported an error.",
            )

        self._write_session_heartbeat("manual_custom")
        self._save_reboot_memory()
        self.engine.log_event("MANUAL", f"Applied {self.res_ms_var.get():.2f} ms")
        self._record_telemetry_point(
            self.activity_monitor.last_cpu_pct,
            self.res_ms_var.get(),
            self.engine.quantum_lattice.last_coherence,
        )
        self.ai_status_var.set(f"Mode: Manual Override | Target: {self.res_ms_var.get():.2f} ms")
        self.why_var.set(
            f"Action: Locked manual interval at {self.res_ms_var.get():.2f} ms.\n"
            f"Why: Manual policy applied.\n"
            f"Next: Fixed until changed, reset, or AI enabled."
        )
        self.refresh_status()
        self._refresh_aux_views()
        self.trigger_collaboration_async(log_entry=False)

    def arm_simulated_failure(self):
        self.simulate_failure_next = True
        self.engine.log_event("TEST", "Simulated AI failure armed")
        self.ai_status_var.set("Simulated AI failure armed for next tick...")
        self._refresh_aux_views()

    def toggle_ai_mode(self):
        self.ai_enabled = bool(self.ai_toggle_var.get())
        if self.ai_enabled:
            self._tick_counter = 0
            self.activity_monitor.reset()
            self.engine.kalman.reset()
            self.engine.prev_jitter_ms = None
            self.engine.prev_vel_ms = 0.0
            self.engine.jitter_ema_ms = 0.0
            self.engine.velocity_ema_ms = 0.0
            self.engine.accel_ema_ms = 0.0
            self.engine.spike_streak = 0
            self.engine.spike_hold_remaining = 0
            self._write_session_heartbeat("ai_auto")
            self._save_reboot_memory()
            tick_ms = int(round(float(self.ai_tick_ms_var.get()))) if hasattr(self, "ai_tick_ms_var") else 1000
            self.engine.log_event("AI", f"AI loop engaged ({tick_ms} ms tick, auto game+DNS monitor active)")
            self.ai_status_var.set(f"Mode: AI active ({tick_ms} ms tick) — watching for game launch, DNS & latency...")
            self._schedule_next_ai_step()
            self.trigger_collaboration_async(log_entry=False)
        else:
            if self.ai_timer_id is not None:
                self.root.after_cancel(self.ai_timer_id)
                self.ai_timer_id = None
            self._save_reboot_memory()
            if not self.active_request:
                self._clear_session_heartbeat()
            if "FALLBACK" not in self.ai_status_var.get():
                self.ai_status_var.set("Mode: Manual (AI paused)")
        self.refresh_status()
        self._refresh_aux_views()

    def _schedule_next_ai_step(self):
        if self.ai_enabled:
            tick_ms = (
                int(clamp(float(self.ai_tick_ms_var.get()), 250.0, 5000.0))
                if hasattr(self, "ai_tick_ms_var")
                else 1000
            )
            self.ai_timer_id = self.root.after(tick_ms, self._ai_adjust_step)

    def _ai_adjust_step(self):
        self.ai_timer_id = None
        if not self.ai_enabled or self._sample_running:
            return

        if self.simulate_failure_next:
            self.simulate_failure_next = False
            self.apply_factory_fallback(reason="Simulated AI controller failure", allow_auto_rearm=True)
            return

        self._sample_running = True
        actual_timer_ms = ns100_to_ms(self.cur_res_100ns.value) if self.cur_res_100ns.value else float(self.res_ms_var.get())
        current_target = float(self.res_ms_var.get())
        finest_ms = self._get_effective_finest_ms()
        coarsest_ms = max(finest_ms + 0.5, ns100_to_ms(self.min_res_100ns.value))
        aggr = float(self.aggr_var.get())
        auto_heal = bool(self.auto_heal_var.get())
        auto_profile = bool(self.auto_profile_var.get())
        strategy = self.strategy_var.get()
        cpu_thresh = float(self.cpu_thresh_var.get())
        spike_drop = bool(self.spike_drop_var.get())
        hold_ticks = int(round(float(self.hold_ticks_var.get())))
        auto_recall = bool(self.auto_recall_var.get())
        snap_harmonic = bool(self.snap_harmonic_var.get()) if hasattr(self, "snap_harmonic_var") else True
        fast_target = bool(self.fast_target_var.get()) if hasattr(self, "fast_target_var") else True
        auto_game_boost = bool(self.auto_game_boost_var.get()) if hasattr(self, "auto_game_boost_var") else True
        manual_game_boost = bool(self.game_boost_var.get()) if hasattr(self, "game_boost_var") else False
        ping_host = self.dns_selector.locked_dns or (self.ping_host_entry.get().strip() if hasattr(self, "ping_host_entry") else "1.1.1.1")
        probe_s = 0.00075 if fast_target else 0.0015

        def bg_probe():
            try:
                activity_info = self.activity_monitor.sample()
                net_info = self.net_monitor.sample(host=ping_host or "1.1.1.1", burst_count=2)
                raw_jitter_ms = parallel_jitter_sample(workers=3, probe_s=probe_s)
                in_game = WorkloadDetector.is_game_playing(
                    fg_title=activity_info.get("fg_title", ""),
                    fg_exe=activity_info.get("fg_exe", ""),
                    cpu_pct=activity_info.get("cpu_pct", 0.0),
                    ping_ms=net_info.get("ping_ms", 0.0),
                )
                effective_game_boost = bool(manual_game_boost or (auto_game_boost and in_game))
                res = self.engine.step(
                    raw_sleep_jitter_ms=raw_jitter_ms,
                    actual_timer_ms=actual_timer_ms,
                    current_target_ms=current_target,
                    finest_ms=finest_ms,
                    coarsest_ms=coarsest_ms,
                    aggressiveness=aggr,
                    auto_heal=auto_heal,
                    auto_profile=auto_profile,
                    strategy_mode=strategy,
                    activity_info=activity_info,
                    cpu_spike_threshold=cpu_thresh,
                    spike_auto_drop=spike_drop,
                    spike_hold_ticks=hold_ticks,
                    auto_recall_regime=auto_recall,
                    snap_harmonic=snap_harmonic,
                    fast_target_mode=fast_target,
                    game_boost_active=effective_game_boost,
                    net_info=net_info,
                    locked_dns=self.dns_selector.locked_dns or "",
                )
                res["net_info"] = net_info
                res["in_game"] = in_game
                res["effective_game_boost"] = effective_game_boost
                self.root.after(0, lambda: self._on_ai_step_ready(res, finest_ms, coarsest_ms, None))
            except Exception as exc:
                self.root.after(0, lambda: self._on_ai_step_ready(None, finest_ms, coarsest_ms, str(exc)))

        threading.Thread(target=bg_probe, daemon=True).start()

    def _on_ai_step_ready(self, result, finest_ms: float, coarsest_ms: float, err):
        self._sample_running = False
        if not self.ai_enabled:
            return
        if err or result is None:
            self.apply_factory_fallback(reason=err or "AI step error", allow_auto_rearm=True)
            return

        try:
            self._tick_counter += 1
            next_ms = result["next_target_ms"]
            if not (finest_ms <= next_ms <= coarsest_ms) or math.isnan(next_ms):
                raise ValueError(f"Invalid AI target {next_ms} ms")

            if not self._set_timer_resolution_ns100(ms_to_ns100(next_ms)):
                raise OSError("NtSetTimerResolution rejected AI target")

            net_info = result.get("net_info") or self._last_net_sample
            self._last_net_sample = net_info
            in_game = bool(result.get("in_game", False))
            eff_boost = bool(result.get("effective_game_boost", False))
            auto_game_boost = bool(self.auto_game_boost_var.get()) if hasattr(self, "auto_game_boost_var") else True

            # Automatic Game-Start Detection -> Pre-Game DNS Scan + Lock + Auto-Boost + Lit Button
            if in_game and not self._was_in_game and auto_game_boost:
                self._was_in_game = True
                if not self.game_booster.active and not self._dns_scan_running:
                    self._engage_game_boost_with_dns_async(
                        reason_tag=f"Auto-Game({result.get('fg_exe') or result.get('fg_title', '')[:16]})"
                    )
            elif not in_game and self._was_in_game:
                self._was_in_game = False
                if self.game_booster.active:
                    self._disengage_game_boost(reason_tag="Game-Exited")
            elif eff_boost and not self.game_booster.active and not self._dns_scan_running:
                self._engage_game_boost_with_dns_async(reason_tag="Auto-Boost")

            self.sync_boost_button_visual()

            kw_rule = self.engine.match_keyword_rule(result.get("fg_title", ""), result.get("fg_exe", ""))
            if eff_boost:
                self._set_priority_index(4)
                bind_foreground_process_priority(result.get("hwnd", 0), 4)
            elif kw_rule is not None and hasattr(self, "bind_fg_prio_var") and self.bind_fg_prio_var.get():
                bind_foreground_process_priority(result.get("hwnd", 0), int(kw_rule.get("priority_idx", FACTORY_DEFAULT_PRIORITY_IDX)))
            elif hasattr(self, "bind_fg_prio_var") and self.bind_fg_prio_var.get():
                prof_name = result["active_profile"]
                p_idx = 4 if prof_name == "Gaming / Real-Time" else (3 if prof_name in ("Audio / DSP", "AI / Compute") else FACTORY_DEFAULT_PRIORITY_IDX)
                bind_foreground_process_priority(result.get("hwnd", 0), p_idx)

            if self.auto_profile_var.get() and result["active_profile"] in STRATEGY_PROFILES:
                self.strategy_var.set(result["active_profile"])

            self.ai_target_ms = next_ms
            self._write_session_heartbeat("ai_auto")
            self._save_reboot_memory()
            self.res_ms_var.set(round(next_ms, 2))
            self.on_timer_slider_change(self.res_ms_var.get())

            if self.auto_bayes_var.get() and (self._tick_counter % 12 == 0) and not self._opt_running:
                self.run_bayesian_tuning_async()

            if (self._tick_counter % 3 == 0) and not self._collab_running:
                self.trigger_collaboration_async(log_entry=False)

            self._record_telemetry_point(
                result["cpu_pct"],
                next_ms,
                result["coherence_score"],
            )
            self.why_var.set(result["plain_explanation"])
            dns_tag = f"DNS: {self.dns_selector.locked_dns} | " if self.dns_selector.locked_dns else ""
            self.ai_status_var.set(
                f"Profile: {result['active_profile']} | {dns_tag}Ping: {net_info.get('ping_ms', 0.0):.0f}ms ({net_info.get('quality', 'READY')}) | "
                f"F: {self.engine.causal_thermo.last_free_energy:.2f}"
            )
            self._set_cot_text(result["cot_text"])
            self.refresh_status()
            self._refresh_aux_views()
            self._schedule_next_ai_step()
        except Exception as exc:
            self.apply_factory_fallback(reason=str(exc), allow_auto_rearm=True)

    def apply_factory_fallback(self, reason: str = "Fallback triggered", allow_auto_rearm: bool = False):
        self.ai_enabled = False
        self.ai_toggle_var.set(False)
        self._was_in_game = False
        if hasattr(self, "game_boost_var"):
            self.game_boost_var.set(False)
        if hasattr(self, "dns_selector"):
            self.dns_selector.release_to_dhcp()
        if hasattr(self, "game_booster"):
            self.game_booster.disengage()
        self.sync_boost_button_visual()
        if self.ai_timer_id is not None:
            self.root.after_cancel(self.ai_timer_id)
            self.ai_timer_id = None

        self._release_timer_resolution()
        self._clear_session_heartbeat()
        self.engine.reset_for_fallback(reason)

        use_default = bool(
            getattr(self, "use_default_fallback_var", None) and self.use_default_fallback_var.get()
        )
        coarsest_ms = ns100_to_ms(self.min_res_100ns.value)
        fallback_ms = (
            coarsest_ms if (use_default and coarsest_ms > 0)
            else (FACTORY_DEFAULT_MS if use_default else float(self.res_ms_var.get()))
        )
        self.ai_target_ms = fallback_ms
        self.res_ms_var.set(round(fallback_ms, 3))
        self.on_timer_slider_change(self.res_ms_var.get())

        if use_default:
            self.prio_index_var.set(FACTORY_DEFAULT_PRIORITY_IDX)
            self.on_priority_slider_change(FACTORY_DEFAULT_PRIORITY_IDX)
            self._set_priority_index(FACTORY_DEFAULT_PRIORITY_IDX)

        rearm_note = ""
        if allow_auto_rearm and hasattr(self, "auto_watch_var") and self.auto_watch_var.get():
            rearm_note = " (re-arm 4s)"
            self.ai_timer_id = self.root.after(4000, self._watchdog_rearm_ai)

        if hasattr(self, "auto_export_fb_var") and self.auto_export_fb_var.get():
            self.export_telemetry(silent=True)

        self._record_telemetry_point(
            self.activity_monitor.last_cpu_pct,
            fallback_ms,
            self.engine.quantum_lattice.last_coherence,
        )
        prio_name = PRIORITY_LEVELS[self.prio_index_var.get()][0]
        self.why_var.set(
            f"Action: {'Default Fallback' if use_default else 'AI Halted'} ({fallback_ms:.3f} ms, {prio_name}).\n"
            f"Why: {reason}.\n"
            f"Next: {'Standard Windows timer' if use_default else 'Held current policy'}{rearm_note}."
        )
        self.ai_status_var.set(f"FALLBACK -> {fallback_ms:.3f} ms / {prio_name}{rearm_note}")
        self.refresh_status()
        self._refresh_aux_views()
        self.trigger_collaboration_async(log_entry=True)

    def _watchdog_rearm_ai(self):
        self.ai_timer_id = None
        if not self.ai_enabled and hasattr(self, "auto_watch_var") and self.auto_watch_var.get():
            self.engine.log_event("WATCHDOG", "Auto-rearming AI after fallback cooldown")
            self.ai_toggle_var.set(True)
            self.toggle_ai_mode()

    def export_preset(self):
        preset = {
            "exported_at": datetime.now().isoformat(),
            "use_default_fallback": bool(self.use_default_fallback_var.get()),
            "auto_start_ai": bool(self.auto_start_ai_var.get()),
            "fast_target_mode": bool(self.fast_target_var.get()),
            "game_boost_mode": bool(self.game_boost_var.get()),
            "auto_game_boost": bool(self.auto_game_boost_var.get()),
            "ping_host": self.ping_host_entry.get().strip(),
            "auto_heal": bool(self.auto_heal_var.get()),
            "auto_profile": bool(self.auto_profile_var.get()),
            "strategy_mode": self.strategy_var.get(),
            "aggressiveness": float(self.aggr_var.get()),
            "ai_tick_ms": int(round(float(self.ai_tick_ms_var.get()))),
            "cpu_spike_threshold": float(self.cpu_thresh_var.get()),
            "spike_hold_ticks": int(round(float(self.hold_ticks_var.get()))),
            "spike_auto_drop": bool(self.spike_drop_var.get()),
            "auto_recall_regime": bool(self.auto_recall_var.get()),
            "auto_bayes": bool(self.auto_bayes_var.get()),
            "auto_watch_recover": bool(self.auto_watch_var.get()),
            "auto_export_on_fallback": bool(self.auto_export_fb_var.get()),
            "snap_harmonic": bool(self.snap_harmonic_var.get()),
            "bind_fg_priority": bool(self.bind_fg_prio_var.get()),
            "win11_ignore_throttle": bool(self.win11_ignore_throttle_var.get()),
            "keyword_rules": self.engine.keyword_rules,
            "target_ms": float(self.res_ms_var.get()),
            "priority_idx": int(self.prio_index_var.get()),
            "weights": self.engine.weights,
        }
        path = filedialog.asksaveasfilename(
            initialdir=str(BASE_DIR),
            initialfile="timer_policy_preset.json",
            defaultextension=".json",
            filetypes=[("JSON Preset", "*.json")],
        )
        if not path:
            return
        try:
            Path(path).write_text(json.dumps(preset, indent=2), encoding="utf-8")
            self.engine.log_event("PRESET", f"Exported {Path(path).name}")
            self._refresh_aux_views()
            messagebox.showinfo("Preset Exported", f"Saved preset to:\n{path}")
        except OSError as exc:
            messagebox.showerror("Export Error", f"Failed to export preset: {exc}")

    def import_preset(self):
        path = filedialog.askopenfilename(
            initialdir=str(BASE_DIR),
            defaultextension=".json",
            filetypes=[("JSON Preset", "*.json")],
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Preset root must be a JSON object")
            if "use_default_fallback" in data:
                self.use_default_fallback_var.set(bool(data["use_default_fallback"]))
            if "auto_start_ai" in data and hasattr(self, "auto_start_ai_var"):
                self.auto_start_ai_var.set(bool(data["auto_start_ai"]))
            if "fast_target_mode" in data and hasattr(self, "fast_target_var"):
                self.fast_target_var.set(bool(data["fast_target_mode"]))
            if "game_boost_mode" in data and hasattr(self, "game_boost_var"):
                self.game_boost_var.set(bool(data["game_boost_mode"]))
            if "auto_game_boost" in data and hasattr(self, "auto_game_boost_var"):
                self.auto_game_boost_var.set(bool(data["auto_game_boost"]))
            if "ping_host" in data and hasattr(self, "ping_host_entry"):
                self._set_ping_host_display(str(data["ping_host"]))
            if "auto_heal" in data and hasattr(self, "auto_heal_var"):
                self.auto_heal_var.set(bool(data["auto_heal"]))
            if "auto_profile" in data:
                self.auto_profile_var.set(bool(data["auto_profile"]))
                self._sync_profile_combo_state()
            if data.get("strategy_mode") in STRATEGY_PROFILES:
                self.strategy_var.set(data["strategy_mode"])
            if "aggressiveness" in data:
                aggr = clamp(float(data["aggressiveness"]), 0.3, 2.0)
                self.aggr_var.set(aggr)
                self.aggr_label_var.set(f"{aggr:.2f}x")
            if "ai_tick_ms" in data:
                tick = int(clamp(float(data["ai_tick_ms"]), 250.0, 5000.0))
                self.ai_tick_ms_var.set(tick)
                self.ai_tick_label_var.set(f"{tick}ms")
            if "cpu_spike_threshold" in data:
                th = clamp(float(data["cpu_spike_threshold"]), 15.0, 95.0)
                self.cpu_thresh_var.set(th)
                self.cpu_thresh_label_var.set(f"{th:.0f}%")
            if "spike_hold_ticks" in data:
                ht = int(clamp(float(data["spike_hold_ticks"]), 0.0, 6.0))
                self.hold_ticks_var.set(ht)
                self.hold_ticks_label_var.set(f"{ht}t")
            if "spike_auto_drop" in data:
                self.spike_drop_var.set(bool(data["spike_auto_drop"]))
            if "auto_recall_regime" in data:
                self.auto_recall_var.set(bool(data["auto_recall_regime"]))
            if "auto_bayes" in data:
                self.auto_bayes_var.set(bool(data["auto_bayes"]))
            if "auto_watch_recover" in data:
                self.auto_watch_var.set(bool(data["auto_watch_recover"]))
            if "auto_export_on_fallback" in data and hasattr(self, "auto_export_fb_var"):
                self.auto_export_fb_var.set(bool(data["auto_export_on_fallback"]))
            if "snap_harmonic" in data and hasattr(self, "snap_harmonic_var"):
                self.snap_harmonic_var.set(bool(data["snap_harmonic"]))
            if "bind_fg_priority" in data and hasattr(self, "bind_fg_prio_var"):
                self.bind_fg_prio_var.set(bool(data["bind_fg_priority"]))
            if "win11_ignore_throttle" in data and hasattr(self, "win11_ignore_throttle_var"):
                self.win11_ignore_throttle_var.set(bool(data["win11_ignore_throttle"]))
                self._apply_win11_throttling_toggle()
            if isinstance(data.get("keyword_rules"), list):
                self.engine.keyword_rules = list(data["keyword_rules"])
            if isinstance(data.get("weights"), dict):
                for k in ALL_WEIGHT_KEYS:
                    if k in data["weights"]:
                        self.engine.weights[k] = float(data["weights"][k])
            if "target_ms" in data:
                finest_ms = self._get_effective_finest_ms()
                coarsest_ms = max(finest_ms + 0.5, ns100_to_ms(self.min_res_100ns.value))
                t_ms = clamp(float(data["target_ms"]), finest_ms, coarsest_ms)
                self.res_ms_var.set(round(t_ms, 2))
                self.on_timer_slider_change(self.res_ms_var.get())
            if "priority_idx" in data:
                p_idx = int(clamp(float(data["priority_idx"]), 0.0, float(len(PRIORITY_LEVELS) - 1)))
                self.prio_index_var.set(p_idx)
                self.on_priority_slider_change(p_idx)

            self._save_reboot_memory()
            self.engine.log_event("PRESET", f"Imported {Path(path).name}")
            self._refresh_aux_views()
            messagebox.showinfo("Preset Imported", f"Loaded preset from:\n{Path(path).name}")
        except Exception as exc:
            messagebox.showerror("Import Error", f"Failed to import preset: {exc}")

    def export_telemetry(self, silent: bool = False):
        payload = {
            "exported_at": datetime.now().isoformat(),
            "elevated_admin": is_admin_user(),
            "use_default_fallback": bool(self.use_default_fallback_var.get()),
            "auto_profile": bool(self.auto_profile_var.get()),
            "fast_target_mode": bool(self.fast_target_var.get()),
            "game_and_net": {
                "game_boost_mode": bool(self.game_boost_var.get()),
                "auto_game_boost": bool(self.auto_game_boost_var.get()),
                "locked_dns": self.dns_selector.locked_dns,
                "booster_status": self.game_booster.last_status,
                "ping_ms": self._last_net_sample.get("ping_ms", 0.0),
                "jitter_ms": self._last_net_sample.get("jitter_ms", 0.0),
                "loss_pct": self._last_net_sample.get("loss_pct", 0.0),
                "signal_quality": self._last_net_sample.get("quality", "READY"),
            },
            "ai_tick_ms": int(round(float(self.ai_tick_ms_var.get()))),
            "detected_profile": self.engine.last_detected_profile,
            "profile_reason": self.engine.last_profile_reason,
            "second_opinion_dialogue": self.last_dialogue_summary,
            "bifurcation_and_echo": {
                "bifurcation_index": self.engine.bifurcation_echo.last_bifurcation_index,
                "bifurcation_alert": self.engine.bifurcation_echo.last_bifurcation_alert,
                "echo_score": self.engine.bifurcation_echo.last_echo_score,
                "dominant_lag": self.engine.bifurcation_echo.last_dominant_lag,
            },
            "causal_thermodynamics": {
                "causal_score": self.engine.causal_thermo.last_causal_score,
                "precursor_active": self.engine.causal_thermo.last_precursor_active,
                "lag_weights": self.engine.causal_thermo.lag_weights,
                "free_energy_F": self.engine.causal_thermo.last_free_energy,
                "internal_U": self.engine.causal_thermo.last_internal_u,
                "temperature_T": self.engine.causal_thermo.last_temperature,
                "entropy_S": self.engine.causal_thermo.last_entropy_s,
            },
            "system": {
                "cpu_pct": self.activity_monitor.last_cpu_pct,
                "kernel_ratio": self.activity_monitor.last_kernel_ratio,
                "input_idle_ms": self.activity_monitor.last_input_idle_ms,
                "foreground_title": self.activity_monitor.last_fg_title,
                "foreground_exe": self.activity_monitor.last_fg_exe,
                "on_ac": self.activity_monitor.on_ac_power,
                "battery_pct": self.activity_monitor.battery_pct,
                "mem_load_pct": self.activity_monitor.mem_load_pct,
            },
            "quantum_lattice": {
                "coherence": self.engine.quantum_lattice.last_coherence,
                "cancellation_target_ms": self.engine.quantum_lattice.last_cancellation_ms,
                "synaptic_weights": self.engine.quantum_lattice.synaptic_weights,
            },
            "hypothesis": self.engine.last_hypothesis,
            "root_cause": self.engine.last_root_cause,
            "entropy_index": self.engine.phase_ledger.entropy_index,
            "learning_rate": self.engine.learning_rate,
            "quarantined_bands": dict(self.engine._band_quarantine),
            "weights": self.engine.weights,
            "app_profiles": self.engine.app_profiles,
            "keyword_rules": self.engine.keyword_rules,
            "forecast_cone_t1_t5": self.engine.last_forecast_cone,
            "cot_steps": self.engine.last_cot_steps,
            "events": self.engine.event_log,
        }
        try:
            TELEMETRY_EXPORT_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            if not silent:
                messagebox.showinfo(
                    "Telemetry Exported",
                    f"Saved telemetry to:\n{TELEMETRY_EXPORT_FILE.name}",
                )
        except OSError as exc:
            if not silent:
                messagebox.showerror("Export Error", f"Could not save telemetry: {exc}")

    def refresh_status(self):
        self.query_resolution()
        cur_ms = ns100_to_ms(self.cur_res_100ns.value)
        req_state = "Active" if self.active_request else "Default"
        fg_display = (self.activity_monitor.last_fg_title or "(idle)")[:36]
        exe_display = f" [{self.activity_monitor.last_fg_exe}]" if self.activity_monitor.last_fg_exe else ""
        ping_val = self._last_net_sample.get("ping_ms", 0.0)
        jit_val = self._last_net_sample.get("jitter_ms", 0.0)
        loss_val = self._last_net_sample.get("loss_pct", 0.0)
        qual_val = self._last_net_sample.get("quality", "READY")
        net_pill = f"PNG:{ping_val:.0f}ms" if ping_val > 0 else "NET:RDY"
        mode_tag = "GAME+AI" if (self.ai_enabled and self.game_booster.active) else ("AI-AUTO" if self.ai_enabled else ("GAME-BST" if self.game_booster.active else "MANUAL"))
        prof_mode = "AUTO" if (hasattr(self, "auto_profile_var") and self.auto_profile_var.get()) else "MAN"
        fb_def = "ON" if (hasattr(self, "use_default_fallback_var") and self.use_default_fallback_var.get()) else "OFF"

        self.pill_sys_var.set(f"SYS: {mode_tag}")
        self.pill_prof_var.set(f"PROF({prof_mode}): {self.strategy_var.get()[:12]}")
        self.pill_timer_var.set(f"TMR: {cur_ms:.2f}ms")
        self.pill_cpu_var.set(f"CPU: {self.activity_monitor.last_cpu_pct:.1f}%")
        self.pill_ram_var.set(f"RAM: {self.activity_monitor.mem_load_pct:.0f}%")
        self.pill_net_var.set(net_pill)
        if hasattr(self, "net_stats_var") and not self._dns_scan_running:
            self.net_stats_var.set(
                f"Ping: {ping_val:.0f} ms  |  Jitter: {jit_val:.1f} ms  |  Loss: {loss_val:.0f}%  |  Signal: {qual_val}  |  Boost: {self.game_booster.last_status}"
            )
        self.fg_bar_var.set(
            f"FG: {fg_display}{exe_display}  |  F: {self.engine.causal_thermo.last_free_energy:.2f}  |  REQ: {req_state}  |  FB-DEF: {fb_def}"
        )
        self.sync_boost_button_visual()
        self.redraw_telemetry_graph()

    def on_close(self):
        try:
            if self.ai_timer_id is not None:
                self.root.after_cancel(self.ai_timer_id)
            if self.collab_timer_id is not None:
                self.root.after_cancel(self.collab_timer_id)
            self._save_reboot_memory()
            if hasattr(self, "dns_selector"):
                self.dns_selector.release_to_dhcp()
            if hasattr(self, "game_booster") and self.game_booster.active:
                self.game_booster.disengage()
            self._release_timer_resolution()
        finally:
            self._clear_session_heartbeat()
            self.root.destroy()


def _parse_cli_args():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--autostart-ai", action="store_true")
    parser.add_argument("--minimized", action="store_true")
    args, _ = parser.parse_known_args()
    return args


if __name__ == "__main__":
    cli_args = _parse_cli_args()
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    if cli_args.minimized:
        root.iconify()
    app = AITimerPolicyGUI(root, autostart_ai=cli_args.autostart_ai)
    root.mainloop()