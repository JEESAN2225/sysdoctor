"""Collectors and parsers. Standard library only.

Every OS-specific command has a parser that takes plain text, so the parsers can be
tested on any machine with sample output from the other systems.
"""
from __future__ import annotations

import csv
import io
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple

RISKY_PORTS = {
    21: "FTP (unencrypted)",
    23: "Telnet (unencrypted)",
    139: "NetBIOS",
    445: "SMB file sharing",
    1433: "SQL Server",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC remote screen",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


def system() -> str:
    """'Linux', 'Darwin' or 'Windows'."""
    return platform.system()


def run(cmd: List[str], timeout: float = 8.0) -> Optional[str]:
    """Run a command without a shell. Return its stdout, or None if it could not run."""
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, **kwargs
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.decode("utf-8", "replace")


def human_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            return "%d B" % n if unit == "B" else "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f TB" % n


def human_duration(seconds: float) -> str:
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return "%dd %dh %dm" % (days, hours, minutes)
    if hours:
        return "%dh %dm" % (hours, minutes)
    return "%dm" % minutes


# ---------------------------------------------------------------- system info

def parse_os_release(text: str) -> Optional[str]:
    for line in text.splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def os_info() -> Dict[str, object]:
    sysname = system()
    pretty = platform.platform()
    if sysname == "Linux":
        try:
            with open("/etc/os-release", encoding="utf-8") as fh:
                pretty = parse_os_release(fh.read()) or pretty
        except OSError:
            pass
    elif sysname == "Darwin":
        ver = (run(["sw_vers", "-productVersion"]) or "").strip() or platform.mac_ver()[0]
        pretty = ("macOS " + ver).strip()
    elif sysname == "Windows":
        release = platform.release()
        try:
            build = int(platform.version().split(".")[-1])
        except ValueError:
            build = 0
        if release == "10" and build >= 22000:
            release = "11"  # Windows 11 still reports release 10
        pretty = "Windows %s (build %s)" % (release, build or platform.version())
    return {
        "os": pretty,
        "system": sysname,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "hostname": socket.gethostname(),
        "cpus": os.cpu_count() or 0,
        "python": platform.python_version(),
    }


# --------------------------------------------------------------------- memory

def parse_meminfo(text: str) -> Optional[Tuple[int, int]]:
    values = {}
    for line in text.splitlines():
        m = re.match(r"(\w+):\s+(\d+)\s*kB", line)
        if m:
            values[m.group(1)] = int(m.group(2)) * 1024
    if "MemTotal" not in values:
        return None
    avail = values.get("MemAvailable")
    if avail is None:
        avail = values.get("MemFree", 0) + values.get("Buffers", 0) + values.get("Cached", 0)
    return values["MemTotal"], avail


def parse_vm_stat(text: str, total: int) -> Optional[int]:
    """macOS: available memory in bytes from `vm_stat` output."""
    m = re.search(r"page size of (\d+) bytes", text)
    if not m:
        return None
    page = int(m.group(1))
    pages = {}
    for line in text.splitlines():
        mm = re.match(r"(Pages [A-Za-z ]+?):\s+(\d+)\.", line)
        if mm:
            pages[mm.group(1)] = int(mm.group(2))
    free = pages.get("Pages free", 0) + pages.get("Pages inactive", 0) + pages.get("Pages speculative", 0)
    return min(total, free * page)


def memory() -> Optional[Tuple[int, int]]:
    """(total, available) in bytes, or None if it cannot be read."""
    sysname = system()
    if sysname == "Linux":
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                return parse_meminfo(fh.read())
        except OSError:
            return None
    if sysname == "Darwin":
        total_txt = run(["sysctl", "-n", "hw.memsize"])
        vm_txt = run(["vm_stat"])
        if not total_txt or not vm_txt:
            return None
        total = int(total_txt.strip())
        avail = parse_vm_stat(vm_txt, total)
        return (total, avail) if avail is not None else None
    if sysname == "Windows":
        import ctypes

        class _MemStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = _MemStatus()
        status.dwLength = ctypes.sizeof(status)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):  # type: ignore[attr-defined]
            return None
        return int(status.ullTotalPhys), int(status.ullAvailPhys)
    return None


# --------------------------------------------------------------------- uptime

def parse_boottime(text: str, now: Optional[float] = None) -> Optional[float]:
    """macOS `sysctl -n kern.boottime` -> seconds since boot."""
    m = re.search(r"sec\s*=\s*(\d+)", text)
    if not m:
        return None
    return (now if now is not None else time.time()) - int(m.group(1))


def uptime_seconds() -> Optional[float]:
    sysname = system()
    if sysname == "Linux":
        try:
            with open("/proc/uptime", encoding="utf-8") as fh:
                return float(fh.read().split()[0])
        except (OSError, ValueError, IndexError):
            return None
    if sysname == "Darwin":
        text = run(["sysctl", "-n", "kern.boottime"])
        return parse_boottime(text) if text else None
    if sysname == "Windows":
        import ctypes

        fn = ctypes.windll.kernel32.GetTickCount64  # type: ignore[attr-defined]
        fn.restype = ctypes.c_ulonglong
        return fn() / 1000.0
    return None


def load_average() -> Optional[Tuple[float, float, float]]:
    if hasattr(os, "getloadavg"):
        try:
            return os.getloadavg()
        except OSError:
            return None
    return None


# ---------------------------------------------------------------------- disks

_SKIP_FS = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs",
    "debugfs", "tracefs", "configfs", "fusectl", "pstore", "bpf", "mqueue", "hugetlbfs",
    "squashfs", "iso9660", "autofs", "binfmt_misc", "nsfs", "ramfs", "efivarfs", "rpc_pipefs",
}
_SKIP_PREFIX = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/snap")


def parse_proc_mounts(text: str) -> List[str]:
    paths = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mount = parts[1].replace("\\040", " ")
        if parts[2] in _SKIP_FS or mount.startswith(_SKIP_PREFIX):
            continue
        paths.append(mount)
    return paths


def mount_points() -> List[str]:
    sysname = system()
    paths: List[str] = []
    if sysname == "Linux":
        try:
            with open("/proc/mounts", encoding="utf-8") as fh:
                paths = parse_proc_mounts(fh.read())
        except OSError:
            paths = ["/"]
    elif sysname == "Darwin":
        paths = ["/"]
        if os.path.isdir("/Volumes"):
            for name in sorted(os.listdir("/Volumes")):
                p = os.path.join("/Volumes", name)
                if os.path.ismount(p):
                    paths.append(p)
    elif sysname == "Windows":
        import ctypes

        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            root = letter + ":\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # type: ignore[attr-defined]  # DRIVE_FIXED
                paths.append(root)
    else:
        paths = [os.path.abspath(os.sep)]
    seen = set()
    result = []
    for p in paths or ["/"]:
        try:
            dev = os.stat(p).st_dev
        except OSError:
            continue
        if dev in seen and sysname != "Windows":
            continue  # bind mounts of the same filesystem
        seen.add(dev)
        result.append(p)
    return result


def disks() -> List[Dict[str, object]]:
    rows = []
    for path in mount_points():
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            continue
        if usage.total <= 0:
            continue
        rows.append({
            "path": path,
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": round(usage.used * 100.0 / usage.total, 1),
        })
    return rows


# ------------------------------------------------------------------ listening

def split_hostport(value: str) -> Tuple[str, int]:
    host, _, port = value.rpartition(":")
    host = host.strip("[]")
    if "%" in host:
        host = host.split("%", 1)[0]
    if host in ("*", ""):
        host = "0.0.0.0"
    return host, int(port)


def _port_row(address: str, port: int, pid: Optional[int], process: str) -> Dict[str, object]:
    return {"proto": "tcp", "address": address, "port": port, "pid": pid, "process": process,
            "exposure": exposure(address)}


def exposure(address: str) -> str:
    if address in ("0.0.0.0", "::", "*", ""):
        return "all interfaces"
    if address.startswith("127.") or address == "::1" or address.startswith("::ffff:127."):
        return "local only"
    return "specific address"


def parse_ss(text: str) -> List[Dict[str, object]]:
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        try:
            host, port = split_hostport(parts[3])
        except ValueError:
            continue
        m = re.search(r'\("([^"]+)",pid=(\d+)', line)
        rows.append(_port_row(host, port, int(m.group(2)) if m else None, m.group(1) if m else ""))
    return rows


def parse_proc_net_tcp(text: str, v6: bool) -> List[Dict[str, object]]:
    rows = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[3] != "0A":
            continue
        addr_hex, port_hex = fields[1].split(":")
        if v6:
            raw = b"".join(bytes.fromhex(addr_hex[i:i + 8])[::-1] for i in range(0, 32, 8))
            address = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            address = socket.inet_ntoa(bytes.fromhex(addr_hex)[::-1])
        rows.append(_port_row(address, int(port_hex, 16), None, ""))
    return rows


def parse_lsof(text: str) -> List[Dict[str, object]]:
    rows = []
    for line in text.splitlines():
        if "(LISTEN)" not in line:
            continue
        parts = line.split()
        if len(parts) < 9:
            continue
        try:
            host, port = split_hostport(parts[-2])
            pid = int(parts[1])
        except ValueError:
            continue
        rows.append(_port_row(host, port, pid, parts[0].replace("\\x20", " ")))
    return rows


def parse_netstat_windows(text: str) -> List[Dict[str, object]]:
    """Listening sockets from `netstat -ano -p TCP`. The state word is localised on
    non-English Windows, so a listener is recognised by its empty remote address."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        if parts[2] not in ("0.0.0.0:0", "[::]:0", "*:*"):
            continue
        try:
            host, port = split_hostport(parts[1])
            pid = int(parts[-1])
        except ValueError:
            continue
        rows.append(_port_row(host, port, pid, ""))
    return rows


def listening_ports() -> List[Dict[str, object]]:
    sysname = system()
    rows: List[Dict[str, object]] = []
    if sysname == "Linux":
        text = run(["ss", "-H", "-ltnp"])
        if text:
            rows = parse_ss(text)
        else:
            for name, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
                try:
                    with open(name, encoding="utf-8") as fh:
                        rows += parse_proc_net_tcp(fh.read(), v6)
                except OSError:
                    pass
    elif sysname == "Darwin":
        text = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        rows = parse_lsof(text) if text else []
    elif sysname == "Windows":
        text = run(["netstat", "-ano", "-p", "TCP"])
        rows = parse_netstat_windows(text) if text else []
        names = {p["pid"]: p["name"] for p in processes(limit=100000)}
        for r in rows:
            r["process"] = names.get(r["pid"], "")
    unique = {}
    for r in rows:
        unique[(r["address"], r["port"])] = r
    return sorted(unique.values(), key=lambda r: (r["port"], str(r["address"])))


# ------------------------------------------------------------------ processes

def parse_ps(text: str) -> List[Dict[str, object]]:
    rows = []
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 5:
            continue
        try:
            rows.append({
                "pid": int(parts[0]),
                "rss": int(parts[1]) * 1024,
                "cpu": float(parts[2]),
                "name": parts[4].strip().replace("\\", "/").rsplit("/", 1)[-1],  # macOS prints the full path
            })
        except ValueError:
            continue
    return rows


def parse_tasklist(text: str) -> List[Dict[str, object]]:
    rows = []
    for rec in csv.reader(io.StringIO(text)):
        if len(rec) < 5:
            continue
        digits = re.sub(r"\D", "", rec[4])
        try:
            rows.append({"pid": int(rec[1]), "rss": int(digits or 0) * 1024, "cpu": None, "name": rec[0]})
        except ValueError:
            continue
    return rows


def _linux_names(rows: List[Dict[str, object]]) -> List[Dict[str, object]]:
    """Linux `comm` is cut at 15 characters and can hold a rewritten title such as
    'next-server (v1'. Use the executable name from /proc/<pid>/exe when it can be read."""
    for r in rows:
        try:
            exe = os.readlink("/proc/%d/exe" % r["pid"])
        except OSError:
            continue
        base = os.path.basename(exe.replace(" (deleted)", ""))
        if base:
            r["name"] = base
    return rows


def processes(limit: int = 5) -> List[Dict[str, object]]:
    """Largest processes by memory use."""
    if system() == "Windows":
        text = run(["tasklist", "/FO", "CSV", "/NH"], timeout=15)
        rows = parse_tasklist(text) if text else []
    else:
        # ucomm is the bare program name on macOS; on Linux comm is already the short name
        text = run(["ps", "-Ao", "pid=,rss=,%cpu=,%mem=,comm="], timeout=15)
        rows = parse_ps(text) if text else []
        if system() == "Linux":
            rows = _linux_names(rows)
    rows.sort(key=lambda r: r["rss"], reverse=True)
    return rows[:limit]


# -------------------------------------------------------------------- network

def resolve(host: str, timeout: float = 4.0) -> Dict[str, object]:
    out: Dict[str, object] = {}

    def work() -> None:
        started = time.monotonic()
        try:
            infos = socket.getaddrinfo(host, None)
            out["addresses"] = sorted({str(i[4][0]) for i in infos})
            out["ms"] = round((time.monotonic() - started) * 1000.0, 1)
            out["ok"] = True
        except OSError as exc:
            out["ok"] = False
            out["error"] = str(exc)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return {"ok": False, "error": "timed out after %gs" % timeout}
    return out


def tcp_connect(host: str, port: int, timeout: float = 3.0) -> Dict[str, object]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}
    return {"ok": True, "ms": round((time.monotonic() - started) * 1000.0, 1)}


def parse_target(text: str, default_port: int = 443) -> Tuple[str, int]:
    """'host', 'host:port', '[::1]:443' or a bare IPv6 address."""
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if text.count(":") == 1:
        host, port = text.split(":")
        return host, int(port)
    return text, default_port


# ------------------------------------------------------------------- firewall

def parse_iptables_policy(text: str) -> Optional[Tuple[str, str]]:
    """Judge the INPUT chain of `iptables -S INPUT`: a DROP policy or any rule means filtering is in use."""
    m = re.search(r"^-P INPUT (\w+)", text, flags=re.M)
    if not m:
        return None
    rules = [l for l in text.splitlines() if l.startswith("-A INPUT")]
    if m.group(1) in ("DROP", "REJECT") or rules:
        return "on", "iptables INPUT policy %s, %d rules" % (m.group(1), len(rules))
    return "off", "iptables INPUT policy ACCEPT with no rules"


def parse_nft_policy(text: str) -> Optional[Tuple[str, str]]:
    m = re.search(r"hook input .*?policy (\w+)", text, flags=re.S)
    if not m:
        return None
    rules = [l for l in text.splitlines() if l.strip() and not re.search(r"(chain|type|^\s*}|policy)", l)]
    if m.group(1) == "drop" or rules:
        return "on", "nftables input policy %s, %d rules" % (m.group(1), len(rules))
    return "off", "nftables input policy accept with no rules"


def firewall_state() -> Tuple[str, str]:
    """('on'|'off'|'unknown', detail). Best effort: some tools need administrator rights."""
    sysname = system()
    if sysname == "Windows":
        text = run(["netsh", "advfirewall", "show", "allprofiles", "state"]) or ""
        states = re.findall(r"State\s+(ON|OFF)", text, flags=re.I)
        if states:
            off = [s for s in states if s.upper() == "OFF"]
            return ("off", "%d of %d profiles off" % (len(off), len(states))) if off else ("on", "all profiles on")
    elif sysname == "Darwin":
        text = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]) or ""
        if "enabled" in text.lower():
            return "on", "application firewall enabled"
        if "disabled" in text.lower():
            return "off", "application firewall disabled"
    elif sysname == "Linux":
        text = run(["ufw", "status"]) or ""
        if re.search(r"Status:\s+active", text):
            return "on", "ufw active"
        if re.search(r"Status:\s+inactive", text):
            return "off", "ufw inactive"
        text = run(["firewall-cmd", "--state"]) or ""
        if text.strip() == "running":
            return "on", "firewalld running"
        text = run(["iptables", "-S", "INPUT"]) or ""
        policy = parse_iptables_policy(text)
        if policy is not None:
            return policy
        text = run(["nft", "list", "chain", "inet", "filter", "input"]) or ""
        policy = parse_nft_policy(text)
        if policy is not None:
            return policy
    return "unknown", "could not be read (may need administrator rights)"
