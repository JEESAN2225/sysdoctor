"""Turn raw measurements into findings with a status and, when needed, a fix."""
from __future__ import annotations

import time
from typing import Callable, Dict, List, Optional

from . import core

OK, WARN, FAIL, INFO = "OK", "WARN", "FAIL", "INFO"

Finding = Dict[str, object]


def finding(status: str, area: str, title: str, detail: str = "", fix: str = "") -> Finding:
    return {"status": status, "area": area, "title": title, "detail": detail, "fix": fix}


# thresholds in one place so they are easy to change
DISK_WARN, DISK_FAIL = 85.0, 95.0
MEM_WARN, MEM_FAIL = 85.0, 95.0
UPTIME_WARN_DAYS = 60
DNS_SLOW_MS = 500.0


def check_system() -> List[Finding]:
    i = core.os_info()
    up = core.uptime_seconds()
    out = [finding(INFO, "System", "%s, %s" % (i["os"], i["arch"]),
                   "host %s, %s CPUs, kernel %s" % (i["hostname"], i["cpus"], i["kernel"]))]
    if up is None:
        out.append(finding(INFO, "System", "Uptime unknown"))
    else:
        days = up / 86400.0
        if days > UPTIME_WARN_DAYS:
            out.append(finding(WARN, "System", "Up for %s" % core.human_duration(up),
                               "A very long uptime usually means pending updates have never been applied.",
                               "Apply updates and restart."))
        else:
            out.append(finding(OK, "System", "Up for %s" % core.human_duration(up)))
    load = core.load_average()
    cpus = i["cpus"] or 1
    if load:
        status = WARN if load[0] > cpus * 1.5 else OK
        out.append(finding(status, "System", "Load average %.2f %.2f %.2f" % load,
                           "%d CPUs" % cpus, "Check the biggest processes below." if status == WARN else ""))
    return out


def check_memory() -> List[Finding]:
    mem = core.memory()
    if not mem:
        return [finding(INFO, "Memory", "Memory could not be read")]
    total, avail = mem
    used_pct = (total - avail) * 100.0 / total if total else 0.0
    text = "%.0f%% used, %s free of %s" % (used_pct, core.human_bytes(avail), core.human_bytes(total))
    if used_pct >= MEM_FAIL:
        return [finding(FAIL, "Memory", text, "", "Close the biggest processes below or add memory.")]
    if used_pct >= MEM_WARN:
        return [finding(WARN, "Memory", text, "", "Check the biggest processes below.")]
    return [finding(OK, "Memory", text)]


def check_disks() -> List[Finding]:
    rows = core.disks()
    if not rows:
        return [finding(INFO, "Disks", "No disks could be read")]
    out = []
    for d in rows:
        text = "%s: %.0f%% used, %s free of %s" % (
            d["path"], d["percent"], core.human_bytes(d["free"]), core.human_bytes(d["total"]))
        if d["percent"] >= DISK_FAIL:
            out.append(finding(FAIL, "Disks", text, "", "Free space now: empty trash, clear caches and old logs."))
        elif d["percent"] >= DISK_WARN:
            out.append(finding(WARN, "Disks", text, "", "Plan to free space before it fills."))
        else:
            out.append(finding(OK, "Disks", text))
    return out


def check_network(host: str = "example.com", target: str = "1.1.1.1:443") -> List[Finding]:
    out = []
    thost, tport = core.parse_target(target)
    conn = core.tcp_connect(thost, tport)
    if conn["ok"]:
        out.append(finding(OK, "Network", "Internet reachable (%s:%d in %.0f ms)" % (thost, tport, conn["ms"])))
        internet = True
    else:
        out.append(finding(FAIL, "Network", "No connection to %s:%d" % (thost, tport), str(conn["error"]),
                           "Check cable or Wi-Fi, the router, and any firewall or proxy."))
        internet = False
    dns = core.resolve(host)
    if dns["ok"]:
        slow = dns["ms"] > DNS_SLOW_MS
        out.append(finding(WARN if slow else OK, "Network",
                           "DNS resolves %s in %.0f ms" % (host, dns["ms"]),
                           ", ".join(dns["addresses"][:3]),
                           "Try another DNS server (1.1.1.1 or 8.8.8.8)." if slow else ""))
    elif internet:
        out.append(finding(FAIL, "Network", "DNS cannot resolve %s" % host, str(dns["error"]),
                           "The link works but names do not resolve: change the DNS server."))
    else:
        out.append(finding(FAIL, "Network", "DNS cannot resolve %s" % host, str(dns["error"]),
                           "Fix the connection first."))
    return out


def check_ports() -> List[Finding]:
    rows = core.listening_ports()
    if not rows:
        return [finding(INFO, "Ports", "No listening TCP ports found, or they could not be read",
                        "", "Run as administrator or root to see all of them.")]
    exposed = [r for r in rows if r["exposure"] != "local only"]
    out = [finding(INFO, "Ports", "%d listening TCP ports, %d reachable from other machines" % (len(rows), len(exposed)))]
    for r in exposed:
        why = core.RISKY_PORTS.get(r["port"])
        who = r["process"] or ("pid %s" % r["pid"] if r["pid"] else "unknown process")
        where = "%s:%d (%s)" % (r["address"], r["port"], who)
        if why:
            out.append(finding(WARN, "Ports", "%s is open to the network: %s" % (why, where), "",
                               "Close it, bind it to 127.0.0.1, or block it in the firewall unless you need it."))
    return out


def check_firewall() -> List[Finding]:
    state, detail = core.firewall_state()
    if state == "on":
        return [finding(OK, "Firewall", "Firewall on", detail)]
    if state == "off":
        return [finding(WARN, "Firewall", "Firewall off", detail, "Turn the firewall on.")]
    return [finding(INFO, "Firewall", "Firewall state unknown", detail)]


def check_processes(limit: int = 5) -> List[Finding]:
    rows = core.processes(limit)
    if not rows:
        return [finding(INFO, "Processes", "Process list could not be read")]
    lines = ["%s (pid %d) %s" % (r["name"], r["pid"], core.human_bytes(r["rss"])) for r in rows]
    return [finding(INFO, "Processes", "Biggest processes by memory", "; ".join(lines))]


CHECKS: Dict[str, Callable[..., List[Finding]]] = {
    "system": check_system,
    "memory": check_memory,
    "disks": check_disks,
    "network": check_network,
    "ports": check_ports,
    "firewall": check_firewall,
    "processes": check_processes,
}


def run_all(only: Optional[List[str]] = None, skip: Optional[List[str]] = None, **options) -> Dict[str, object]:
    started = time.time()
    findings: List[Finding] = []
    for name, fn in CHECKS.items():
        if only and name not in only:
            continue
        if skip and name in skip:
            continue
        try:
            if name == "network":
                findings += fn(options.get("dns_host", "example.com"), options.get("target", "1.1.1.1:443"))
            else:
                findings += fn()
        except Exception as exc:  # a broken collector must never hide the others
            findings.append(finding(INFO, name.title(), "Check could not run", "%s: %s" % (exc.__class__.__name__, exc)))
    counts = {s: sum(1 for f in findings if f["status"] == s) for s in (OK, WARN, FAIL, INFO)}
    return {
        "tool": "sysdoctor",
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": core.os_info(),
        "findings": findings,
        "counts": counts,
        "seconds": round(time.time() - started, 2),
    }


def exit_code(report: Dict[str, object]) -> int:
    counts = report["counts"]
    if counts[FAIL]:
        return 2
    if counts[WARN]:
        return 1
    return 0
