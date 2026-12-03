"""Command line interface and report formats (text, JSON, HTML)."""
from __future__ import annotations

import argparse
import html
import json
import os
import sys
from typing import Dict, List, Optional

from . import __version__, checks

_COLORS = {"OK": "32", "WARN": "33", "FAIL": "31", "INFO": "36"}


def _use_color(stream, mode: str) -> bool:
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    if mode == "always":
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def render_text(report: Dict[str, object], color: bool = False) -> str:
    def paint(status: str) -> str:
        label = "%-4s" % status
        return "\033[%sm%s\033[0m" % (_COLORS[status], label) if color else label

    host = report["host"]
    lines = ["sysdoctor %s  %s  %s" % (__version__, host["hostname"], report["generated"]), ""]
    area = None
    for f in report["findings"]:
        if f["area"] != area:
            area = f["area"]
            lines.append(area)
        lines.append("  %s %s" % (paint(f["status"]), f["title"]))
        if f["detail"]:
            lines.append("       %s" % f["detail"])
        if f["fix"]:
            lines.append("       fix: %s" % f["fix"])
    c = report["counts"]
    lines += ["", "%d ok, %d warnings, %d failures  (%.1fs)" % (c["OK"], c["WARN"], c["FAIL"], report["seconds"])]
    return "\n".join(lines) + "\n"


_CSS = (
    "body{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e2e8f0;margin:0;padding:32px}"
    "main{max-width:860px;margin:auto}h1{margin:0 0 4px}.sub{color:#94a3b8;margin-bottom:24px}"
    "h2{margin:28px 0 8px;font-size:16px;color:#4ade80;text-transform:uppercase;letter-spacing:.06em}"
    ".row{background:#111c2e;border-radius:10px;padding:10px 14px;margin:6px 0;border-left:4px solid #475569}"
    ".OK{border-color:#16A34A}.WARN{border-color:#f59e0b}.FAIL{border-color:#ef4444}.INFO{border-color:#38bdf8}"
    ".tag{display:inline-block;min-width:48px;font-weight:700;font-size:12px}"
    ".d{color:#94a3b8;font-size:13px}.fix{color:#fbbf24;font-size:13px}"
)


def render_html(report: Dict[str, object]) -> str:
    esc = html.escape
    host = report["host"]
    parts = ["<!doctype html><meta charset=utf-8><title>sysdoctor report</title><style>%s</style><main>" % _CSS,
             "<h1>sysdoctor report</h1><div class=sub>%s, %s, %s</div>" % (
                 esc(str(host["hostname"])), esc(str(host["os"])), esc(str(report["generated"])))]
    area = None
    for f in report["findings"]:
        if f["area"] != area:
            area = f["area"]
            parts.append("<h2>%s</h2>" % esc(str(area)))
        parts.append("<div class='row %s'><span class=tag>%s</span> %s" % (f["status"], f["status"], esc(str(f["title"]))))
        if f["detail"]:
            parts.append("<div class=d>%s</div>" % esc(str(f["detail"])))
        if f["fix"]:
            parts.append("<div class=fix>Fix: %s</div>" % esc(str(f["fix"])))
        parts.append("</div>")
    c = report["counts"]
    parts.append("<p class=sub>%d ok, %d warnings, %d failures</p></main>" % (c["OK"], c["WARN"], c["FAIL"]))
    return "".join(parts)


def build_parser() -> argparse.ArgumentParser:
    names = ", ".join(checks.CHECKS)
    p = argparse.ArgumentParser(
        prog="sysdoctor",
        description="One-command health check for Linux, macOS and Windows. Read-only: it changes nothing.",
        epilog="Exit code: 0 all good, 1 warnings, 2 failures. Checks: " + names,
    )
    p.add_argument("--only", metavar="LIST", help="comma-separated checks to run")
    p.add_argument("--skip", metavar="LIST", help="comma-separated checks to skip")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--html", metavar="FILE", help="also write an HTML report to FILE")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    p.add_argument("--dns-host", default="example.com", metavar="NAME", help="name used for the DNS test")
    p.add_argument("--target", default="1.1.1.1:443", metavar="HOST[:PORT]", help="address used for the connectivity test")
    p.add_argument("--offline", action="store_true", help="skip the network check")
    p.add_argument("--version", action="version", version="sysdoctor " + __version__)
    return p


def _split(value: Optional[str]) -> Optional[List[str]]:
    return [v.strip().lower() for v in value.split(",") if v.strip()] if value else None


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    only, skip = _split(args.only), _split(args.skip) or []
    unknown = [n for n in (only or []) + skip if n not in checks.CHECKS]
    if unknown:
        sys.stderr.write("sysdoctor: unknown check %s (choose from %s)\n" % (", ".join(unknown), ", ".join(checks.CHECKS)))
        return 64
    if args.offline:
        skip.append("network")
    _enable_windows_ansi()
    report = checks.run_all(only, skip, dns_host=args.dns_host, target=args.target)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(report))
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(render_text(report, _use_color(sys.stdout, args.color)))
    return checks.exit_code(report)
