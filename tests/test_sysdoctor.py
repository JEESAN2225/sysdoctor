"""Tests run on any OS: parsers take plain text, so sample output from every system is used."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from sysdoctor import checks, cli, core  # noqa: E402

MEMINFO = """MemTotal:        8000000 kB
MemFree:          500000 kB
MemAvailable:    2000000 kB
Buffers:          100000 kB
Cached:          1000000 kB
"""

VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                            200000.
Pages inactive:                           50000.
Pages speculative:                         5000.
"""

SS = """LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=801,fd=3))
LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=900,fd=6))
LISTEN 0 128 [::]:3306 [::]:* users:(("mysqld",pid=950,fd=22))
LISTEN 0 128 *:8080 *:*
"""

LSOF = """COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
rapportd    412 me    9u  IPv4 0x1      0t0  TCP *:49152 (LISTEN)
Code\\x20Helper 777 me   18u  IPv4 0x2      0t0  TCP 127.0.0.1:3000 (LISTEN)
postgres   1200 me    7u  IPv6 0x3      0t0  TCP [::1]:5432 (LISTEN)
"""

NETSTAT_EN = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1020
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1180
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       3300
  TCP    192.168.1.5:50000      93.184.216.34:443      ESTABLISHED     4000
  TCP    [::]:445               [::]:0                 LISTENING       4
"""

NETSTAT_DE = NETSTAT_EN.replace("LISTENING", "ABHÖREN")

PROC_NET_TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0
   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0
   2: 0100007F:9C40 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0
"""

TASKLIST = '"chrome.exe","4120","Console","1","512,340 K"\n"System","4","Services","0","148 K"\n'

PS = """  100 204800 1.5 2.5 /usr/sbin/sshd
  200  10240 0.1 0.1 bash
  300 819200 9.0 9.9 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome
"""


class Parsers(unittest.TestCase):
    def test_meminfo(self):
        self.assertEqual(core.parse_meminfo(MEMINFO), (8000000 * 1024, 2000000 * 1024))

    def test_meminfo_without_available(self):
        total, avail = core.parse_meminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 50 kB\n")
        self.assertEqual(avail, 200 * 1024)

    def test_vm_stat(self):
        self.assertEqual(core.parse_vm_stat(VM_STAT, 10 ** 12), 65000 * 16384)

    def test_vm_stat_never_exceeds_total(self):
        self.assertEqual(core.parse_vm_stat(VM_STAT, 1000), 1000)

    def test_boottime(self):
        text = "{ sec = 1000, usec = 5 } Mon Jan  1 00:16:40 2001"
        self.assertEqual(core.parse_boottime(text, now=4600), 3600)

    def test_os_release(self):
        self.assertEqual(core.parse_os_release('NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'), "Ubuntu 24.04 LTS")

    def test_ss(self):
        rows = core.parse_ss(SS)
        self.assertEqual([r["port"] for r in rows], [22, 6379, 3306, 8080])
        self.assertEqual(rows[0]["process"], "sshd")
        self.assertEqual(rows[1]["exposure"], "local only")
        self.assertEqual(rows[2]["exposure"], "all interfaces")
        self.assertEqual(rows[3]["address"], "0.0.0.0")

    def test_lsof_names_with_spaces(self):
        rows = core.parse_lsof(LSOF)
        self.assertEqual([r["port"] for r in rows], [49152, 3000, 5432])
        self.assertEqual(rows[1]["process"], "Code Helper")
        self.assertEqual(rows[1]["exposure"], "local only")
        self.assertEqual(rows[2]["exposure"], "local only")  # [::1]

    def test_netstat_english_and_localised(self):
        for text in (NETSTAT_EN, NETSTAT_DE):
            rows = core.parse_netstat_windows(text)
            self.assertEqual([r["port"] for r in rows], [135, 3389, 5432, 445])
            self.assertEqual(rows[2]["exposure"], "local only")

    def test_proc_net_tcp(self):
        rows = core.parse_proc_net_tcp(PROC_NET_TCP, v6=False)
        self.assertEqual([(r["address"], r["port"]) for r in rows], [("0.0.0.0", 22), ("127.0.0.1", 6379)])

    def test_tasklist_with_thousands_separator(self):
        rows = core.parse_tasklist(TASKLIST)
        self.assertEqual(rows[0], {"pid": 4120, "rss": 512340 * 1024, "cpu": None, "name": "chrome.exe"})

    def test_ps_keeps_spaces_in_names(self):
        rows = core.parse_ps(PS)
        self.assertEqual(rows[2]["name"], "Google Chrome")
        self.assertEqual(rows[0]["name"], "sshd")

    def test_linux_process_name_comes_from_exe(self):
        rows = [{"pid": os.getpid(), "rss": 1, "cpu": 0.0, "name": "renamed (v1"}]
        if os.path.exists("/proc/%d/exe" % os.getpid()):
            self.assertEqual(core._linux_names(rows)[0]["name"], os.path.basename(os.readlink("/proc/self/exe")))

    def test_nft_policy(self):
        text = "chain input {\n type filter hook input priority 0; policy drop;\n tcp dport 22 accept\n }\n"
        self.assertEqual(core.parse_nft_policy(text)[0], "on")
        text = "chain input {\n type filter hook input priority 0; policy accept;\n }\n"
        self.assertEqual(core.parse_nft_policy(text)[0], "off")

    def test_proc_mounts_filters_virtual(self):
        text = "sysfs /sys sysfs rw 0 0\n/dev/vda2 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/vdb /mnt/data ext4 rw 0 0\n"
        self.assertEqual(core.parse_proc_mounts(text), ["/", "/mnt/data"])

    def test_iptables_policy(self):
        self.assertEqual(core.parse_iptables_policy("-P INPUT ACCEPT\n")[0], "off")
        self.assertEqual(core.parse_iptables_policy("-P INPUT DROP\n")[0], "on")
        self.assertEqual(core.parse_iptables_policy("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n")[0], "on")
        self.assertIsNone(core.parse_iptables_policy(""))

    def test_parse_target(self):
        self.assertEqual(core.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(core.parse_target("1.1.1.1:53"), ("1.1.1.1", 53))
        self.assertEqual(core.parse_target("[::1]:8080"), ("::1", 8080))
        self.assertEqual(core.parse_target("2606:4700::1111"), ("2606:4700::1111", 443))

    def test_human_formats(self):
        self.assertEqual(core.human_bytes(1536), "1.5 KB")
        self.assertEqual(core.human_bytes(5), "5 B")
        self.assertEqual(core.human_duration(90061), "1d 1h 1m")
        self.assertEqual(core.human_duration(300), "5m")


class Thresholds(unittest.TestCase):
    def _with(self, name, value, fn):
        original = getattr(core, name)
        setattr(core, name, value)
        try:
            return fn()
        finally:
            setattr(core, name, original)

    def test_disk_levels(self):
        for pct, want in ((50.0, "OK"), (90.0, "WARN"), (97.0, "FAIL")):
            rows = [{"path": "/", "total": 100, "used": pct, "free": 100 - pct, "percent": pct}]
            res = self._with("disks", lambda: rows, checks.check_disks)
            self.assertEqual(res[0]["status"], want)
            if want != "OK":
                self.assertTrue(res[0]["fix"])

    def test_memory_levels(self):
        for avail, want in ((60, "OK"), (10, "WARN"), (2, "FAIL")):
            res = self._with("memory", lambda: (100, avail), checks.check_memory)
            self.assertEqual(res[0]["status"], want)

    def test_risky_port_flagged_only_when_exposed(self):
        rows = core.parse_ss(SS)
        res = self._with("listening_ports", lambda: rows, checks.check_ports)
        warned = [f["title"] for f in res if f["status"] == "WARN"]
        self.assertEqual(len(warned), 1)            # MySQL on all interfaces; Redis is local only
        self.assertIn("MySQL", warned[0])

    def test_dns_down_but_internet_up(self):
        a = self._with("tcp_connect", lambda h, p, t=3.0: {"ok": True, "ms": 5.0},
                       lambda: self._with("resolve", lambda h, t=4.0: {"ok": False, "error": "nope"}, checks.check_network))
        self.assertEqual([f["status"] for f in a], ["OK", "FAIL"])
        self.assertIn("DNS", a[1]["fix"])

    def test_a_broken_check_does_not_stop_the_report(self):
        original = checks.CHECKS["memory"]
        checks.CHECKS["memory"] = lambda: 1 / 0
        try:
            report = checks.run_all(only=["memory", "disks"])
        finally:
            checks.CHECKS["memory"] = original
        titles = [f["title"] for f in report["findings"]]
        self.assertIn("Check could not run", titles)
        self.assertTrue(any(f["area"] == "Disks" for f in report["findings"]))

    def test_exit_codes(self):
        mk = lambda w, f: {"counts": {"OK": 1, "WARN": w, "FAIL": f, "INFO": 0}}
        self.assertEqual((checks.exit_code(mk(0, 0)), checks.exit_code(mk(2, 0)), checks.exit_code(mk(2, 1))), (0, 1, 2))


class Cli(unittest.TestCase):
    def _run(self, *args):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        return subprocess.run([sys.executable, "-m", "sysdoctor"] + list(args), capture_output=True, text=True, env=env)

    def test_json_is_valid(self):
        res = self._run("--json", "--offline", "--only", "system,memory,disks")
        data = json.loads(res.stdout)
        self.assertEqual(data["tool"], "sysdoctor")
        self.assertTrue(data["findings"])
        self.assertIn(res.returncode, (0, 1, 2))

    def test_unknown_check_is_rejected(self):
        res = self._run("--only", "nope")
        self.assertEqual(res.returncode, 64)
        self.assertIn("unknown check", res.stderr)

    def test_no_color_codes_when_never(self):
        res = self._run("--offline", "--color", "never", "--only", "system")
        self.assertNotIn("\x1b[", res.stdout)

    def test_html_report_is_written_and_escaped(self):
        report = {"host": {"hostname": "<b>x</b>", "os": "T"}, "generated": "now", "counts": {"OK": 0, "WARN": 1, "FAIL": 0},
                  "findings": [{"status": "WARN", "area": "A", "title": "<script>alert(1)</script>", "detail": "", "fix": ""}]}
        out = cli.render_html(report)
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", out)

    def test_it_never_writes_anything(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            before = set(os.listdir(d))
            env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
            subprocess.run([sys.executable, "-m", "sysdoctor", "--offline"], cwd=d, env=env, capture_output=True)
            self.assertEqual(set(os.listdir(d)), before)


if __name__ == "__main__":
    unittest.main()
