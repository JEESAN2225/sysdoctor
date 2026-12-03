# sysdoctor

One command that tells you what is wrong with a computer. It checks disks, memory, uptime, internet, DNS, open ports, the firewall and the heaviest processes on **Linux, macOS and Windows**, and says what to do about each problem.

![Tests](https://github.com/JEESAN2225/sysdoctor/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-16A34A)
![License](https://img.shields.io/badge/License-MIT-16A34A)

- **Read-only.** It never changes, installs or deletes anything, and sends nothing anywhere. The only network traffic is one TCP connection and one DNS lookup, and `--offline` skips both.
- **No dependencies.** Python standard library only, so it runs on a server you cannot install packages on.
- **Built for scripts too.** Plain, JSON or HTML output, and an exit code you can alert on.

## Example

```text
sysdoctor 1.0.0  web-01  2026-12-03 13:41:29

Disks
  OK   /: 11% used, 82.1 GB free of 98.1 GB
  WARN /var/backups: 91% used, 9.0 GB free of 100.0 GB
       fix: Plan to free space before it fills.
Network
  OK   Internet reachable (1.1.1.1:443 in 4 ms)
  OK   DNS resolves example.com in 32 ms
Ports
  INFO 19 listening TCP ports, 8 reachable from other machines
  WARN MySQL is open to the network: :::3306 (mysqld)
       fix: Close it, bind it to 127.0.0.1, or block it in the firewall unless you need it.

6 ok, 2 warnings, 0 failures  (0.1s)
```

## Install

```bash
pip install git+https://github.com/JEESAN2225/sysdoctor.git
sysdoctor
```

Or run it without installing, from a clone:

```bash
git clone https://github.com/JEESAN2225/sysdoctor.git
cd sysdoctor
PYTHONPATH=src python3 -m sysdoctor          # Windows PowerShell: $env:PYTHONPATH="src"; python -m sysdoctor
```

Needs Python 3.8 or newer.

## What it checks

| Check | Reports | Turns into a warning or failure when |
|---|---|---|
| `system` | OS, kernel, CPUs, uptime, load | uptime over 60 days, load above 1.5 per CPU |
| `memory` | used and free memory | 85% used (warn), 95% (fail) |
| `disks` | every fixed disk | 85% used (warn), 95% (fail) |
| `network` | internet reachability and DNS speed | no connection, DNS not resolving, DNS over 500 ms |
| `ports` | listening TCP ports and who owns them | a risky service (Telnet, FTP, SMB, RDP, VNC, databases, Redis and similar) is reachable from other machines |
| `firewall` | whether a firewall is active | firewall off |
| `processes` | five biggest processes by memory | informational |

The thresholds are plain constants at the top of `src/sysdoctor/checks.py`.

## Options

```text
sysdoctor [--only LIST] [--skip LIST] [--json] [--html FILE]
          [--color auto|always|never] [--dns-host NAME] [--target HOST[:PORT]]
          [--offline] [--version]
```

```bash
sysdoctor --only disks,memory            # just these checks
sysdoctor --skip firewall,processes
sysdoctor --html report.html             # also write a shareable report
sysdoctor --json | jq '.findings[] | select(.status != "OK")'
sysdoctor --dns-host intranet.corp --target 10.0.0.1:443    # test your own network
```

### Exit code

| Code | Meaning |
|---|---|
| 0 | everything fine |
| 1 | one or more warnings |
| 2 | one or more failures |
| 64 | bad command line |

That makes it usable in cron, monitoring and CI:

```bash
sysdoctor --offline --color never || echo "needs attention" | mail -s "$(hostname)" you@example.com
```

## Platform notes

| | Linux | macOS | Windows |
|---|---|---|---|
| Memory, uptime, disks | `/proc`, `statvfs` | `sysctl`, `vm_stat` | Win32 API through `ctypes` |
| Listening ports | `ss`, falls back to `/proc/net/tcp` | `lsof` | `netstat -ano`, `tasklist` |
| Firewall | `ufw`, `firewalld`, `iptables`, `nftables` | Application Firewall | `netsh advfirewall` |

- **Run as administrator or root for the full picture.** Without it, some systems hide the owner of a port or the firewall state; sysdoctor then says "unknown" instead of guessing.
- **macOS:** the Application Firewall covers incoming connections for apps. A third-party firewall is not detected.
- **Windows:** the firewall check reads all three profiles. Port detection works on localised Windows, because it does not depend on the English word `LISTENING`.
- UDP ports are not listed.

## How it is tested

Every command's output is parsed by a function that takes plain text, so the test suite feeds it real sample output from Linux, macOS and Windows and runs on any machine:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the suite and the real tool on Ubuntu, macOS and Windows with Python 3.8 and 3.12. The tests also check that the tool writes nothing to the current directory and that HTML reports escape their content.

## Project layout

```text
src/sysdoctor/core.py     data collection and parsers
src/sysdoctor/checks.py   thresholds, findings and fixes
src/sysdoctor/cli.py      command line, text, JSON and HTML output
tests/                    unit and command line tests
```

## Contributing

Issues and pull requests are welcome. Please include the output of `sysdoctor --version` and your OS. If a check misreads your system, paste the raw command output (for example `netstat -ano -p TCP`) into the issue and it can become a test.

## License

MIT, see [LICENSE](LICENSE).
