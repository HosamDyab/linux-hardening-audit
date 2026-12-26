![linux-hardening-audit, by Hosam Dyab](docs/banner.webp)

# linux-hardening-audit

[![CI](https://github.com/HosamDyab/linux-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/linux-hardening-audit/actions/workflows/ci.yml)

Checks the security settings of a Linux server: SSH, kernel parameters, file permissions, accounts, sudo and mounts. It only reads, never changes anything, and prints the fix for every failed check. No dependencies.

![linux-hardening-audit in use](docs/screenshot.webp)

## Install and run

```bash
git clone https://github.com/HosamDyab/linux-hardening-audit && cd linux-hardening-audit
sudo python3 -m hardening_audit
```

```text
FAIL MEDIUM KRN-03  ICMP redirects are ignored
     found: net.ipv4.conf.all.accept_redirects = 1
     fix:   Set 'net.ipv4.conf.all.accept_redirects = 0' in /etc/sysctl.d/99-hardening.conf.
FAIL MEDIUM SUD-01  sudo always asks for a password
     found: /etc/sudoers
     fix:   Limit NOPASSWD to the exact commands that need it.

Score 79/100, 6 failed, 8 skipped, 26 checks
```

Real output from a cloud container, shortened.

## How it works

```mermaid
flowchart TD
    S[System, read only] --> A[SSH: 5]
    S --> B[Kernel: 9]
    S --> C[Permissions: 6]
    S --> D[Accounts: 3]
    S --> E[sudo: 1]
    S --> F[Mounts: 2]
    A & B & C & D & E & F --> R[pass, fail or skip]
    R --> W[Score weighted by severity]
```

## Design

- **Unknown is not the same as safe.** A check that cannot be answered, for example without root, is reported as skipped and does not improve the score.
- **SSH settings are read the way sshd reads them**: includes are followed, the first value wins, and `Match` blocks do not count as global settings. Reading only the main file gives wrong answers on Ubuntu, where cloud images add their own include.
- **Permissions are compared bit by bit.** Mode 604 is a smaller number than 640, yet it exposes a file to every user.
- `--root /mnt/image` audits a mounted disk, and the tests use the same option with a fake system.

`--json` gives machine-readable output, and the exit code is 1 when a check with high severity fails.

## Limits

The checks are inspired by the CIS Benchmarks but are a small selection, not a certified audit. Firewall rules, missing updates and running services are not covered. Read a fix before applying it: disabling SSH passwords without a working key locks you out.

## Tests

![Test run of linux-hardening-audit, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
