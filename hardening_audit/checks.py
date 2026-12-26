"""Checks inspired by the CIS Benchmarks for Linux. Every check only reads."""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass

from .system import System

PASS, FAIL, SKIP = "pass", "fail", "skip"
WEIGHT = {"high": 5, "medium": 3, "low": 1}


@dataclass(frozen=True)
class Result:
    id: str
    status: str
    severity: str
    title: str
    detail: str = ""
    fix: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def result(id_: str, ok: bool | None, severity: str, title: str, detail: str, fix: str) -> Result:
    status = SKIP if ok is None else PASS if ok else FAIL
    return Result(id_, status, severity, title, detail, fix if status == FAIL else "")


def sshd_config(system: System) -> dict[str, str] | None:
    """Effective global settings: sshd uses the first value it sees, includes are read in place."""
    if system.read("/etc/ssh/sshd_config") is None:
        return None
    settings: dict[str, str] = {}

    def load(name: str, depth: int = 0) -> None:
        for raw in (system.read(name) or "").splitlines():
            line = raw.split("#", 1)[0].strip()
            words = re.split(r"[\s=]+", line, maxsplit=1)
            if len(words) < 2:
                continue
            key, value = words[0].lower(), words[1].strip('" ')
            if key == "match":
                return  # Conditional blocks do not change the global values.
            if key == "include" and depth < 5:
                for pattern in value.split():
                    pattern = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                    for included in system.glob(pattern):
                        load(included, depth + 1)
            else:
                settings.setdefault(key, value.lower())

    load("/etc/ssh/sshd_config")
    return settings


def check_ssh(system: System) -> Iterator[Result]:
    config = sshd_config(system)
    # name, built-in default, test, severity, title, fix
    rules: tuple[tuple[str, str, Callable[[str], bool], str, str, str], ...] = (
        ("permitrootlogin", "prohibit-password", lambda v: v != "yes", "high",
         "SSH root login with a password is disabled", "PermitRootLogin no"),
        ("passwordauthentication", "yes", lambda v: v == "no", "medium",
         "SSH accepts keys only", "PasswordAuthentication no"),
        ("permitemptypasswords", "no", lambda v: v == "no", "high",
         "SSH rejects empty passwords", "PermitEmptyPasswords no"),
        ("x11forwarding", "no", lambda v: v == "no", "low", "SSH X11 forwarding is off", "X11Forwarding no"),
        ("maxauthtries", "6", lambda v: v.isdigit() and int(v) <= 4, "low",
         "SSH limits login attempts per connection", "MaxAuthTries 4"),
    )
    for number, (key, default, test, severity, title, fix) in enumerate(rules, 1):
        value = None if config is None else config.get(key, default)
        source = "" if config is None or key in config else " (default)"
        yield result(f"SSH-{number:02}", None if value is None else test(value), severity, title,
                     "sshd is not installed" if value is None else f"{key} = {value}{source}",
                     f"Set '{fix}' in /etc/ssh/sshd_config and reload sshd.")


SYSCTLS = (
    ("kernel.randomize_va_space", {"2"}, "high", "Address space randomisation is complete"),
    ("net.ipv4.tcp_syncookies", {"1"}, "medium", "SYN cookies are enabled"),
    ("net.ipv4.conf.all.accept_redirects", {"0"}, "medium", "ICMP redirects are ignored"),
    ("net.ipv4.conf.all.accept_source_route", {"0"}, "medium", "Source routed packets are dropped"),
    ("net.ipv4.conf.all.rp_filter", {"1", "2"}, "low", "Reverse path filtering is enabled"),
    ("kernel.dmesg_restrict", {"1"}, "low", "Kernel log is limited to administrators"),
    ("kernel.kptr_restrict", {"1", "2"}, "low", "Kernel addresses are hidden"),
    ("fs.protected_symlinks", {"1"}, "medium", "Symlink attacks in shared folders are blocked"),
    ("fs.suid_dumpable", {"0", "2"}, "low", "SUID programs do not leave readable core dumps"),
)


def check_kernel(system: System) -> Iterator[Result]:
    for number, (key, allowed, severity, title) in enumerate(SYSCTLS, 1):
        value = system.sysctl(key)
        yield result(f"KRN-{number:02}", None if value is None else value in allowed, severity, title,
                     f"{key} = {value}" if value is not None else f"{key} is not available",
                     f"Set '{key} = {min(allowed)}' in /etc/sysctl.d/99-hardening.conf.")


def check_files(system: System) -> Iterator[Result]:
    limits = (("/etc/shadow", 0o640, "high"), ("/etc/gshadow", 0o640, "high"), ("/etc/passwd", 0o644, "high"),
              ("/etc/ssh/sshd_config", 0o644, "medium"), ("/etc/crontab", 0o644, "medium"),
              ("/etc/sudoers", 0o440, "high"))
    for number, (path, limit, severity) in enumerate(limits, 1):
        mode = system.mode(path)
        # Compare bits, not numbers: 0o604 is smaller than 0o640 but exposes the file to everyone.
        yield result(f"FIL-{number:02}", None if mode is None else mode & ~limit == 0, severity,
                     f"{path} has safe permissions", f"mode {mode:04o}, limit {limit:04o}" if mode is not None
                     else "file not found or not readable", f"Run 'chmod {limit:o} {path}'.")


def check_accounts(system: System) -> Iterator[Result]:
    passwd = system.read("/etc/passwd")
    accounts = [line.split(":") for line in (passwd or "").splitlines() if line.count(":") == 6]
    extra = [a[0] for a in accounts if a[2] == "0" and a[0] != "root"]
    yield result("ACC-01", None if passwd is None else not extra, "high", "Only root has UID 0",
                 ", ".join(extra) or "no other account", "Remove these accounts or give them their own UID.")

    shadow = system.read("/etc/shadow")
    empty = [line.split(":")[0] for line in (shadow or "").splitlines() if line.count(":") >= 2
             and line.split(":")[1] == ""]
    yield result("ACC-02", None if shadow is None else not empty, "high", "No account has an empty password",
                 ", ".join(empty) or ("none" if shadow is not None else "/etc/shadow needs root"),
                 "Lock them with 'passwd -l <user>'.")

    defs = system.read("/etc/login.defs")
    match = re.search(r"^\s*ENCRYPT_METHOD\s+(\S+)", defs or "", re.M)
    method = match[1].upper() if match else "not set"
    yield result("ACC-03", None if defs is None else method in ("SHA512", "YESCRYPT"), "medium",
                 "Passwords use a strong hash", f"ENCRYPT_METHOD {method}",
                 "Set 'ENCRYPT_METHOD YESCRYPT' (or SHA512) in /etc/login.defs.")


def check_sudo(system: System) -> Iterator[Result]:
    sources = ["/etc/sudoers", *system.glob("/etc/sudoers.d/*")]
    texts = [(name, system.read(name)) for name in sources]
    readable = [(name, text) for name, text in texts if text is not None]
    risky = [name for name, text in readable for line in text.splitlines()
             if re.search(r"NOPASSWD:\s*ALL\b", line) and not line.lstrip().startswith("#")]
    yield result("SUD-01", bool(not risky) if readable else None, "medium", "sudo always asks for a password",
                 ", ".join(sorted(set(risky))) or ("no NOPASSWD: ALL" if readable else "sudoers needs root"),
                 "Limit NOPASSWD to the exact commands that need it.")


def check_mounts(system: System) -> Iterator[Result]:
    table = system.read("/proc/mounts")
    mounts = {}
    for line in (table or "").splitlines():
        fields = shlex.split(line) if "'" not in line else line.split()
        if len(fields) >= 4:
            mounts[fields[1]] = set(fields[3].split(","))
    for number, target in enumerate(("/tmp", "/dev/shm"), 1):
        options = mounts.get(target)
        missing = {"nosuid", "nodev", "noexec"} - (options or set())
        yield result(f"MNT-{number:02}", None if options is None else not missing, "low",
                     f"{target} is mounted with restrictions",
                     "not a separate mount" if options is None else
                     f"missing: {', '.join(sorted(missing))}" if missing else "nosuid, nodev, noexec",
                     f"Add the missing options for {target} in /etc/fstab.")


CHECKS = (check_ssh, check_kernel, check_files, check_accounts, check_sudo, check_mounts)


def run(system: System) -> list[Result]:
    return [item for check in CHECKS for item in check(system)]


def score(results: list[Result]) -> int:
    """Weighted share of passed checks. Skipped checks do not count."""
    rated = [r for r in results if r.status != SKIP]
    total = sum(WEIGHT[r.severity] for r in rated)
    return round(100 * sum(WEIGHT[r.severity] for r in rated if r.status == PASS) / total) if total else 0
