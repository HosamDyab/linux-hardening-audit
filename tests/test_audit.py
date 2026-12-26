import json

import pytest

from hardening_audit.checks import SYSCTLS, run, score, sshd_config
from hardening_audit.cli import main
from hardening_audit.system import System


@pytest.fixture
def root(tmp_path):
    """A well configured fake system."""
    files = {
        "etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n",
        "etc/passwd": "root:x:0:0:root:/root:/bin/bash\nhosam:x:1000:1000::/home/hosam:/bin/bash\n",
        "etc/shadow": "root:!:1::::::\nhosam:$y$abc:1::::::\n",
        "etc/gshadow": "", "etc/crontab": "", "etc/login.defs": "ENCRYPT_METHOD YESCRYPT\n",
        "etc/sudoers": "%sudo ALL=(ALL:ALL) ALL\n# hosam ALL=(ALL) NOPASSWD: ALL\n",
        "proc/mounts": "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n",
        **{"proc/sys/" + key.replace(".", "/"): min(allowed) for key, allowed, *_ in SYSCTLS},
    }
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        path.chmod(0o440 if name.endswith(("shadow", "sudoers")) else 0o644)
    return tmp_path


def failed(root):
    return {r.id for r in run(System(root)) if r.status == "fail"}


def write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.chmod(0o644)
    path.write_text(text)
    path.chmod(0o440 if name.endswith(("shadow", "sudoers")) else 0o644)


def test_hardened_system(root):
    results = run(System(root))
    assert failed(root) == set() and score(results) == 100


@pytest.mark.parametrize("name, text, expected", [
    ("etc/ssh/sshd_config", "PermitRootLogin yes\nPasswordAuthentication no\nMaxAuthTries 3\n", "SSH-01"),
    ("etc/ssh/sshd_config", "PermitRootLogin no\nMaxAuthTries 3\n", "SSH-02"),
    ("etc/passwd", "root:x:0:0::/:/bin/sh\nbackdoor:x:0:0::/:/bin/sh\n", "ACC-01"),
    ("etc/shadow", "guest::1::::::\n", "ACC-02"),
    ("etc/login.defs", "ENCRYPT_METHOD MD5\n", "ACC-03"),
    ("etc/sudoers.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL\n", "SUD-01"),
    ("proc/sys/kernel/randomize_va_space", "0\n", "KRN-01"),
    ("proc/mounts", "tmpfs /tmp tmpfs rw 0 0\n", "MNT-01"),
])
def test_each_weakness(root, name, text, expected):
    write(root, name, text)
    assert failed(root) == {expected}


def test_permission_bits_are_compared(root):
    (root / "etc/shadow").chmod(0o604)
    assert failed(root) == {"FIL-01"}


def test_sshd_include_first_value_wins_and_match_is_ignored(root):
    write(root, "etc/ssh/sshd_config.d/10-cloud.conf", "PasswordAuthentication yes\n")
    write(root, "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n"
                                       "Match User backup\n  PermitRootLogin yes\n")
    config = sshd_config(System(root))
    assert config["passwordauthentication"] == "yes" and "permitrootlogin" not in config


def test_empty_system_is_skipped_not_passed(tmp_path):
    results = run(System(tmp_path))
    assert {r.status for r in results} == {"skip"} and score(results) == 0


def test_cli(root, capsys):
    assert main(["--root", str(root), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["score"] == 100
    write(root, "etc/shadow", "guest::1::::::\n")
    assert main(["--root", str(root)]) == 1
    assert "ACC-02" in capsys.readouterr().out
