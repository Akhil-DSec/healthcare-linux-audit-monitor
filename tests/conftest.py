"""Shared fixtures and audit-line builders for the test suite."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.rules import User  # noqa: E402


def epoch(moment: datetime) -> tuple[int, int]:
    ts = moment.timestamp()
    return int(ts), int((ts - int(ts)) * 1000)


def dt(day: int, hour: int, minute: int, second: int = 0) -> datetime:
    return datetime(2026, 12, day, hour, minute, second, tzinfo=timezone.utc)


def syscall_open(moment, uid, path, serial, exe="/usr/bin/cat", comm="cat"):
    sec, ms = epoch(moment)
    lines = [
        f'type=SYSCALL msg=audit({sec}.{ms:03d}:{serial}): arch=c000003e '
        f"syscall=257 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=1 ppid=1200 "
        f"pid=3000 auid={uid} uid={uid} gid={uid} euid={uid} suid={uid} "
        f'fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=pts0 ses=12 '
        f'comm="{comm}" exe="{exe}" key="phi_access"',
        f'type=PATH msg=audit({sec}.{ms:03d}:{serial}): item=0 name="{path}" '
        "inode=1 dev=08:01 mode=0100644 ouid=0 ogid=0 rdev=00:00 "
        "nametype=NORMAL cap_fp=0 cap_fi=0",
    ]
    return "\n".join(lines)


def syscall_execve(moment, uid, argv, serial):
    sec, ms = epoch(moment)
    exe = argv[0]
    comm = exe.rsplit("/", 1)[-1]
    argc = " ".join(f'a{i}="{a}"' for i, a in enumerate(argv))
    return "\n".join([
        f'type=SYSCALL msg=audit({sec}.{ms:03d}:{serial}): arch=c000003e '
        f"syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1200 "
        f"pid=3001 auid={uid} uid={uid} gid={uid} euid={uid} suid={uid} "
        f'fsuid={uid} egid={uid} sgid={uid} fsgid={uid} tty=pts0 ses=12 '
        f'comm="{comm}" exe="{exe}" key="exec"',
        f'type=EXECVE msg=audit({sec}.{ms:03d}:{serial}): argc={len(argv)} {argc}',
    ])


def login_line(moment, uid, serial, success=True, addr="10.0.0.5"):
    sec, ms = epoch(moment)
    result = "success" if success else "failed"
    return (
        f"type=USER_LOGIN msg=audit({sec}.{ms:03d}:{serial}): pid=789 uid=0 "
        f"auid={uid} ses=15 msg='op=login id={uid} exe=\"/usr/sbin/sshd\" "
        f"hostname=? addr={addr} terminal=ssh res={result}'"
    )


@pytest.fixture
def users() -> dict[int, User]:
    return {
        1001: User(1001, "jdoe", "Registered Nurse", "active", "07:00", "19:00"),
        1002: User(1002, "asmith", "Physician", "active", "08:00", "18:00",
                   on_call=True),
        1005: User(1005, "mlee", "Registered Nurse", "terminated",
                   "07:00", "19:00", terminated_on="2026-11-28"),
    }


@pytest.fixture
def phi_paths():
    return [f"/srv/phi/patients/PAT-{i:04d}/record.txt" for i in range(1, 21)]
