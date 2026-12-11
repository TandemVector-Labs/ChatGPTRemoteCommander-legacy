#!/usr/bin/env python3
"""Linux CI-only rollback sandbox identity (no source-path open or mutation).

The caller's absolute path is compared to one fixed name under the CI temp
root. All actual opens resolve names discovered from kernel directory entries
beneath a pinned nofollow FD starting at literal root `/`. No alias is admitted.
The caller owns closing the returned FD; it remains the receipt-write authority.
"""
import os
from pathlib import Path


DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _kernel_directory_entry(parent_fd, expected):
    with os.scandir(parent_fd) as entries:
        for count, item in enumerate(entries):
            if count >= 32768:
                raise ValueError("CI_SANDBOX_DIRECTORY_TOO_LARGE")
            if item.name == expected:
                return item.name
    raise ValueError("CI_SANDBOX_DIRECTORY_ABSENT")


def assert_pinned_sandbox(sandbox, fd, failure_code):
    try:
        if os.readlink(f"/proc/self/fd/{fd}") != str(sandbox):
            raise SystemExit(failure_code)
    except OSError:
        raise SystemExit(failure_code) from None


def open_pinned_rollback_sandbox(raw_root, raw_temp, fixed_name, failure_code):
    """Return the canonical sandbox Path and verified open directory FD."""
    if (not isinstance(raw_root, str) or not isinstance(raw_temp, str) or
            not raw_root.startswith("/") or not raw_temp.startswith("/") or
            not fixed_name.startswith("remote-commander-rollback-") or
            "/" in fixed_name or "\0" in raw_root or "\0" in raw_temp or
            len(raw_root) > 4096 or len(raw_temp) > 4096):
        raise SystemExit(failure_code)
    requested_parts = Path(raw_root).parts
    temp_parts = Path(raw_temp).parts
    if (".." in requested_parts or ".." in temp_parts or
            "." in requested_parts or "." in temp_parts):
        raise SystemExit(failure_code)
    temp = os.path.normpath(raw_temp)
    expected = os.path.join(temp, fixed_name)
    if (temp != raw_temp or expected != raw_root or
            len(temp_parts) > 32 or len(expected) > 4096):
        raise SystemExit(failure_code)
    fd = None
    try:
        fd = os.open("/", DIR_FLAGS)
        for requested in (*temp_parts[1:], fixed_name):
            selected = _kernel_directory_entry(fd, requested)
            child_fd = os.open(selected, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child_fd
        sandbox = Path(expected)
        assert_pinned_sandbox(sandbox, fd, failure_code)
        if os.fstat(fd).st_uid != os.getuid():
            raise SystemExit(failure_code)
        result_fd = fd
        fd = None
        return sandbox, result_fd
    except (OSError, ValueError):
        raise SystemExit(failure_code) from None
    finally:
        if fd is not None:
            os.close(fd)
