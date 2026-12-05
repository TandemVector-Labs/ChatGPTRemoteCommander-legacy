#!/usr/bin/env python3
"""Read-only inspection of ALL installed DEB tar entry modes.

No extraction, privileged install, archive modification, or trusted-root
grant. A package that would install writable root-owned payloads is denied.
"""
import json
import pathlib
import stat
import os
import subprocess
import sys
import tarfile


def _existing_entry_name(parent_fd: int, requested: str) -> str:
    """Select a name already present in an inode-pinned directory, fail closed.

    The caller's text is an identity comparator, never an os.open path.
    O_NOFOLLOW on the subsequent open still rejects a replacement alias.
    """
    if not requested or requested in (".", "..") or "/" in requested or len(requested) > 255:
        raise ValueError("UNSAFE_ARCHIVE_COMPONENT")
    with os.scandir(parent_fd) as entries:
        for count, entry in enumerate(entries):
            if count >= 100000:
                raise ValueError("DIRECTORY_ENUMERATION_LIMIT")
            if entry.name == requested:
                return entry.name
    raise FileNotFoundError("ARCHIVE_COMPONENT_NOT_FOUND")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARGS_INVALID")
    # The caller selects an archive, not a filesystem traversal. Pin every
    # directory with NOFOLLOW and only open the basename relative to its
    # verified parent descriptor. Passing this fd to dpkg-deb avoids reopening
    # untrusted pathname text after the identity check.
    raw = sys.argv[1]
    file = pathlib.Path(raw)
    if (file.anchor != "/" or str(file) != raw or file.suffix != ".deb"
            or ".." in file.parts or "\0" in raw):
        raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent_fd = None
    fd = None
    try:
        parent_fd = os.open("/", dir_flags)
        for component in file.parts[1:-1]:
            # Read the kernel's existing directory entry under the pinned parent.
            # Do not pass an untrusted CLI string into os.open as a path.
            child_fd = os.open(_existing_entry_name(parent_fd, component),
                               dir_flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd
        # A symlinked ancestor or renamed path must never redirect selection.
        if os.path.realpath(f"/proc/self/fd/{parent_fd}") != str(file.parent):
            raise ValueError("UNTRUSTED_PARENT")
        fd = os.open(_existing_entry_name(parent_fd, file.name),
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                     os.O_NONBLOCK, dir_fd=parent_fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_size < 4096 or
                os.path.realpath(f"/proc/self/fd/{fd}") != str(file)):
            raise ValueError("UNSAFE_FILE")
        proc = subprocess.Popen(
            ["/usr/bin/dpkg-deb", "--fsys-tarfile", f"/proc/self/fd/{fd}"],
            pass_fds=(fd,),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, ValueError):
        raise SystemExit("RC012_PACKAGE_PERMISSIONS_ARCHIVE_INVALID") from None
    finally:
        if fd is not None:
            os.close(fd)
        if parent_fd is not None:
            os.close(parent_fd)
    unsafe = []
    total = 0
    seen = set()
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for entry in archive:
                if entry.name in seen:
                    unsafe.append((entry.name, "DUPLICATE"))
                seen.add(entry.name)
                if entry.name in (".", "./"):
                    continue
                if not entry.name.startswith("./") or ".." in pathlib.PurePosixPath(entry.name).parts:
                    unsafe.append((entry.name, "TRAVERSAL"))
                if entry.isfile() or entry.isdir():
                    total += 1
                    if entry.mode & 0o022:
                        unsafe.append((entry.name, "GROUP_OR_WORLD_WRITABLE"))
                if len(unsafe) > 10:
                    break
    finally:
        if unsafe:
            proc.kill()
        status = proc.wait()
    if unsafe or status != 0 or total < 100:
        print(
            json.dumps({
                "code": "RC012_PACKAGE_WRITABLE_OR_UNTRUSTED_CONTENT",
                "filesOrDirsChecked": total,
                "samples": unsafe[:5],
                "archiveProcessed": status == 0,
            }),
            file=sys.stderr,
        )
        raise SystemExit(4)
    print(
        json.dumps({
            "result": "RC012_PACKAGE_CONTENT_PERMISSIONS_PASS",
            "filesAndDirectoriesChecked": total,
            "groupOrWorldWritableEntries": 0,
            "installed": False,
        })
    )


if __name__ == "__main__":
    main()
