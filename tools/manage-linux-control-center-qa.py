#!/usr/bin/env python3
"""User-local, opt-in QA lifecycle for the portable read-only GTK preview.

Never modifies a real Commander installation, service, plugin, XDG autostart,
system binaries, API credentials, or desktop state. Not a public installer.
"""
import argparse
import hashlib
import json
import os
import pwd
import re
import secrets
import stat
import sys
from pathlib import Path

FILES = frozenset({
    "control_center.py", "dashboard_ui.py", "notion_panel.py", "products.json",
    "run-control-center.sh", "README.txt", "MANIFEST.json",
    "SHA256SUMS.txt", "manage-userlocal.py",
})
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ROOT_NAME = "RemoteCommander-ControlCenter-QA-Only"


def refuse(reason):
    raise ValueError("QA_FAIL_CLOSED_" + reason)


def ordinary(path: Path, directory=False):
    """Only same-user nonsymlink files/dirs, never delegated paths."""
    st = path.lstat()
    if st.st_uid != os.getuid() or not (
        stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)
    ):
        refuse("OWNER_OR_FILE_KIND")
    if st.st_mode & 0o022:
        refuse("WRITABLE_BY_OTHERS")
    return st


def home_root():
    # HOME may be overridden by an untrusted caller. Production installations
    # must be rooted in the OS account database, not a forged environment.
    native_home = pwd.getpwuid(os.getuid()).pw_dir
    if (not native_home or not Path(native_home).is_absolute()
            or native_home == "/" or os.environ.get("HOME") != native_home):
        refuse("NO_PRIVATE_HOME")
    home = Path(native_home)
    # Reject aliases along the absolute HOME path, not only the final path.
    for parent in reversed((home, *home.parents)):
        if parent.is_symlink():
            refuse("SYMLINK_HOME")
    ordinary(home, directory=True)
    return home / ".local" / "share" / ROOT_NAME


def ensure_parents(prefix: Path):
    home = prefix.parents[2]
    ordinary(home, directory=True)
    for directory in [home / ".local", home / ".local" / "share", prefix]:
        if directory.is_symlink():
            refuse("SYMLINK_PARENT")
        if directory.exists():
            ordinary(directory, directory=True)
        else:
            directory.mkdir(mode=0o700)
            ordinary(directory, directory=True)


def read_payload(folder: Path, *, include_bytes=False, include_identity=False):
    # Bind the source directory and each member to a live file descriptor.
    # Path.lstat followed by Path.read_bytes is vulnerable to leaf replacement
    # between authorization and read; no pathname is reopened after validation.
    baseline = ordinary(folder, directory=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    folder_fd = os.open(folder, flags)
    raw = {}
    identities = {}
    try:
        current = os.fstat(folder_fd)
        if (current.st_dev, current.st_ino) != (baseline.st_dev, baseline.st_ino):
            refuse("SOURCE_CHANGED")
        names = set(os.listdir(folder_fd))
        if names - FILES:
            refuse("UNKNOWN_MEMBER")
        if names != FILES:
            refuse("MEMBERS_INCOMPLETE")
        for name in sorted(names):
            # Opening an unexpected FIFO for reading must not block before fstat.
            member_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
                                | os.O_NONBLOCK, dir_fd=folder_fd)
            try:
                member = os.fstat(member_fd)
                if (member.st_uid != os.getuid() or not stat.S_ISREG(member.st_mode)
                        or member.st_nlink != 1):
                    refuse("OWNER_OR_FILE_KIND")
                if member.st_mode & 0o022:
                    refuse("WRITABLE_BY_OTHERS")
                if member.st_size > 1_048_576:
                    refuse("OVERSIZED_MEMBER")
                data = bytearray()
                while len(data) <= 1_048_576:
                    piece = os.read(member_fd, min(65536, 1_048_577 - len(data)))
                    if not piece:
                        break
                    data.extend(piece)
                if len(data) > 1_048_576:
                    refuse("OVERSIZED_MEMBER")
                after = os.fstat(member_fd)
                if ((after.st_dev, after.st_ino) != (member.st_dev, member.st_ino)
                        or after.st_size != len(data)
                        or (after.st_mtime_ns, after.st_ctime_ns)
                        != (member.st_mtime_ns, member.st_ctime_ns)):
                    refuse("MEMBER_CHANGED")
                raw[name] = bytes(data)
                identities[name] = (after.st_dev, after.st_ino, after.st_size,
                                    after.st_mtime_ns, after.st_ctime_ns)
            finally:
                os.close(member_fd)
    finally:
        os.close(folder_fd)
    doc = json.loads(raw["MANIFEST.json"])
    if doc.get("schema") != 1 or doc.get("product") != "remote-commander-linux-control-center-qa-preview":
        refuse("MANIFEST_IDENTITY")
    if doc.get("installationPerformed") is not False or doc.get("nativeGuiAccepted") is not False:
        refuse("MANIFEST_AUTHORITY")
    commit = doc.get("sourceCommit")
    if not isinstance(commit, str) or not HEX40.fullmatch(commit):
        refuse("SOURCE_COMMIT")
    hashes = doc.get("files")
    if not isinstance(hashes, dict) or set(hashes) != FILES - {"MANIFEST.json", "SHA256SUMS.txt"}:
        refuse("MANIFEST_FILES")
    for file, digest in hashes.items():
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            refuse("BAD_MANIFEST_HASH")
        if hashlib.sha256(raw[file]).hexdigest() != digest:
            refuse("COMPONENT_HASH")
    lines = raw["SHA256SUMS.txt"].decode("utf-8", errors="strict").splitlines()
    expected_names = FILES - {"SHA256SUMS.txt"}
    if len(lines) != len(expected_names):
        refuse("CHECKSUM_COUNT")
    seen = set()
    for line in lines:
        parts = line.split("  ", 1)
        if len(parts) != 2 or parts[1] not in expected_names or parts[1] in seen:
            refuse("CHECKSUM_FORMAT")
        seen.add(parts[1])
        if parts[0] != hashlib.sha256(raw[parts[1]]).hexdigest():
            refuse("CHECKSUM_MISMATCH")
    if seen != expected_names:
        refuse("CHECKSUM_INVENTORY")
    # Carry verified bytes forward to installation: never re-open untrusted
    # source pathnames after descriptor-based manifest and hash validation.
    if include_identity:
        return doc, (current.st_dev, current.st_ino), identities
    return (doc, raw) if include_bytes else doc


def remove_owned(folder: Path):
    # An approved QA slot may be removed only from the same pinned inode that
    # was inspected. Deleting folder/file by pathname after validation can
    # follow an attacker-swapped parent symlink into another directory.
    _, verified_root, members = read_payload(folder, include_identity=True)
    initial = ordinary(folder, directory=True)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        live = os.fstat(fd)
        if ((live.st_dev, live.st_ino) != (initial.st_dev, initial.st_ino)
                or (live.st_dev, live.st_ino) != verified_root):
            refuse("REMOVAL_ROOT_CHANGED")
        if set(os.listdir(fd)) != FILES:
            refuse("REMOVAL_MEMBER_CHANGED")
        for name in sorted(FILES):
            entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (entry.st_uid != os.getuid() or not stat.S_ISREG(entry.st_mode)
                    or entry.st_nlink != 1 or entry.st_mode & 0o022):
                refuse("REMOVAL_MEMBER_CHANGED")
            if (entry.st_dev, entry.st_ino, entry.st_size,
                    entry.st_mtime_ns, entry.st_ctime_ns) != members[name]:
                refuse("REMOVAL_MEMBER_CHANGED")
        for name, expected in members.items():
            entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (entry.st_dev, entry.st_ino, entry.st_size,
                    entry.st_mtime_ns, entry.st_ctime_ns) != expected:
                refuse("REMOVAL_MEMBER_CHANGED")
            os.unlink(name, dir_fd=fd)
        before_rmdir = folder.lstat()
        if (before_rmdir.st_dev, before_rmdir.st_ino) != (live.st_dev, live.st_ino):
            refuse("REMOVAL_ROOT_CHANGED")
    finally:
        os.close(fd)
    folder.rmdir()


def safe_children(prefix):
    if not prefix.exists() and not prefix.is_symlink():
        return
    ordinary(prefix, directory=True)
    if {x.name for x in prefix.iterdir()} - {"current", "previous"}:
        refuse("UNMANAGED_INSTALL_ROOT")
    for x in prefix.iterdir():
        read_payload(x)


def install(source: Path, prefix: Path):
    incoming, source_bytes = read_payload(source, include_bytes=True)
    safe_children(prefix)
    current, previous = prefix / "current", prefix / "previous"
    if current.exists():
        running = read_payload(current)
        if running["sourceCommit"] == incoming["sourceCommit"]:
            if running["files"] == incoming["files"]:
                print("QA_ALREADY_INSTALLED", incoming["sourceCommit"])
                return
            refuse("SAME_SOURCE_DIFFERENT_PAYLOAD")
        if previous.exists():
            refuse("PREVIOUS_MUST_BE_HANDLED")
    stage = prefix / (".stage-" + secrets.token_hex(12))
    stage.mkdir(mode=0o700)
    try:
        for file in sorted(FILES):
            destination = stage / file
            destination.write_bytes(source_bytes[file])
            destination.chmod(0o700 if file == "run-control-center.sh" else 0o600)
        read_payload(stage)
        if current.exists():
            os.replace(current, previous)
            try:
                os.replace(stage, current)
            except OSError:
                os.replace(previous, current)
                raise
        else:
            os.replace(stage, current)
        read_payload(current)
        print("QA_USERLOCAL_INSTALL_PASS", incoming["sourceCommit"])
    finally:
        if stage.exists():
            # Only remove files we created in this unique owner-private staging
            # path; preserve unknown user data and fail closed if contaminated.
            ordinary(stage, directory=True)
            for entry in list(stage.iterdir()):
                if entry.name not in FILES:
                    refuse("STAGING_CONTAMINATED")
                ordinary(entry)
                entry.unlink()
            stage.rmdir()


def rollback(prefix: Path):
    safe_children(prefix)
    cur, prev = prefix / "current", prefix / "previous"
    if not cur.is_dir() or not prev.is_dir():
        refuse("ROLLBACK_UNAVAILABLE")
    active, historical = read_payload(cur), read_payload(prev)
    temporary = prefix / (".swap-" + secrets.token_hex(12))
    os.replace(cur, temporary)
    try:
        os.replace(prev, cur)
        try:
            os.replace(temporary, prev)
        except OSError:
            os.replace(cur, prev)
            os.replace(temporary, cur)
            raise
    except OSError:
        if temporary.exists() and not cur.exists():
            os.replace(temporary, cur)
        raise
    print("QA_USERLOCAL_ROLLBACK_PASS", active["sourceCommit"], "->", historical["sourceCommit"])



def recover(prefix: Path):
    """Repair only verified, interrupted QA rename sequences. Never remove unknowns.

    Cannot infer user intent if more than one pending operation exists.
    """
    if not prefix.exists() and not prefix.is_symlink():
        print("QA_ALREADY_ABSENT")
        return
    ordinary(prefix, directory=True)
    names = {x.name for x in prefix.iterdir()}
    stages = [name for name in names if re.fullmatch(r"[.]stage-[0-9a-f]{24}", name)]
    swaps = [name for name in names if re.fullmatch(r"[.]swap-[0-9a-f]{24}", name)]
    if (len(stages) + len(swaps) > 1
            or names - {"current", "previous", *stages, *swaps}):
        refuse("AMBIGUOUS_QA_RECOVERY")
    current, previous = prefix / "current", prefix / "previous"
    if current.exists() or current.is_symlink():
        read_payload(current)
    if previous.exists() or previous.is_symlink():
        read_payload(previous)
    pending = prefix / (stages + swaps)[0] if (stages or swaps) else None
    if pending is not None:
        read_payload(pending)
    if stages:
        if not current.exists() and previous.exists():
            os.replace(previous, current)
        remove_owned(pending)
    elif swaps:
        if not previous.exists() and current.exists():
            os.replace(current, previous)
            os.replace(pending, current)
        elif previous.exists() and not current.exists():
            os.replace(pending, current)
        else:
            refuse("AMBIGUOUS_ROLLBACK_RECOVERY")
    elif not current.exists() and previous.exists():
        # A verified crash after upgrading current->previous but prior to
        # committing a replacement slot; restore the last accepted current.
        os.replace(previous, current)
    print("QA_USERLOCAL_RECOVER_PASS")

def uninstall(prefix: Path):
    safe_children(prefix)
    if not prefix.is_dir():
        print("QA_ALREADY_ABSENT")
        return
    for name in ("current", "previous"):
        p = prefix / name
        if p.exists():
            remove_owned(p)
    prefix.rmdir()
    print("QA_USERLOCAL_UNINSTALL_PASS")


def main(*, qa_fixture_prefix: Path | None = None):
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--install", action="store_true")
    group.add_argument("--rollback", action="store_true")
    group.add_argument("--uninstall", action="store_true")
    group.add_argument("--status", action="store_true")
    group.add_argument("--recover", action="store_true")
    parser.add_argument("--ack-qa-only", action="store_true")
    args = parser.parse_args()
    if not args.ack_qa_only:
        refuse("EXPLICIT_QA_ACK_REQUIRED")
    # Only the separate unit-test harness supplies an isolated synthetic
    # prefix via an in-process call. Real CLI execution always pins OS HOME.
    prefix = home_root() if qa_fixture_prefix is None else qa_fixture_prefix
    if args.install:
        source = Path(__file__).absolute().parent
        read_payload(source)
        ensure_parents(prefix)
        install(source, prefix)
    elif args.rollback:
        rollback(prefix)
    elif args.uninstall:
        uninstall(prefix)
    elif args.recover:
        recover(prefix)
    else:
        safe_children(prefix)
        data = read_payload(prefix / "current") if (prefix / "current").is_dir() else None
        print(json.dumps({"mode": "QA_SOURCE_PREVIEW", "installed": bool(data),
                          "sourceCommit": data.get("sourceCommit") if data else None,
                          "rollbackAvailable": (prefix / "previous").is_dir()}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, UnicodeError, json.JSONDecodeError) as error:
        print("QA_MANAGEMENT_REJECTED", str(error), file=sys.stderr)
        raise SystemExit(2)
