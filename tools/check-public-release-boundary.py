#!/usr/bin/env python3
"""Fail-closed file-path boundary check for public Commander release ZIP assets.

Only the generic skills/remote-commander/SKILL.md may appear. This is not
a claim about opaque compiled EXE content or public Git history.
"""
from __future__ import annotations

import io
import os
from pathlib import Path
import stat
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

MAX_ZIP_ITEM = 64 * 1024 * 1024
MAX_NESTING = 4
FORBIDDEN_DIRS = frozenset({
    "extensions", "private-extensions", "commander-private-extensions",
    ".private", "private-packages", "personal-agents",
})
FORBIDDEN_FILES = frozenset({
    "agent.json", "commander-relay.mjs", "coucou-bridge.mjs",
    "config.local.json", "coucou.local.json",
})
ALLOWED_SKILL_DIR = "remote-commander"


def validate_path(raw: str, context: str) -> None:
    norm = raw.replace("\\", "/").rstrip("/")
    parts = norm.split("/")
    if not norm or any(p in ("", ".", "..") for p in parts) or norm.startswith("/"):
        raise ValueError(f"invalid artifact path: {context}: {raw!r}")
    lowered = [p.lower() for p in parts]
    if set(lowered) & FORBIDDEN_DIRS or lowered[-1] in FORBIDDEN_FILES:
        raise ValueError(f"private extension path forbidden: {context}: {raw!r}")
    if lowered[-1] == "skill.md":
        if len(lowered) < 3 or lowered[-3:] != [
            "skills", ALLOWED_SKILL_DIR, "skill.md"
        ]:
            raise ValueError(f"non-Core SKILL.md forbidden: {context}: {raw!r}")


def scan_zip(data, context: str, depth: int = 0) -> int:
    if depth > MAX_NESTING:
        raise ValueError(f"nested ZIP depth exceeded: {context}")
    total = 0
    try:
        source = io.BytesIO(data) if isinstance(data, bytes) else data
        with ZipFile(source, "r") as z:
            if len(z.infolist()) > 10000:
                raise ValueError(f"ZIP contains too many entries: {context}")
            for info in z.infolist():
                validate_path(info.filename, context)
                if info.file_size > MAX_ZIP_ITEM:
                    raise ValueError(f"oversized ZIP member: {context}: {info.filename}")
                if info.create_system == 3 and ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ValueError(f"symlink ZIP member forbidden: {context}: {info.filename}")
                if info.is_dir():
                    continue
                total += 1
                if info.filename.lower().endswith(".zip"):
                    total += scan_zip(z.read(info), f"{context}!{info.filename}", depth + 1)
    except BadZipFile as exc:
        raise ValueError(f"invalid ZIP: {context}") from exc
    return total


def scan_release(root: Path) -> tuple[int, int]:
    """Inspect an existing Linux release directory without following path aliases.

    Directory and file mutation races are detected against pinned descriptors;
    zip input is a verified regular file descriptor rather than a path reopened
    after checking it. No archive member is extracted or granted authority.
    """
    root = root if root.is_absolute() else Path.cwd() / root
    if (root.anchor != "/" or root == Path("/") or ".." in root.parts
            or "\0" in str(root)):
        raise ValueError("release directory cannot be verified")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    root_fd = None
    try:
        root_fd = os.open("/", dir_flags)
        for component in root.parts[1:]:
            next_fd = os.open(component, dir_flags, dir_fd=root_fd)
            os.close(root_fd)
            root_fd = next_fd
        if os.path.realpath(f"/proc/self/fd/{root_fd}") != str(root):
            raise ValueError("release directory must be canonical and not a symlink")
        assets = 0
        zip_entries = 0
        visited = 0

        def scan_directory(dir_fd: int, relative_parts: tuple[str, ...]) -> None:
            nonlocal assets, zip_entries, visited
            # Bound enumeration *before* sorting; never materialize an
            # attacker-sized release directory listing in memory.
            with os.scandir(dir_fd) as entries:
                names = []
                for entry in entries:
                    if len(names) >= 10000:
                        raise ValueError("too many public release paths")
                    names.append(entry.name)
            for name in sorted(names):
                visited += 1
                if visited > 10000:
                    raise ValueError("too many public release paths")
                parts = (*relative_parts, name)
                relative = "/".join(parts)
                validate_path(relative, str(root))
                info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    child_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                    try:
                        opened = os.fstat(child_fd)
                        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                                or os.path.realpath(f"/proc/self/fd/{child_fd}")
                                != str(root.joinpath(*parts))):
                            raise ValueError(f"changed release directory: {relative}")
                        scan_directory(child_fd, parts)
                        current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                        after = os.fstat(child_fd)
                        if ((after.st_dev, after.st_ino, current.st_dev, current.st_ino)
                                != (opened.st_dev, opened.st_ino, opened.st_dev, opened.st_ino)
                                or os.path.realpath(f"/proc/self/fd/{child_fd}")
                                != str(root.joinpath(*parts))):
                            raise ValueError(f"release directory changed during scan: {relative}")
                    finally:
                        os.close(child_fd)
                elif stat.S_ISREG(info.st_mode):
                    file_fd = os.open(name, file_flags, dir_fd=dir_fd)
                    try:
                        opened = os.fstat(file_fd)
                        identity = lambda st: (st.st_dev, st.st_ino, st.st_mode,
                                               st.st_nlink, st.st_size, st.st_mtime_ns,
                                               st.st_ctime_ns)
                        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                                or identity(opened) != identity(info)
                                or os.path.realpath(f"/proc/self/fd/{file_fd}")
                                != str(root.joinpath(*parts))):
                            raise ValueError(f"changed or linked public artifact: {relative}")
                        assets += 1
                        if name.lower().endswith(".zip"):
                            with os.fdopen(os.dup(file_fd), "rb") as stream:
                                zip_entries += scan_zip(stream, relative)
                        now = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                        if (identity(os.fstat(file_fd)) != identity(opened)
                                or identity(now) != identity(opened)
                                or os.path.realpath(f"/proc/self/fd/{file_fd}")
                                != str(root.joinpath(*parts))):
                            raise ValueError(f"modified public artifact during scan: {relative}")
                    finally:
                        os.close(file_fd)
                else:
                    raise ValueError(f"unexpected nonfile artifact: {relative}")

        scan_directory(root_fd, ())
        if assets == 0:
            raise ValueError("empty release output is not accepted")
        if os.path.realpath(f"/proc/self/fd/{root_fd}") != str(root):
            raise ValueError("release directory moved during scan")
        return assets, zip_entries
    except OSError as exc:
        raise ValueError("unverified public release directory or artifact") from exc
    finally:
        if root_fd is not None:
            os.close(root_fd)


def self_test() -> None:
    from zipfile import ZIP_DEFLATED
    with tempfile.TemporaryDirectory(prefix="rc-public-boundary-") as tmp:
        root = Path(tmp)
        def zipped(entries: dict[str, bytes]) -> bytes:
            buf = io.BytesIO()
            with ZipFile(buf, "w", compression=ZIP_DEFLATED) as z:
                for k, v in entries.items():
                    z.writestr(k, v)
            return buf.getvalue()
        good = zipped({"skills/remote-commander/SKILL.md": b"# public Commander\n"})
        (root / "plugin-template.zip").write_bytes(good)
        (root / "installer.zip").write_bytes(zipped({"plugin-template.zip": good}))
        assert scan_release(root) == (2, 3), "expected nested public skill"
        # Filesystem aliases must fail even when their visible names appear
        # innocuous and the target remains in the selected public directory.
        malicious = root / "nested-alias"
        malicious.symlink_to(root, target_is_directory=True)
        try:
            try:
                scan_release(root)
            except ValueError:
                pass
            else:
                raise AssertionError("symlinked artifact directory was allowed")
        finally:
            malicious.unlink()
        leaf_alias = root / "alias.zip"
        leaf_alias.symlink_to(root / "plugin-template.zip")
        try:
            try:
                scan_release(root)
            except ValueError:
                pass
            else:
                raise AssertionError("symlinked archive file was allowed")
        finally:
            leaf_alias.unlink()
        hard_link = root / "linked.zip"
        os.link(root / "plugin-template.zip", hard_link)
        try:
            try:
                scan_release(root)
            except ValueError:
                pass
            else:
                raise AssertionError("hardlinked archive file was allowed")
        finally:
            hard_link.unlink()
        alias = root / "aliased-release"
        alias.symlink_to(root, target_is_directory=True)
        try:
            try:
                scan_release(alias)
            except ValueError:
                pass
            else:
                raise AssertionError("symlinked release root was allowed")
        finally:
            alias.unlink()
        for invalid in (
            "extensions/secret/agent.json",
            "skills/comsol/SKILL.md",
            "packages/coucou-bridge/commander-relay.mjs",
            "../private/SKILL.md",
        ):
            (root / "installer.zip").write_bytes(zipped({invalid: b"fixture"}))
            try:
                scan_release(root)
            except ValueError:
                pass
            else:
                raise AssertionError(f"denied member was allowed: {invalid}")
        # ZIP symlinks are forbidden even under a public-looking path.
        from zipfile import ZipInfo
        link = ZipInfo("skills/remote-commander/SKILL.md")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        buf = io.BytesIO()
        with ZipFile(buf, "w") as archive:
            archive.writestr(link, b"../../private")
        (root / "installer.zip").write_bytes(buf.getvalue())
        try:
            scan_release(root)
        except ValueError:
            pass
        else:
            raise AssertionError("ZIP symlink was allowed")
        (root / "installer.zip").write_bytes(zipped({"nested.zip": zipped({
            "extensions/private/agent.json": b"fixture"
        })}))
        try:
            scan_release(root)
        except ValueError:
            pass
        else:
            raise AssertionError("nested private extension was allowed")
    print("RELEASE_BOUNDARY_SELF_TEST_PASS")


def main(argv: list[str]) -> int:
    try:
        if argv == ["--self-test"]:
            self_test()
        elif len(argv) == 1:
            assets, entries = scan_release(Path(argv[0]))
            print(f"RELEASE_BOUNDARY_PASS assets={assets} zip_members={entries}")
        else:
            raise ValueError("usage: check-public-release-boundary.py --self-test | RELEASE_DIR")
    except (AssertionError, ValueError, OSError) as exc:
        print(f"RELEASE_BOUNDARY_FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
