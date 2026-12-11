#!/usr/bin/python3
"""Bounded owner-session AT-SPI semantics. Never sends pointer/keyboard or reads values."""
import json
import os
import re
import stat
import sys
import time

import gi
gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

MAX_NODES = 900
MAX_DEPTH = 18
MAX_CHILDREN = 120
READ_ROLES = {"entry", "text", "combo box", "search box"}
ACT_ROLES = {"button", "push button"}
DENY = ("password", "passcode", "secret", "token", "api key", "credit card")


def fail(code):
    raise ValueError("ATSPI_" + code)


def assert_owner_pid(pid):
    # A caller-supplied PID is an integer identity, never a pathname. Open
    # its procfs directory only relative to the fixed, no-follow /proc root;
    # the pinned fd proves UID without following a forged procfs path.
    if type(pid) is not int or not 1 <= pid <= 2147483647:
        fail("PID_INVALID")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_fd = os.open("/proc", directory_flags)
        try:
            # Never pass a caller-derived PID string into a file-system API.
            # Select the existing numeric name supplied by the kernel's pinned
            # procfs directory and compare its integer identity to the PID.
            # The directory entry is still opened with O_NOFOLLOW relative to
            # that exact FD, preventing a path or symlink redirection.
            process_name = None
            with os.scandir(root_fd) as entries:
                for entry in entries:
                    name = entry.name
                    if (name.isascii() and name.isdecimal() and len(name) <= 10
                            and int(name) == pid):
                        process_name = name
                        break
            if process_name is None:
                fail("OWNER_PID_UNAVAILABLE")
            process_fd = os.open(process_name, directory_flags | os.O_NONBLOCK,
                                 dir_fd=root_fd)
            try:
                process_uid = os.fstat(process_fd).st_uid
            finally:
                os.close(process_fd)
        finally:
            os.close(root_fd)
    except OSError:
        fail("OWNER_PID_UNAVAILABLE")
    if process_uid != os.geteuid():
        fail("OWNER_UID_MISMATCH")


# A browser is identified from a real same-UID AT-SPI process, never a caller-selected default.
# Do not use CDP, browser profiles or the password manager for this semantic route.
BROWSER_APP = re.compile(
    r"^(?:firefox(?:[ ._-](?:esr|beta|nightly|developer[ ._-]edition))?|"
    r"mozilla[ ._-]firefox(?:[ ._-](?:esr|beta|nightly))?|"
    r"brave(?:[ ._-]?browser)?(?:[.]desktop)?|"
    r"google[ ._-]?chrome|chrome|chromium(?:[ ._-]browser)?|"
    r"msedge|microsoft[ ._-]?edge|vivaldi|opera)"
    r"(?:[ ._-](?:stable|beta|dev|nightly))?$", re.I)


def assert_browser_executable(pid, declared_name):
    # Defense in depth: an application-supplied accessible name is not an
    # executable identity. Resolve the SAME kernel-enumerated procfs PID,
    # never a caller-constructed filesystem pathname or PATH lookup.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_fd = os.open("/proc", flags)
        try:
            actual = None
            with os.scandir(root_fd) as entries:
                for entry in entries:
                    name = entry.name
                    if (name.isascii() and name.isdecimal() and len(name) <= 10
                            and int(name) == pid):
                        actual = name
                        break
            if actual is None:
                fail("BROWSER_EXECUTABLE_UNVERIFIED")
            process_fd = os.open(actual, flags | os.O_NONBLOCK, dir_fd=root_fd)
            try:
                if os.fstat(process_fd).st_uid != os.geteuid():
                    fail("OWNER_UID_MISMATCH")
                # One O_PATH FD pins the exact mapped executable inode.
                # Separate procfs readlink/stat lookups could observe
                # different binaries if the PID executes again between them.
                executable_fd = os.open(
                    "exe", os.O_PATH | os.O_CLOEXEC, dir_fd=process_fd)
                try:
                    executable = os.readlink(
                        f"/proc/self/fd/{executable_fd}")
                    executable_stat = os.fstat(executable_fd)
                finally:
                    os.close(executable_fd)
            finally:
                os.close(process_fd)
        finally:
            os.close(root_fd)
    except OSError:
        fail("BROWSER_EXECUTABLE_UNVERIFIED")
    if (not os.path.isabs(executable) or executable.endswith(" (deleted)")
            or not stat.S_ISREG(executable_stat.st_mode)
            or executable_stat.st_uid != 0
            or executable_stat.st_mode & 0o022):
        fail("BROWSER_EXECUTABLE_UNVERIFIED")
    exe = os.path.basename(executable).casefold()
    key = re.sub(r"[ ._-]+", "", declared_name.casefold())
    if key.startswith(("firefox", "mozillafirefox")):
        allowed = {"firefox", "firefox-bin", "firefox-esr"}
    elif key.startswith("brave"):
        allowed = {"brave", "brave-browser"}
    elif key.startswith(("googlechrome", "chrome")):
        allowed = {"chrome", "google-chrome", "google-chrome-stable"}
    elif key.startswith("chromium"):
        allowed = {"chromium", "chromium-browser"}
    elif key.startswith(("msedge", "microsoftedge")):
        allowed = {"msedge"}
    elif key.startswith("vivaldi"):
        allowed = {"vivaldi", "vivaldi-bin"}
    elif key.startswith("opera"):
        allowed = {"opera"}
    else:
        fail("BROWSER_EXECUTABLE_UNVERIFIED")
    if exe not in allowed:
        fail("BROWSER_EXECUTABLE_UNVERIFIED")


def owner_frame(pid, window_title):
    if not isinstance(pid, int) or not 1 <= pid <= 2147483647:
        fail("PID_INVALID")
    if not isinstance(window_title, str) or len(window_title) > 300:
        fail("TITLE_INVALID")
    assert_owner_pid(pid)
    desktop = Atspi.get_desktop(0)
    apps = []
    for i in range(min(desktop.get_child_count(), 100)):
        app = desktop.get_child_at_index(i)
        if app.get_process_id() == pid:
            apps.append(app)
    if len(apps) != 1 or not BROWSER_APP.fullmatch((apps[0].get_name() or "").strip()):
        fail("OWNER_BROWSER_PID_UNVERIFIED")
    assert_browser_executable(pid, (apps[0].get_name() or "").strip())
    frames = []
    for i in range(min(apps[0].get_child_count(), 30)):
        node = apps[0].get_child_at_index(i)
        name = (node.get_name() or "").strip()
        # Firefox AT-SPI frame labels omit the compositor's " — Mozilla Firefox".
        if name and (name == window_title or window_title.startswith(name + " — ") or
                     window_title.startswith(name + " - ")):
            frames.append((i, node))
    if len(frames) != 1:
        fail("OWNER_WINDOW_AMBIGUOUS_OR_CHANGED")
    assert_owner_pid(pid)
    return frames[0]


def by_path(root, path):
    if not isinstance(path, list) or len(path) > MAX_DEPTH or not path:
        fail("SELECTOR_INVALID")
    current = root
    for index in path:
        if not isinstance(index, int) or not 0 <= index < MAX_CHILDREN:
            fail("SELECTOR_INVALID")
        if index >= current.get_child_count():
            fail("ELEMENT_CHANGED")
        current = current.get_child_at_index(index)
    return current


def assert_control(node, expected_role, expected_name):
    role = node.get_role_name()
    name = (node.get_name() or "").strip()
    if not isinstance(expected_role, str) or role != expected_role:
        fail("ELEMENT_ROLE_CHANGED")
    if not isinstance(expected_name, str) or name != expected_name or len(name) < 2:
        fail("ELEMENT_NAME_CHANGED")
    if any(block in name.lower() for block in DENY):
        fail("SENSITIVE_ELEMENT_REFUSED")
    return role, name


def snapshot(frame):
    queue = [([], frame)]
    records = []
    seen = 0
    while queue and seen < MAX_NODES:
        path, node = queue.pop(0)
        seen += 1
        # Browser accessibility trees change while pages load; a child can disappear.
        if node is None:
            continue
        role = node.get_role_name()
        name = (node.get_name() or "").strip()
        if len(name) >= 2 and len(name) <= 160 and not any(v in name.lower() for v in DENY):
            editable = role in READ_ROLES and bool(node.is_editable_text())
            actionable = role in ACT_ROLES and bool(node.is_action())
            if editable or actionable:
                act = node.get_action_iface() if actionable else None
                acts = [act.get_action_name(i) for i in range(min(act.get_n_actions(), 4))] if act else []
                records.append({
                    "path": path, "role": role, "name": name,
                    "editable": editable,
                    "action": ("click" if "click" in acts else "press" if "press" in acts else None)
                })
                if len(records) >= 80:
                    break
        if len(path) < MAX_DEPTH:
            count = min(node.get_child_count(), MAX_CHILDREN)
            for i in range(count):
                child = node.get_child_at_index(i)
                if child is not None:
                    queue.append((path + [i], child))
    return {"ok": True, "controls": records, "truncated": bool(queue),
            "nodesVisited": seen, "valuesRead": False, "monitorCoordinatesUsed": False}


def execute(request):
    if not isinstance(request, dict):
        fail("INPUT_INVALID")
    pid = request.get("pid")
    title = request.get("windowTitle")
    _, frame = owner_frame(pid, title)
    command = request.get("command")
    if command == "snapshot":
        return snapshot(frame)
    path = request.get("path")
    node = by_path(frame, path)
    role, name = assert_control(node, request.get("expectedRole"), request.get("expectedName"))
    if command == "type":
        if role not in READ_ROLES or not node.is_editable_text():
            fail("NOT_EDITABLE")
        text = request.get("text")
        if not isinstance(text, str) or not 1 <= len(text) <= 1024 or "\x00" in text:
            fail("TEXT_INVALID")
        # No reading of the previous value; avoids cookies/credentials.
        result = node.get_editable_text_iface().set_text_contents(text)
        return {"ok": bool(result), "effect": "DISPATCHED" if result else "NOT_CONFIRMED",
                "valueRead": False}
    if command == "invoke":
        if role not in ACT_ROLES or not node.is_action():
            fail("NOT_BUTTON")
        action = node.get_action_iface()
        methods = [action.get_action_name(i) for i in range(min(action.get_n_actions(), 4))]
        matches = [i for i, x in enumerate(methods) if x in ("click", "press")]
        if len(matches) != 1:
            fail("ACTION_AMBIGUOUS")
        result = action.do_action(matches[0])
        return {"ok": bool(result), "effect": "DISPATCHED" if result else "NOT_CONFIRMED"}
    fail("UNKNOWN_COMMAND")


if __name__ == "__main__":
    try:
        data = sys.stdin.read(12000)
        request = json.loads(data)
        result = execute(request)
        print(json.dumps(result, ensure_ascii=False))
    except Exception as error:
        code = str(error)
        if not code.startswith("ATSPI_"):
            code = "ATSPI_NATIVE_UNVERIFIED_" + type(error).__name__
        print(json.dumps({"ok": False, "error": code, "effect": "UNKNOWN"}))
        sys.exit(2)
