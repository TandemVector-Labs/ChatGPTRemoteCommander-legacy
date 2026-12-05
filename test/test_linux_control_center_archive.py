"""Regression suite for source-pinned, non-installing Linux GTK preview archive."""
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILDER = ROOT / "tools/build-linux-control-center-preview.py"
SOURCES = {"control_center.py", "dashboard_ui.py", "notion_panel.py", "products.json"}
OTHER = {"run-control-center.sh", "README.txt", "MANIFEST.json", "SHA256SUMS.txt", "manage-userlocal.py"}
BUNDLE_NAME = "Remote-Commander-Linux-Control-Center-QA.zip"


def build(output):
    return subprocess.run(
        [sys.executable, str(BUILDER), "--output", str(output)],
        capture_output=True, text=True, timeout=20,
    )


class LinuxGtkPreviewArchiveTests(unittest.TestCase):
    def test_build_repeatability_inventory_hashes_and_readonly_audit(self):
        with tempfile.TemporaryDirectory(prefix="rc-gtk-qa-") as t:
            root = pathlib.Path(t)
            (root / "one").mkdir(mode=0o700)
            (root / "two").mkdir(mode=0o700)
            one, two = root / "one" / BUNDLE_NAME, root / "two" / BUNDLE_NAME
            for dest in (one, two):
                r = build(dest)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("LINUX_CONTROL_CENTER_QA_BUNDLE_PASS", r.stdout)
            self.assertEqual(hashlib.sha256(one.read_bytes()).digest(),
                             hashlib.sha256(two.read_bytes()).digest())
            with zipfile.ZipFile(one) as archive:
                names = archive.namelist()
                self.assertEqual(len(names), len(SOURCES | OTHER))
                self.assertEqual(len(set(names)), len(names))
                self.assertEqual({pathlib.PurePosixPath(n).name for n in names}, SOURCES | OTHER)
                self.assertTrue(all(not n.startswith("/") and ".." not in pathlib.PurePosixPath(n).parts
                                    for n in names))
                by_name = {pathlib.PurePosixPath(name).name: archive.read(name) for name in names}
                sha_lines = by_name["SHA256SUMS.txt"].decode().splitlines()
                self.assertEqual(len(sha_lines), len(SOURCES | OTHER) - 1)
                for line in sha_lines:
                    sha, filename = line.split("  ", 1)
                    self.assertEqual(sha, hashlib.sha256(by_name[filename]).hexdigest())
                manifest = json.loads(by_name["MANIFEST.json"])
                expected = subprocess.check_output(
                    ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True,
                ).strip()
                self.assertEqual(manifest["sourceCommit"], expected)
                self.assertFalse(manifest["installationPerformed"])
                self.assertFalse(manifest["nativeGuiAccepted"])
                pkg = json.loads((ROOT / "package.json").read_text())
                self.assertEqual(manifest["version"], pkg["version"])
                self.assertEqual(set(manifest["files"]), SOURCES | {"run-control-center.sh", "README.txt", "manage-userlocal.py"})
                for name, sha in manifest["files"].items():
                    self.assertEqual(sha, hashlib.sha256(by_name[name]).hexdigest())
                # Python zipfile.extractall uses the process umask rather than
                # restoring the 0644 archive metadata. A 0002 runner umask
                # otherwise makes products.json group-writable, correctly
                # rejected by the read-only catalogue's security guard.
                old_umask = os.umask(0o077)
                try:
                    archive.extractall(root / "extract")
                finally:
                    os.umask(old_umask)
            folder, = list((root / "extract").iterdir())
            home = root / "home"
            home.mkdir()
            r = subprocess.run(
                ["sh", str(folder / "run-control-center.sh"), "--audit"],
                capture_output=True, text=True, timeout=10,
                env={**os.environ, "HOME": str(home), "XDG_DATA_HOME": str(root / "xdgdata"),
                     "XDG_CONFIG_HOME": str(root / "xdgconfig")},
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            audit = json.loads(r.stdout)
            self.assertEqual(audit["mode"], "READ_ONLY_CANDIDATE")
            self.assertFalse(audit["workflowControlEnabled"])
            self.assertFalse(audit["credentialAccess"])
            self.assertEqual(audit["optionalAddonsCount"], 8)
            self.assertIs(audit["optionalAddonInstallationEnabled"], False)
            self.assertEqual(list(home.iterdir()), [])
            self.assertFalse((root / "xdgdata").exists())
            self.assertFalse((root / "xdgconfig").exists())

    def test_preview_refuses_uncommitted_release_inputs_without_artifact(self):
        spec = importlib.util.spec_from_file_location("rc_gtk_preview_builder", BUILDER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = module.checked_git
        with tempfile.TemporaryDirectory(prefix="rc-gtk-dirty-") as t:
            output = pathlib.Path(t) / BUNDLE_NAME
            def simulated_git(*args):
                if args[:2] == ("status", "--porcelain"):
                    return " M tools/build-linux-control-center-preview.py"
                return original(*args)
            with patch.object(module, "checked_git", side_effect=simulated_git):
                with self.assertRaisesRegex(ValueError, "UNCOMMITTED_BUNDLE_INPUTS"):
                    module.pack(output)
            self.assertFalse(output.exists())

    def test_refuse_symlinked_output_ancestor_without_creating_archive(self):
        spec = importlib.util.spec_from_file_location("rc_gtk_preview_parent_guard", BUILDER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="rc-gtk-ancestor-") as t:
            root = pathlib.Path(t)
            actual = root / "actual"
            actual.mkdir()
            alias = root / "alias"
            alias.symlink_to(actual, target_is_directory=True)
            original = module.checked_git
            def clean_fixture_git(*args):
                if args[:2] == ("status", "--porcelain"):
                    return ""
                return original(*args)
            with patch.object(module, "checked_git", side_effect=clean_fixture_git):
                # The parent guard must reject the alias before any ZIP write.
                with self.assertRaisesRegex(ValueError, "OUTPUT_DIRECTORY_MISSING_OR_SYMLINK"):
                    module.pack(alias / BUNDLE_NAME)
            self.assertTrue(alias.is_symlink())
            self.assertFalse((actual / BUNDLE_NAME).exists())

    def test_reject_arbitrary_output_name_and_non_qa_root(self):
        with tempfile.TemporaryDirectory(prefix="rc-gtk-scope-") as t:
            root = pathlib.Path(t)
            evil = root / "..unsafe.zip"
            result = build(evil)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(evil.exists())
            self.assertIn("OUTPUT_FILENAME_NOT_CANONICAL", result.stderr)
        # A non-QA project path must not be changed, even for the correct name.
        outside = ROOT / BUNDLE_NAME
        self.assertFalse(outside.exists())
        result = build(outside)
        self.assertEqual(result.returncode, 2)
        self.assertIn("OUTPUT_OUTSIDE_QA_TEMP_SCOPE", result.stderr)
        self.assertFalse(outside.exists())

    def test_refuse_existing_output_and_symlink(self):
        with tempfile.TemporaryDirectory(prefix="rc-gtk-negative-") as t:
            root = pathlib.Path(t)
            dest = root / BUNDLE_NAME
            dest.write_bytes(b"USER_WORK_MUST_REMAIN")
            r = build(dest)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(dest.read_bytes(), b"USER_WORK_MUST_REMAIN")
            (root / "symlinks").mkdir(mode=0o700)
            sym = root / "symlinks" / BUNDLE_NAME
            sym.symlink_to(dest)
            r = build(sym)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(dest.read_bytes(), b"USER_WORK_MUST_REMAIN")
            (root / "dangling").mkdir(mode=0o700)
            dangling = root / "dangling" / BUNDLE_NAME
            dangling.symlink_to(root / "no-file.zip")
            r = build(dangling)
            self.assertEqual(r.returncode, 2)
            self.assertTrue(dangling.is_symlink())
            self.assertFalse((root / "no-file.zip").exists())


    def test_pinned_output_directory_rejects_intermediate_alias_without_leaking_fd(self):
        spec = importlib.util.spec_from_file_location("rc012_descriptor_ancestor_guard", BUILDER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="rc-gtk-dirfd-") as t:
            root = pathlib.Path(t)
            trusted = root / "trusted"
            deep = trusted / "deep"
            deep.mkdir(parents=True)
            owner_data = deep / "owner-evidence.txt"
            owner_data.write_bytes(b"OWNER_UNCHANGED")
            intermediate_alias = root / "alias"
            intermediate_alias.symlink_to(trusted, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "OUTPUT_DIRECTORY_"):
                module.checked_native_preview_output(intermediate_alias / "deep" / BUNDLE_NAME)
            with self.assertRaisesRegex(ValueError, "OUTPUT_DIRECTORY_"):
                module.checked_native_preview_output(trusted / "not-present" / BUNDLE_NAME)
            self.assertFalse((deep / BUNDLE_NAME).exists())
            selected, directory_fd = module.checked_native_preview_output(deep / BUNDLE_NAME)
            try:
                self.assertEqual(selected, deep / BUNDLE_NAME)
                self.assertEqual(os.fstat(directory_fd).st_ino, deep.stat().st_ino)
            finally:
                os.close(directory_fd)
            self.assertEqual(owner_data.read_bytes(), b"OWNER_UNCHANGED")
            self.assertFalse((deep / BUNDLE_NAME).exists())


if __name__ == "__main__":
    unittest.main()
