#!/usr/bin/env python3
"""No-deployment rollback cleanup tests: pinned Linux FD/receipt identity."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from _pinned_rollback_sandbox import open_pinned_rollback_sandbox, assert_pinned_sandbox

ROOT = Path(__file__).resolve().parent
SCRIPTS = (
    ("release-rollback-owned-cleanup-r172.py", "remote-commander-rollback-r170",
     "CLEANUP_R172.json", "R172_SANDBOX_IDENTITY_FAILURE", "R172_NO_BLIND_REWRITE"),
    ("release-rollback-owned-cleanup-v01025.py", "remote-commander-rollback-v025l",
     "CLEANUP_V025C.json", "V025C_SANDBOX_IDENTITY_FAILURE", "V025C_NO_BLIND_REWRITE"),
)


class PinnedRollbackSandboxTests(unittest.TestCase):
    def test_exact_kernel_sandbox_and_symlink_swap_refusal(self):
        for _, name, _, error, _ in SCRIPTS:
            with self.subTest(name=name), tempfile.TemporaryDirectory(prefix="rc-rollback-fd-") as temp:
                base = Path(temp)
                root = base / name
                root.mkdir(mode=0o700)
                accepted, dir_fd = open_pinned_rollback_sandbox(str(root), str(base), name, error)
                try:
                    self.assertEqual(root, accepted)
                    self.assertEqual(os.fstat(dir_fd).st_uid, os.getuid())
                    assert_pinned_sandbox(accepted, dir_fd, error)
                    root.rename(base / "moved")
                    with self.assertRaisesRegex(SystemExit, error):
                        assert_pinned_sandbox(accepted, dir_fd, error)
                finally:
                    os.close(dir_fd)
                alias = base / "alias"
                alias.symlink_to(base / "moved", target_is_directory=True)
                with self.assertRaisesRegex(SystemExit, error):
                    open_pinned_rollback_sandbox(str(alias), str(base), name, error)
                with self.assertRaisesRegex(SystemExit, error):
                    open_pinned_rollback_sandbox(str(root), str(base), name, error)

    def test_exact_receipt_write_is_exclusive_with_zero_process_side_effects(self):
        for filename, name, receipt_name, error, no_rewrite in SCRIPTS:
            with self.subTest(filename=filename), tempfile.TemporaryDirectory(prefix="rc-rollback-zero-") as temp:
                base = Path(temp)
                root = base / name
                root.mkdir(mode=0o700)
                other = base / "unrelated-owner-file"
                other.write_bytes(b"PRESERVE_OWNER_BYTES")
                spec = importlib.util.spec_from_file_location("sandbox_"+name.replace("-","_"), ROOT / filename)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                args = [filename, "--root", str(root)]
                env = {"CI": "true", "RUNNER_TEMP": str(base), "GITHUB_WORKSPACE": str(ROOT.parent)}
                with patch.object(sys, "argv", args), patch.dict(os.environ, env), \
                     patch.object(module, "list_owned", return_value=[]), \
                     patch.object(module.os, "kill", side_effect=AssertionError("UNEXPECTED_KILL")):
                    module.main()
                    receipt = root / receipt_name
                    first = receipt.read_bytes()
                    self.assertTrue(first)
                    document = json.loads(first)
                    self.assertEqual(document["status"], "PASS_ZERO_OWNED_NODE_AFTER_ROLLBACK")
                    self.assertEqual(document["ownedBefore"], [])
                    self.assertEqual(document["ownedAfter"], [])
                    self.assertFalse(document["externalNodeProcessesTouched"])
                    with self.assertRaisesRegex(SystemExit, no_rewrite):
                        module.main()
                    self.assertEqual(receipt.read_bytes(), first)
                self.assertEqual(other.read_bytes(), b"PRESERVE_OWNER_BYTES")


if __name__ == "__main__":
    unittest.main()
