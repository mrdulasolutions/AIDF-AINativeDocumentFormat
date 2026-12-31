"""Run without a network, an installer, user state or release credentials."""

import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from aidf import updates
from aidf.cli import main


class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.wheel = b"synthetic wheel"
        self.name = "aidf-1.0.0-py3-none-any.whl"
        self.sums = f"{updates._digest(self.wheel)}  {self.name}\n".encode()
        self.assets = {name: "sha256:" + updates._digest(data)
                       for name, data in [(self.name, self.wheel), ("SHA256SUMS", self.sums)]}
        self.release = {
            "draft": False, "prerelease": False, "tag_name": "v1.0.0",
            "assets": [{"name": name, "digest": digest} for name, digest in self.assets.items()],
        }

    def invoke(self, *args, code=0):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            self.assertEqual(main(list(args)), code, out.getvalue())
        return out.getvalue()

    def test_check_only_fetches_release_metadata(self):
        with patch.object(updates, "_fetch", return_value=json.dumps(self.release).encode()) as fetch, \
                patch.object(updates, "_environment") as env, patch.object(updates, "_install") as install:
            result = self.invoke("update", "--check")
        self.assertIn("1.0.0 is available", result)
        fetch.assert_called_once_with(updates._API + "/latest", 1024 * 1024)
        env.assert_not_called()
        install.assert_not_called()

    def test_no_network_for_help_or_rollback(self):
        with patch.object(updates, "_fetch") as fetch, patch.object(updates, "_environment", return_value=self.root):
            self.assertIn("--rollback", self.invoke("help", "update"))
            self.assertIn("No previous update", self.invoke("update", "--rollback", code=2))
        fetch.assert_not_called()

    def test_preview_keeps_its_own_installation(self):
        with patch("sys.argv", ["/bin/aidf-preview"]), patch.object(updates, "_environment") as env, \
                patch.object(updates, "_release", return_value=("1.0.0", self.assets)):
            self.assertIn("stable installation", self.invoke("update", "--yes"))
            self.assertIn("check-only", self.invoke("update", "--rollback", code=2))
            env.assert_not_called()

    def test_network_failure_has_no_side_effects(self):
        with patch("aidf.updates.build_opener") as opener, patch.object(updates, "_install") as install:
            opener.return_value.open.side_effect = TimeoutError()
            self.assertIn("Could not reach", self.invoke("update", code=2))
            install.assert_not_called()

    def test_installer_command_is_offline_and_only_touches_aidf(self):
        with patch.object(updates, "_installer") as installer, patch("subprocess.run") as run:
            installer.return_value = ["installer"]
            run.return_value.stdout = "1.0.0"
            updates._install(installer(), self.root / self.name, "1.0.0")
            cmd = run.call_args_list[0].args[0]
            self.assertEqual(cmd, ["installer", "--no-index", "--no-deps", str(self.root / self.name)])

    def test_reject_unsafe_versions_releases_and_missing_or_duplicate_assets(self):
        for override in ({"tag_name": "v1.0.0/other"}, {"tag_name": "v1.0.0rc2"}, {"draft": True},
                         {"prerelease": True}, {"assets": []}, {"assets": self.release["assets"] * 2}):
            with self.subTest(override=override), patch.object(
                    updates, "_fetch", return_value=json.dumps({**self.release, **override}).encode()):
                with self.assertRaises(ValueError):
                    updates._release()
        with self.assertRaises(ValueError):
            updates._GitHubRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid/a.whl")

    def test_version_ordering_and_no_downgrades(self):
        self.assertLess(updates._version("0.9.4"), updates._version("0.10.0"))
        self.assertLess(updates._version("0.5.2.dev3"), updates._version("0.5.2"))
        self.assertEqual(updates._version("0.5.1+local.1"), updates._version("0.5.1"))
        with patch.object(updates, "_release", return_value=("0.5.1", {})), \
                patch.object(updates, "_environment") as env, redirect_stdout(io.StringIO()):
            for current in ("0.5.2.dev2", "0.5.1", "0.5.1+help.1"):
                self.assertEqual(updates.run_update(current, yes=True), 0)
            self.assertEqual(updates.run_update("0.4.0", preview=True, yes=True), 0)
        env.assert_not_called()

    def test_cancel_or_require_interactive_confirmation(self):
        with patch.object(updates, "_release", return_value=("1.0.0", self.assets)), \
                patch.object(updates, "_environment", return_value=self.root), \
                patch.object(updates, "_switch") as switch:
            with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value=""):
                self.assertIn("Cancelled", self.invoke("update"))
            with patch("sys.stdin.isatty", return_value=False):
                self.assertIn("--yes", self.invoke("update", code=2))
        switch.assert_not_called()

    def test_wheel_and_checksums_agree(self):
        with patch.object(updates, "_fetch", side_effect=[self.sums, self.wheel]) as fetch:
            self.assertEqual(updates._download("1.0.0", self.assets), self.wheel)
            self.assertTrue(all(c.args[0].startswith(updates._DOWNLOAD + "/v1.0.0/") for c in fetch.call_args_list))
        for sums, data, assets in ((self.sums, b"changed", self.assets), (self.sums, b"changed", dict.fromkeys(self.assets)),
                                   (b"other", self.wheel, self.assets),
                                   (self.sums * 2, self.wheel, dict.fromkeys(self.assets))):
            with patch.object(updates, "_fetch", side_effect=[sums, data]):
                with self.assertRaises(ValueError):
                    updates._download("1.0.0", assets)

    def test_restore_point_round_trip_no_network_on_rollback(self):
        updates._cache(self.root, "0.5.1", b"old")
        with patch.object(updates, "_installer", return_value=["test"]), \
                patch.object(updates, "_environment", return_value=self.root), \
                patch.object(updates, "_install") as install, \
                patch.object(updates, "_fetch", side_effect=[self.sums, self.wheel]) as fetch, \
                redirect_stdout(io.StringIO()):
            updates._switch(self.root, "0.5.1", "1.0.0", self.assets)
            self.assertEqual(updates._previous(self.root), "0.5.1")
            self.assertEqual(updates.run_update("1.0.0", rollback=True, yes=True), 0)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual([c.args[2] for c in install.call_args_list], ["1.0.0", "0.5.1"])
            updates._cached(self.root, "1.0.0").write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "changed rollback"):
                updates.run_update("0.5.1", rollback=True, yes=True)
            self.assertEqual(install.call_count, 2)

    def test_install_failure_restores_original_and_unlocks(self):
        updates._cache(self.root, "0.5.1", b"old")
        with patch.object(updates, "_installer", return_value=["test"]), \
                patch.object(updates, "_install", side_effect=[subprocess.CalledProcessError(1, "test"), None]) as install, \
                patch.object(updates, "_fetch", side_effect=[self.sums, self.wheel]):
            with self.assertRaisesRegex(RuntimeError, "Restored AIDF 0.5.1"):
                updates._switch(self.root, "0.5.1", "1.0.0", self.assets)
        self.assertEqual(install.call_args.args[2], "0.5.1")
        self.assertFalse((self.root / "install.lock").exists())
        self.assertFalse((self.root / "previous").exists())

    def test_existing_lock_is_respected(self):
        with updates._exclusive(self.root):
            with self.assertRaisesRegex(RuntimeError, "in progress"):
                with updates._exclusive(self.root):
                    self.fail("Second installer entered the critical section")
