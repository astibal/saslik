import tempfile
import shutil
import unittest
import os
import subprocess
import time
from pathlib import Path
from unittest.mock import patch

from saslik.workspace import (
    _prepare_cmake_build, _remove_abandoned_index_lock, _run, _sync_checkout, _worktree_diff_ref,
    _worktree_matches_ref,
    ca_details, component_source_status, discard_source_changes, initialize_state, install_viewer,
    load_ca_template,
    load_binary_bundle,
    ensure_runtime_server_certificate, renew_workspace_ca, save_binary_bundle, save_ca_template,
    smithproxy_gui_cmake_options, source_changes,
)


class WorkspaceTests(unittest.TestCase):
    def test_ca_template_is_shared_by_workspaces_and_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "instances/lab1"
            second = root / "instances/lab2"
            template = save_ca_template(first, {
                "common_name": "Example Inspection CA", "organization": "Example Corp",
                "country": "DE", "validity_days": 7300,
            })
            self.assertEqual(template, load_ca_template(second))
            with self.assertRaises(ValueError):
                save_ca_template(first, {**template, "validity_days": 29})

    def test_workspace_ca_renewal_preserves_key_and_reissues_all_leaf_copies(self):
        class Runtime:
            namespace_address = "10.240.0.2"
            host_address = "10.240.0.1"

        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            certs = lab / "state/certs/default"
            certs.mkdir(parents=True)
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(certs / "ca-key.pem"), "-out", str(certs / "ca-cert.pem"),
                "-days", "1", "-subj", "/CN=Saslik test CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            old_key = (certs / "ca-key.pem").read_bytes()
            with patch("saslik.runtime.WorkspaceRuntime.for_workspace", return_value=Runtime()):
                value = renew_workspace_ca(lab, "lab1", preserve_key=True, template={
                    "common_name": "Renewed Saslik CA", "organization": "Test Lab",
                    "country": "CZ", "validity_days": 7300,
                })

            self.assertEqual("ok", value["state"])
            self.assertEqual("Renewed Saslik CA", value["common_name"])
            self.assertEqual(old_key, (certs / "ca-key.pem").read_bytes())
            for prefix in ("portal", "cl"):
                self.assertEqual((certs / "srv-cert.pem").read_bytes(),
                                 (certs / f"{prefix}-cert.pem").read_bytes())
                self.assertEqual((certs / "srv-key.pem").read_bytes(),
                                 (certs / f"{prefix}-key.pem").read_bytes())
            self.assertIn("CA:TRUE", subprocess.check_output([
                "openssl", "x509", "-in", str(certs / "ca-cert.pem"), "-noout", "-text",
            ], text=True))
            self.assertEqual(0, subprocess.run([
                "openssl", "verify", "-CAfile", str(certs / "ca-cert.pem"),
                str(certs / "srv-cert.pem"),
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode)

    def test_workspace_ca_renewal_can_rotate_key(self):
        class Runtime:
            namespace_address = "10.240.0.2"
            host_address = "10.240.0.1"

        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            certs = lab / "state/certs/default"
            certs.mkdir(parents=True)
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(certs / "ca-key.pem"), "-out", str(certs / "ca-cert.pem"),
                "-days", "1", "-subj", "/CN=Saslik test CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            old_public = subprocess.check_output([
                "openssl", "pkey", "-in", str(certs / "ca-key.pem"), "-pubout",
            ])
            with patch("saslik.runtime.WorkspaceRuntime.for_workspace", return_value=Runtime()):
                renew_workspace_ca(lab, "lab1", preserve_key=False)
            new_public = subprocess.check_output([
                "openssl", "pkey", "-in", str(certs / "ca-key.pem"), "-pubout",
            ])
            self.assertNotEqual(old_public, new_public)
            self.assertTrue(ca_details(lab)["available"])

    def test_capera_install_prepares_decoder_outside_service_start(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            source = lab / "src/capera"
            source.mkdir(parents=True)
            (source / "pyproject.toml").touch()
            with patch("saslik.workspace._run") as run, \
                    patch("saslik.workspace.subprocess.run") as process:
                install_viewer(lab)
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn(["bash", str(source / "contrib/sharkd-live/scripts/build.sh")],
                      commands)
        self.assertTrue(any(command[1:4] == ["-m", "pip", "install"]
                            for command in commands))
        readiness = process.call_args
        self.assertEqual("viewer.runtime_check", readiness.args[0][-1])
        self.assertEqual("live", readiness.kwargs["env"]["SHARKD_LIVE_MODE"])

    def test_moved_workspace_discards_stale_cmake_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "new-name/src/project"
            destination = root / "new-name/build/project"
            source.mkdir(parents=True)
            destination.mkdir(parents=True)
            (destination / "CMakeCache.txt").write_text(
                "CMAKE_HOME_DIRECTORY:INTERNAL=/old-name/src/project\n",
                encoding="utf-8",
            )
            (destination / "old-artifact").write_text("stale", encoding="utf-8")

            _prepare_cmake_build(source, destination)

            self.assertFalse(destination.exists())

    def test_current_cmake_tree_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "src/project"
            destination = root / "build/project"
            source.mkdir(parents=True)
            destination.mkdir(parents=True)
            (destination / "CMakeCache.txt").write_text(
                f"CMAKE_HOME_DIRECTORY:INTERNAL={source.resolve()}\n",
                encoding="utf-8",
            )

            _prepare_cmake_build(source, destination)

            self.assertTrue(destination.exists())

    def test_runtime_certificate_renewal_updates_portal_api_copy(self):
        class Runtime:
            namespace_address = "10.240.0.2"
            host_address = "10.240.0.1"

        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            certs = lab / "state/certs/default"
            certs.mkdir(parents=True)
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(certs / "ca-key.pem"),
                "-out", str(certs / "ca-cert.pem"), "-days", "1",
                "-subj", "/CN=Saslik test CA",
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            with patch("saslik.runtime.WorkspaceRuntime.for_workspace",
                       return_value=Runtime()):
                self.assertTrue(ensure_runtime_server_certificate(lab, "lab1"))

            self.assertEqual((certs / "srv-cert.pem").read_bytes(),
                             (certs / "portal-cert.pem").read_bytes())
            self.assertEqual((certs / "srv-key.pem").read_bytes(),
                             (certs / "portal-key.pem").read_bytes())
            self.assertEqual(0o600, (certs / "portal-key.pem").stat().st_mode & 0o777)

    def test_runtime_certificate_repairs_only_stale_portal_copy(self):
        class Runtime:
            namespace_address = "10.240.0.2"
            host_address = "10.240.0.1"

        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            source = lab / "state/certs/default"
            source.mkdir(parents=True)
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(source / "ca-key.pem"),
                "-out", str(source / "ca-cert.pem"), "-days", "1",
                "-subj", "/CN=Saslik test CA",
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with patch("saslik.runtime.WorkspaceRuntime.for_workspace",
                       return_value=Runtime()):
                self.assertTrue(ensure_runtime_server_certificate(lab, "lab1"))
                serial = subprocess.check_output([
                    "openssl", "x509", "-in", str(source / "srv-cert.pem"),
                    "-noout", "-serial",
                ])
                (source / "portal-cert.pem").write_text("stale\n", encoding="ascii")
                (source / "portal-key.pem").write_text("stale\n", encoding="ascii")
                self.assertTrue(ensure_runtime_server_certificate(lab, "lab1"))

            self.assertEqual(serial, subprocess.check_output([
                "openssl", "x509", "-in", str(source / "srv-cert.pem"),
                "-noout", "-serial",
            ]))
            self.assertEqual((source / "srv-cert.pem").read_bytes(),
                             (source / "portal-cert.pem").read_bytes())
            self.assertEqual((source / "srv-key.pem").read_bytes(),
                             (source / "portal-key.pem").read_bytes())

    def test_gui_build_uses_explicit_node_and_pnpm_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            node = root / "node"
            pnpm = root / "pnpm"
            node.write_text("#!/bin/sh\necho v22.22.1\n", encoding="utf-8")
            pnpm.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            node.chmod(0o755)
            pnpm.chmod(0o755)
            with patch.dict(os.environ, {
                    "SASLIK_NODE_EXECUTABLE": str(node),
                    "SASLIK_PNPM_EXECUTABLE": str(pnpm),
            }):
                options = smithproxy_gui_cmake_options()
        self.assertEqual([f"-DNODE_EXECUTABLE={node}",
                          f"-DPNPM_EXECUTABLE={pnpm}"], options)

    def test_abandoned_git_index_lock_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            lock = checkout / ".git/index.lock"
            lock.parent.mkdir()
            lock.touch()
            stale = time.time() - 10
            os.utime(lock, (stale, stale))

            with patch("saslik.workspace._lock_is_open", return_value=False):
                _remove_abandoned_index_lock(["git", "-C", str(checkout), "status"])

            self.assertFalse(lock.exists())

    def test_live_git_index_lock_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            lock = checkout / ".git/index.lock"
            lock.parent.mkdir()
            lock.touch()
            stale = time.time() - 10
            os.utime(lock, (stale, stale))

            with patch("saslik.workspace._lock_is_open", return_value=True):
                _remove_abandoned_index_lock(["git", "-C", str(checkout), "status"])

            self.assertTrue(lock.exists())

    def test_component_source_status_reports_missing_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            result = component_source_status(Path(directory), "smithproxy")
        self.assertEqual("missing", result["state"])

    @patch("saslik.workspace.subprocess.run")
    def test_component_source_status_fetches_without_touching_fetch_head(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=""),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 0, stdout="abc\n"),
            subprocess.CompletedProcess([], 0, stdout="abc\n"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            (lab / "src/smithproxy/.git").mkdir(parents=True)
            result = component_source_status(lab, "smithproxy")
        self.assertEqual("current", result["state"])
        fetch = run.call_args_list[1].args[0]
        self.assertIn("--no-write-fetch-head", fetch)
        self.assertIn("+master:refs/saslik/source-status/smithproxy", fetch)
        self.assertEqual("0", run.call_args_list[0].kwargs["env"]["GIT_OPTIONAL_LOCKS"])

    def test_fresh_checkout_clones_requested_ref_without_second_checkout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote = root / "remote.git"
            source = root / "source"
            checkout = root / "checkout"
            subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
            subprocess.run(["git", "init", "-q", "-b", "main", str(source)], check=True)
            (source / "value.txt").write_text("main\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(source), "add", "value.txt"], check=True)
            subprocess.run([
                "git", "-C", str(source), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "main",
            ], check=True)
            subprocess.run(["git", "-C", str(source), "branch", "feature"], check=True)
            subprocess.run(["git", "-C", str(source), "remote", "add", "origin", str(remote)],
                           check=True)
            subprocess.run(["git", "-C", str(source), "push", "-q", "origin", "main", "feature"],
                           check=True)

            _sync_checkout(checkout, str(remote), "feature")

            branch = subprocess.run(
                ["git", "-C", str(checkout), "branch", "--show-current"], check=True,
                text=True, stdout=subprocess.PIPE,
            ).stdout.strip()
            self.assertEqual("feature", branch)

    @patch("saslik.workspace.subprocess.run")
    def test_component_source_status_reports_dirty_and_behind_independently(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=" M local.cpp\n"),
            subprocess.CompletedProcess([], 0),
            subprocess.CompletedProcess([], 0, stdout="local\n"),
            subprocess.CompletedProcess([], 0, stdout="remote\n"),
            subprocess.CompletedProcess([], 0),
        ]
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            (lab / "src/smithproxy/.git").mkdir(parents=True)
            result = component_source_status(lab, "smithproxy")
        self.assertEqual("behind", result["state"])
        self.assertTrue(result["dirty"])
        self.assertEqual("local changes · a newer version is available", result["detail"])

    @patch("saslik.workspace.subprocess.run")
    def test_dirty_source_can_be_dropped_when_remote_fetch_fails(self, run):
        run.side_effect = [
            subprocess.CompletedProcess([], 0, stdout=" M local.cpp\n"),
            subprocess.CalledProcessError(128, ["git", "fetch"]),
        ]
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            (lab / "src/smithproxy-spider/.git").mkdir(parents=True)
            result = component_source_status(lab, "spider")
        self.assertEqual("error", result["state"])
        self.assertTrue(result["dirty"])
        self.assertEqual("local changes · cannot verify upstream", result["detail"])

    @patch("saslik.workspace.subprocess.run")
    def test_git_is_noninteractive_and_uses_ssh_agent(self, run):
        _run(["git", "fetch", "origin", "main"])
        environment = run.call_args.kwargs["env"]
        self.assertEqual("0", environment["GIT_TERMINAL_PROMPT"])
        self.assertEqual("ssh -oBatchMode=yes", environment["GIT_SSH_COMMAND"])
        self.assertEqual(os.environ.get("SSH_AUTH_SOCK"), environment.get("SSH_AUTH_SOCK"))

    def test_discard_source_changes_is_limited_to_managed_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory) / "lab"
            checkout = lab / "src/smithproxy"
            checkout.mkdir(parents=True)
            subprocess.run(["git", "init", "-q", str(checkout)], check=True)
            tracked = checkout / "tracked.txt"
            tracked.write_text("original\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(checkout), "add", "tracked.txt"], check=True)
            subprocess.run([
                "git", "-C", str(checkout), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "initial",
            ], check=True)
            tracked.write_text("changed\n", encoding="utf-8")
            (checkout / "untracked.txt").write_text("temporary\n", encoding="utf-8")
            preserved = lab / "state/smithproxy.cfg"
            preserved.parent.mkdir(parents=True)
            preserved.write_text("keep\n", encoding="utf-8")

            self.assertEqual(["smithproxy"], source_changes(lab))
            self.assertEqual(["smithproxy"], discard_source_changes(lab))
            self.assertEqual([], source_changes(lab))
            self.assertEqual("original\n", tracked.read_text(encoding="utf-8"))
            self.assertFalse((checkout / "untracked.txt").exists())
            self.assertEqual("keep\n", preserved.read_text(encoding="utf-8"))

    def test_discard_source_changes_can_target_one_component(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory) / "lab"
            for name in ("smithproxy", "smithproxy-spider"):
                checkout = lab / "src" / name
                checkout.mkdir(parents=True)
                subprocess.run(["git", "init", "-q", str(checkout)], check=True)
                tracked = checkout / "tracked.txt"
                tracked.write_text("original\n", encoding="utf-8")
                subprocess.run(["git", "-C", str(checkout), "add", "tracked.txt"], check=True)
                subprocess.run([
                    "git", "-C", str(checkout), "-c", "user.name=Saslik test",
                    "-c", "user.email=saslik@example.invalid", "commit", "-qm", "initial",
                ], check=True)
                tracked.write_text("changed\n", encoding="utf-8")

            self.assertCountEqual(["smithproxy", "smithproxy-spider"], source_changes(lab))
            self.assertEqual(["smithproxy-spider"], discard_source_changes(lab, "spider"))
            self.assertEqual(["smithproxy"], source_changes(lab))
            self.assertEqual("changed\n", (lab / "src/smithproxy/tracked.txt").read_text())
            self.assertEqual("original\n", (lab / "src/smithproxy-spider/tracked.txt").read_text())
            with self.assertRaises(ValueError):
                discard_source_changes(lab, "unknown")

    @patch("saslik.workspace._run")
    def test_sync_can_preserve_a_cloned_dirty_checkout_on_same_branch(self, run):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory) / "smithproxy"
            checkout.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main", str(checkout)], check=True)
            tracked = checkout / "tracked.txt"
            tracked.write_text("original\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(checkout), "add", "tracked.txt"], check=True)
            subprocess.run([
                "git", "-C", str(checkout), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "initial",
            ], check=True)
            tracked.write_text("keep my work\n", encoding="utf-8")

            _sync_checkout(checkout, "unused", "main", preserve_dirty=True)

            self.assertEqual("keep my work\n", tracked.read_text(encoding="utf-8"))
            commands = [call.args[0] for call in run.call_args_list]
            self.assertIn(["git", "-C", str(checkout), "merge", "--ff-only", "FETCH_HEAD"],
                          commands)

    def test_sync_fast_forwards_same_branch_around_non_conflicting_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote = root / "remote.git"
            upstream = root / "upstream"
            checkout = root / "checkout"
            subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
            subprocess.run(["git", "init", "-q", "-b", "main", str(upstream)], check=True)
            for name, content in (("local.txt", "original\n"), ("remote.txt", "v1\n")):
                (upstream / name).write_text(content, encoding="utf-8")
            subprocess.run(["git", "-C", str(upstream), "add", "."], check=True)
            subprocess.run([
                "git", "-C", str(upstream), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "initial",
            ], check=True)
            subprocess.run(["git", "-C", str(upstream), "remote", "add", "origin", str(remote)],
                           check=True)
            subprocess.run(["git", "-C", str(upstream), "push", "-q", "-u", "origin", "main"],
                           check=True)
            subprocess.run(["git", "clone", "-q", "-b", "main", str(remote), str(checkout)],
                           check=True)
            (checkout / "local.txt").write_text("my work\n", encoding="utf-8")
            (upstream / "remote.txt").write_text("v2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(upstream), "add", "remote.txt"], check=True)
            subprocess.run([
                "git", "-C", str(upstream), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "remote update",
            ], check=True)
            subprocess.run(["git", "-C", str(upstream), "push", "-q"], check=True)

            _sync_checkout(checkout, str(remote), "main")

            self.assertEqual("my work\n", (checkout / "local.txt").read_text(encoding="utf-8"))
            self.assertEqual("v2\n", (checkout / "remote.txt").read_text(encoding="utf-8"))

    def test_sync_reports_when_dirty_worktree_already_matches_upstream(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote = root / "remote.git"
            upstream = root / "upstream"
            checkout = root / "checkout"
            subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
            subprocess.run(["git", "init", "-q", "-b", "main", str(upstream)], check=True)
            tracked = upstream / "tracked.txt"
            tracked.write_text("original\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(upstream), "add", "tracked.txt"], check=True)
            subprocess.run([
                "git", "-C", str(upstream), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "initial",
            ], check=True)
            subprocess.run(["git", "-C", str(upstream), "remote", "add", "origin", str(remote)],
                           check=True)
            subprocess.run(["git", "-C", str(upstream), "push", "-q", "-u", "origin", "main"],
                           check=True)
            subprocess.run(["git", "clone", "-q", "-b", "main", str(remote), str(checkout)],
                           check=True)

            tracked.write_text("upstream version\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(upstream), "add", "tracked.txt"], check=True)
            subprocess.run([
                "git", "-C", str(upstream), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "upstream update",
            ], check=True)
            subprocess.run(["git", "-C", str(upstream), "push", "-q"], check=True)
            (checkout / "tracked.txt").write_text("upstream version\n", encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "safely discard"):
                _sync_checkout(checkout, str(remote), "main")

            self.assertEqual("upstream version\n",
                             (checkout / "tracked.txt").read_text(encoding="utf-8"))

    def test_worktree_match_rejects_extra_local_content(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            subprocess.run(["git", "init", "-q", "-b", "main", str(checkout)], check=True)
            (checkout / "tracked.txt").write_text("upstream\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(checkout), "add", "tracked.txt"], check=True)
            subprocess.run([
                "git", "-C", str(checkout), "-c", "user.name=Saslik test",
                "-c", "user.email=saslik@example.invalid", "commit", "-qm", "upstream",
            ], check=True)

            self.assertTrue(_worktree_matches_ref(checkout, "HEAD"))
            (checkout / "extra.txt").write_text("local only\n", encoding="utf-8")
            self.assertFalse(_worktree_matches_ref(checkout, "HEAD"))
            difference = _worktree_diff_ref(checkout, "HEAD")
            self.assertIn("diff --git a/extra.txt b/extra.txt", difference)
            self.assertIn("+local only", difference)

    def test_binary_bundle_round_trip_and_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory) / "lab"
            artifacts = {
                "build/smithproxy/smithproxy": b"smith",
                "build/spider/smithproxy-spider": b"spider",
                "build/sift/siftd": b"sift",
                "src/smithproxy-spider/frontend/index.html": b"frontend",
            }
            for relative, data in artifacts.items():
                path = lab / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                if relative.startswith("build/"):
                    path.chmod(0o755)
            (lab / "state").mkdir()
            (lab / "state/source-ref").write_text("master\n", encoding="utf-8")
            bundle = Path(directory) / "binaries.tar.gz"
            save_binary_bundle(lab, bundle)
            for directory_name in ("smithproxy", "spider", "sift"):
                shutil.rmtree(lab / "build" / directory_name)
            shutil.rmtree(lab / "src/smithproxy-spider/frontend")

            manifest = load_binary_bundle(lab, bundle)

            self.assertEqual("master", manifest["source_ref"])
            for relative, data in artifacts.items():
                self.assertEqual(data, (lab / relative).read_bytes())
            self.assertTrue((lab / "state/binary-bundle.json").is_file())
    def test_existing_config_ca_and_credentials_are_never_touched(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            state = lab / "state"
            certs = state / "certs/default"
            certs.mkdir(parents=True)
            config = state / "smithproxy.cfg"
            env = state / "state.env"
            ca = certs / "ca-cert.pem"
            config.write_bytes(b"custom-config\n")
            env.write_bytes(b"SECRET=keep\n")
            ca.write_bytes(b"custom-ca\n")
            self.assertFalse(initialize_state(lab, "proxy"))
            self.assertEqual(b"custom-config\n", config.read_bytes())
            self.assertEqual(b"SECRET=keep\n", env.read_bytes())
            self.assertEqual(b"custom-ca\n", ca.read_bytes())

    def test_existing_cftar_ca_and_credentials_are_recognized(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            state = lab / "state"
            certs = state / "certs/default"
            certs.mkdir(parents=True)
            config = state / "smithproxy.cftar"
            env = state / "state.env"
            config.write_bytes(b"binary-cftar")
            env.write_bytes(b"SECRET=keep\n")

            self.assertFalse(initialize_state(lab, "proxy"))
            self.assertEqual(b"binary-cftar", config.read_bytes())
            self.assertEqual(b"SECRET=keep\n", env.read_bytes())

    def test_existing_ca_requires_certificate_and_key(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            (lab / "src/smithproxy/etc/certs/default").mkdir(parents=True)
            (lab / "src/smithproxy/etc/certs/default/sslca.json").write_text("{}")
            with self.assertRaises(RuntimeError):
                initialize_state(lab, ca_cert=lab / "ca.pem")


if __name__ == "__main__":
    unittest.main()
