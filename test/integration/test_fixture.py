#!/usr/bin/env python3
import configparser
import io
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


FIXTURE = Path(__file__).with_name("fixture.sh")


def fake_docker():
    state_file = Path(os.environ["CQL_FAKE_STATE"])
    state = json.loads(state_file.read_text())
    root = state_file.parent / "container"
    args = sys.argv[2:]

    def remote(path):
        return root / path.lstrip("/")

    def save():
        state_file.write_text(json.dumps(state))

    if args[0] == "inspect":
        print(str(state.get("running", True)).lower() if "Running" in args[2] else state["engine"])
    elif args[:2] == ["cp", "-a"]:
        with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read())) as archive:
            for entry in archive:
                if entry.name == "tmp/cql-provider-pending-credentials.new" and state.pop("fail_pending_copy", False):
                    save()
                    return 1
                target = remote(entry.name)
                if entry.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.extractfile(entry).read())
    elif args[0] == "cp":
        source, destination = args[1:]
        if ":" in source:
            Path(destination).write_bytes(remote(source.split(":", 1)[1]).read_bytes())
        else:
            target = remote(destination.split(":", 1)[1])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(source).read_bytes())
    elif args[0] == "network":
        if args[1] == "create":
            print("fixture-network")
    elif args[0] == "create":
        state["engine"] = next(arg.split("=", 1)[1] for arg in args if arg.startswith("cql-provider-fixture="))
        state["generation"] = state.get("generation", 0) + 1
        state["password"] = "cassandra"
        state["running"] = False
        engine = state["engine"]
        base = remote(f"/etc/{engine}/{engine}.yaml")
        base.parent.mkdir(parents=True, exist_ok=True)
        base.write_text(f"fixture_generation: {state['generation']}\nauthenticator: AllowAllAuthenticator\nauthorizer: AllowAllAuthorizer\nnative_transport_port: 9042\nclient_encryption_options:\n  enabled: false\nendpoint_snitch: SimpleSnitch\n")
        save()
        print("fixture-container")
    elif args[0] in ("start", "stop", "rm"):
        state["running"] = args[0] == "start"
        if args[0] == "rm":
            shutil.rmtree(root, ignore_errors=True)
        save()
    elif args[0] == "run":
        print("1000")
    elif args[0] == "port":
        print("127.0.0.1:49142")
    elif args[0] == "exec":
        command = args[2:]
        if command == ["id", "-u"]:
            print("1000")
        elif command[0] == "mv":
            remote(command[1]).replace(remote(command[2]))
        elif command[0] == "rm":
            for path in command[1:]:
                remote(path).unlink()
        elif command[0] == "cqlsh":
            config_args = [arg for arg in command if arg.startswith("--cqlshrc=")]
            if not config_args:
                return 0
            config = configparser.ConfigParser(interpolation=None)
            config.read(remote(config_args[0].split("=", 1)[1]))
            if "authentication" not in config:
                return 0
            credentials = configparser.ConfigParser(interpolation=None)
            credentials.read(remote(config["authentication"]["credentials"]))
            password = credentials["PlainTextAuthProvider"]["password"]
            if state.get("unavailable") or password != state["password"]:
                print("server diagnostic marker", file=sys.stderr)
                return 1
            if "-f" in command:
                statement = remote(command[command.index("-f") + 1]).read_text()
                candidate = re.search(r"PASSWORD = '([0-9a-f]+)'", statement).group(1)
                state["alter_count"] += 1
                fault = state.pop("fault", None)
                if fault != "reject":
                    state["password"] = candidate
                save()
                if fault:
                    print("server diagnostic marker", file=sys.stderr)
                    return 1
        else:
            raise RuntimeError("Unsupported fake Docker command")
    else:
        raise RuntimeError("Unsupported fake Docker operation")
    return 0


class FixtureTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.fixture = self.root / "fixture"
        (self.fixture / "auth").mkdir(parents=True)
        (self.fixture / "container").write_text("fixture-container")
        (self.fixture / "auth-mode").write_text("password")
        (self.fixture / "auth" / "username").write_text("fixture_admin")
        self.old_password = secrets.token_hex(32)
        (self.fixture / "auth" / "password").write_text(self.old_password)
        self.state_file = self.root / "state.json"
        self.write_state(engine="scylla", password=self.old_password, alter_count=0)
        remote = self.root / "container" / "tmp"
        remote.mkdir(parents=True)
        (remote / "cql-provider-cqlshrc").write_text("[authentication]\ncredentials=/tmp/cql-provider-credentials\n")
        (remote / "cql-provider-credentials").write_text("[PlainTextAuthProvider]\npassword=" + self.old_password + "\n")
        binaries = self.root / "bin"
        binaries.mkdir()
        docker = binaries / "docker"
        docker.write_text("#!/bin/sh\nexec python3 " + shlex.quote(str(Path(__file__).resolve())) + ' --fake-docker "$@"\n')
        docker.chmod(0o700)
        self.environment = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ["PATH"], CQL_FAKE_STATE=str(self.state_file), PYTHONDONTWRITEBYTECODE="1")

    def state(self):
        return json.loads(self.state_file.read_text())

    def write_state(self, **changes):
        state = self.state() if self.state_file.exists() else {}
        state.update(changes)
        self.state_file.write_text(json.dumps(state))

    def rotate(self):
        result = subprocess.run(["bash", str(FIXTURE), "rotate-password", "scylla", str(self.fixture)], env=self.environment, text=True, capture_output=True, timeout=20)
        output = result.stdout + result.stderr
        self.assertFalse(self.old_password in output, "Published credentials must not enter diagnostics")
        self.assertFalse(self.state()["password"] in output, "Server credentials must not enter diagnostics")
        self.assertNotIn("server diagnostic marker", output)
        return result

    def candidate(self):
        path = self.fixture / "auth" / ".password-next"
        self.assertTrue(path.exists(), "An ambiguous password change must retain its recovery credential")
        return path.read_text()


class PasswordRotationTests(FixtureTestCase):
    def test_successful_rotation_publishes_new_password(self):
        self.assertEqual(self.rotate().returncode, 0)
        self.assertTrue((self.fixture / "auth" / "password").read_text() == self.state()["password"])
        self.assertFalse((self.fixture / "auth" / ".password-next").exists())

    def test_lost_response_recovers_committed_candidate_without_rotating_again(self):
        self.write_state(fault="lost-response")
        self.assertNotEqual(self.rotate().returncode, 0)
        candidate = self.candidate()
        self.assertTrue((self.fixture / "auth" / "password").read_text() == self.old_password)
        self.assertEqual(self.rotate().returncode, 0)
        self.assertTrue((self.fixture / "auth" / "password").read_text() == candidate)
        self.assertEqual(self.state()["alter_count"], 1)
        self.assertFalse((self.fixture / "auth" / ".password-next").exists())

    def test_rejected_change_retries_retained_candidate_after_confirming_old_password(self):
        self.write_state(fault="reject")
        self.assertNotEqual(self.rotate().returncode, 0)
        rejected = self.candidate()
        self.assertEqual(self.rotate().returncode, 0)
        self.assertTrue((self.fixture / "auth" / "password").read_text() == self.state()["password"])
        self.assertTrue(self.state()["password"] == rejected)
        self.assertEqual(self.state()["alter_count"], 2)

    def test_unavailable_recovery_retains_both_credentials(self):
        self.write_state(fault="lost-response")
        self.assertNotEqual(self.rotate().returncode, 0)
        candidate = self.candidate()
        self.write_state(unavailable=True)
        self.assertNotEqual(self.rotate().returncode, 0)
        self.assertTrue(self.candidate() == candidate)
        self.assertTrue((self.fixture / "auth" / "password").read_text() == self.old_password)
        self.assertEqual(self.state()["alter_count"], 1)

    def test_probe_install_failure_preserves_candidate_and_published_password(self):
        self.write_state(fault="reject")
        self.assertNotEqual(self.rotate().returncode, 0)
        candidate = self.candidate()
        remote = self.root / "container" / "tmp"
        (remote / "cql-provider-pending-cqlshrc").write_text("[authentication]\ncredentials=/tmp/cql-provider-pending-credentials\n")
        (remote / "cql-provider-pending-credentials").write_bytes((remote / "cql-provider-credentials").read_bytes())
        self.write_state(fail_pending_copy=True)
        self.assertNotEqual(self.rotate().returncode, 0)
        self.assertTrue(self.candidate() == candidate)
        self.assertTrue((self.fixture / "auth" / "password").read_text() == self.old_password)
        self.assertEqual(self.state()["alter_count"], 1)


class FixtureRestartTests(FixtureTestCase):
    def setUp(self):
        super().setUp()
        self.command("stop", "scylla")
        shutil.rmtree(self.fixture)

    def command(self, action, engine, mode=None):
        args = ["bash", str(FIXTURE), action, engine, str(self.fixture)]
        if mode:
            args.append(mode)
        return subprocess.run(args, env=self.environment, text=True, capture_output=True, timeout=20)

    def start(self, engine, mode):
        self.assertEqual(self.command("start", engine, mode).returncode, 0, "Fixture startup must succeed")

    def stop(self, engine):
        self.assertEqual(self.command("stop", engine).returncode, 0, "Fixture cleanup must succeed")

    def test_stopped_directory_supports_same_engine_restart_with_fresh_base(self):
        for engine in ("cassandra", "scylla"):
            for mode in ("certificate", "password", "password-mtls"):
                with self.subTest(engine=engine, mode=mode):
                    if self.fixture.exists():
                        shutil.rmtree(self.fixture)
                    self.start(engine, mode)
                    self.stop(engine)
                    (self.fixture / "keep.txt").write_text("unrelated fixture note")
                    (self.fixture / "base.yaml").write_text("stale_configuration: true\n")
                    self.start(engine, mode)
                    self.assertIn("fixture_generation: " + str(self.state()["generation"]), (self.fixture / "base.yaml").read_text())
                    self.assertNotIn("stale_configuration", (self.fixture / "database.yaml").read_text())
                    self.assertEqual((self.fixture / "keep.txt").read_text(), "unrelated fixture note")
                    self.stop(engine)

    def test_authentication_mode_changes_remove_stale_credentials(self):
        for engine in ("cassandra", "scylla"):
            with self.subTest(engine=engine):
                if self.fixture.exists():
                    shutil.rmtree(self.fixture)
                self.start(engine, "password")
                self.stop(engine)
                (self.fixture / "auth" / ".password-next").write_text(secrets.token_hex(32))
                (self.fixture / "cqlshrc.pending.credentials").write_bytes((self.fixture / "cqlshrc.credentials").read_bytes())
                self.start(engine, "certificate")
                for relative in ("auth/password", "auth/username", "auth/.password-next", "cqlshrc.credentials", "cqlshrc.pending.credentials"):
                    self.assertFalse((self.fixture / relative).exists(), "Certificate mode must not retain password credentials")
                self.stop(engine)
                self.start(engine, "password")
                self.assertTrue((self.fixture / "auth" / "password").is_file())
                self.stop(engine)

    def test_stopped_directory_rejects_different_engine_before_creating_resources(self):
        self.start("scylla", "certificate")
        self.stop("scylla")
        generation = self.state()["generation"]
        self.assertNotEqual(self.command("start", "cassandra", "password").returncode, 0)
        self.assertEqual(self.state()["generation"], generation)
        self.assertEqual((self.fixture / "auth-mode").read_text().strip(), "certificate")
        self.assertTrue((self.fixture / "engine").is_file(), "Fixture directory must record engine ownership")

    def test_leftover_network_handle_blocks_restart_before_credentials_change(self):
        self.start("scylla", "certificate")
        self.stop("scylla")
        (self.fixture / "network").write_text("fixture-network")
        self.assertNotEqual(self.command("start", "scylla", "password").returncode, 0)
        self.assertEqual((self.fixture / "auth-mode").read_text().strip(), "certificate")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--fake-docker":
        raise SystemExit(fake_docker())
    unittest.main()
