import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib.ppp_runtime import (
    RuntimeErrorSafe,
    connect,
    disconnect,
    cleanup_stale_instance,
    inspect_instance,
)


def make_proc(root: Path, pid: int, executable: Path, *, start_ticks: int = 999):
    proc = root / str(pid)
    proc.mkdir(parents=True, exist_ok=True)
    # Linux /proc/PID/stat: fields after the final ')' begin with field 3.
    fields = ["S"] + ["0"] * 18 + [str(start_ticks)]
    (proc / "stat").write_text(f"{pid} (pppd) " + " ".join(fields), encoding="ascii")
    (proc / "cmdline").write_bytes(
        (str(executable) + "\0nodetach\0call\0router-control\0").encode()
    )
    (proc / "exe").symlink_to(executable)
    return proc


class FakeProcess:
    def __init__(self, pid=4321):
        self.pid = pid
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


class PPPRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self.pppd = self.root / "pppd"
        self.pppd.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        self.pppd.chmod(0o755)
        self.process = FakeProcess()
        self.plan = self.root / "ip-plan.json"
        self.plan.write_text("{}", encoding="ascii")

    def tearDown(self):
        self.temp.cleanup()

    def fake_popen(self, argv, **kwargs):
        self.assertEqual(argv[1:], ["nodetach", "call", "router-control"])
        make_proc(self.proc, self.process.pid, self.pppd.resolve())
        return self.process

    @staticmethod
    def passing_preflight(_plan):
        class Check:
            status = "PASS"
            label = "test"
            detail = "ok"
        return [Check()]

    def test_status_without_state(self):
        self.assertIn("není spuštěno", inspect_instance(
            state_dir=self.state, proc_root=self.proc, require_root=False
        ))

    def test_connect_records_only_managed_process_identity(self):
        with patch("lib.ppp_runtime.time.sleep", return_value=None):
            message = connect(
                self.plan,
                state_dir=self.state,
                proc_root=self.proc,
                pppd_path=self.pppd,
                preflight=self.passing_preflight,
                popen=self.fake_popen,
                require_root=False,
            )
        self.assertIn("PID 4321", message)
        state_text = (self.state / "instance.json").read_text(encoding="utf-8")
        self.assertNotIn("secret", state_text)
        self.assertEqual((self.state / "instance.json").stat().st_mode & 0o777, 0o600)
        status = inspect_instance(
            state_dir=self.state, proc_root=self.proc, require_root=False
        )
        self.assertIn("běží", status)
        self.assertIn("pppd zatím v novém logu", status)

    def test_connect_refuses_duplicate_managed_instance(self):
        self.test_connect_records_only_managed_process_identity()
        with self.assertRaises(RuntimeErrorSafe):
            connect(
                self.plan, state_dir=self.state, proc_root=self.proc,
                pppd_path=self.pppd, preflight=self.passing_preflight,
                popen=self.fake_popen, require_root=False,
            )

    def test_connect_refuses_failed_preflight(self):
        class Failed:
            status = "FAIL"
            label = "PPP peer"
            detail = "not ready"
        with self.assertRaisesRegex(RuntimeErrorSafe, "not ready"):
            connect(
                self.plan, state_dir=self.state, proc_root=self.proc,
                pppd_path=self.pppd, preflight=lambda _plan: [Failed()],
                popen=self.fake_popen, require_root=False,
            )
        self.assertFalse((self.state / "instance.json").exists())

    def test_connect_refuses_preflight_warning(self):
        class Warning:
            status = "WARN"
            label = "Link"
            detail = "carrier unavailable"
        with self.assertRaisesRegex(RuntimeErrorSafe, "upozornění"):
            connect(
                self.plan, state_dir=self.state, proc_root=self.proc,
                pppd_path=self.pppd, preflight=lambda _plan: [Warning()],
                popen=self.fake_popen, require_root=False,
            )
        self.assertFalse((self.state / "instance.json").exists())

    def test_disconnect_signals_only_verified_instance_and_removes_state(self):
        self.test_connect_records_only_managed_process_identity()
        def fake_pidfd_signal(_fd, _sig, _info, _flags):
            import shutil
            shutil.rmtree(self.proc / "4321")
        with patch("lib.ppp_runtime.time.sleep", return_value=None):
            message = disconnect(
                state_dir=self.state, proc_root=self.proc, require_root=False,
                pidfd_open=lambda _pid, _flags: os.open(self.pppd, os.O_RDONLY),
                pidfd_signal=fake_pidfd_signal, wait_seconds=0.1,
            )
        self.assertIn("byla odpojena", message)
        self.assertFalse((self.state / "instance.json").exists())

    def test_disconnect_refuses_pid_reuse_or_changed_command(self):
        self.test_connect_records_only_managed_process_identity()
        (self.proc / "4321" / "cmdline").write_bytes(b"/usr/sbin/other\0")
        with self.assertRaises(RuntimeErrorSafe):
            disconnect(
                state_dir=self.state, proc_root=self.proc, require_root=False,
                pidfd_open=lambda _pid, _flags: os.open(self.pppd, os.O_RDONLY),
                pidfd_signal=lambda *_args: self.fail("must not signal foreign process"),
            )
        self.assertTrue((self.state / "instance.json").exists())

    def test_cli_requires_confirmation_for_network_changes(self):
        import subprocess
        import sys
        script = Path(__file__).resolve().parents[1] / "lib" / "ppp_runtime.py"
        result = subprocess.run(
            [sys.executable, str(script), "disconnect"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--confirm", result.stderr)

    def test_proc_stat_starttime_parser(self):
        make_proc(self.proc, 4321, self.pppd.resolve(), start_ticks=123456)
        from lib.ppp_runtime import _proc_identity
        ticks, argv, exe = _proc_identity(4321, self.proc)
        self.assertEqual(ticks, 123456)
        self.assertIn("router-control", argv)
        self.assertEqual(exe, str(self.pppd.resolve()))


    def test_connect_restricts_permissions_of_existing_regular_log(self):
        self.state.mkdir(mode=0o700)
        log_path = self.state / "pppd.log"
        log_path.write_text("previous log\\n", encoding="ascii")
        log_path.chmod(0o644)
        with patch("lib.ppp_runtime.time.sleep", return_value=None):
            connect(
                self.plan, state_dir=self.state, proc_root=self.proc,
                pppd_path=self.pppd, preflight=self.passing_preflight,
                popen=self.fake_popen, require_root=False,
            )
        self.assertEqual(log_path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(log_path.read_text(encoding="ascii").startswith("previous log"))

    def test_connect_refuses_symlink_log(self):
        self.state.mkdir(mode=0o700)
        target = self.root / "outside.log"
        target.write_text("do not touch\\n", encoding="ascii")
        (self.state / "pppd.log").symlink_to(target)
        with self.assertRaisesRegex(RuntimeErrorSafe, "symlink"):
            connect(
                self.plan, state_dir=self.state, proc_root=self.proc,
                pppd_path=self.pppd, preflight=self.passing_preflight,
                popen=self.fake_popen, require_root=False,
            )
        self.assertEqual(target.read_text(encoding="ascii"), "do not touch\\n")
        self.assertFalse((self.state / "instance.json").exists())

    def test_connect_refuses_non_regular_log(self):
        self.state.mkdir(mode=0o700)
        log_path = self.state / "pppd.log"
        os.mkfifo(log_path)
        reader_fd = os.open(log_path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            with self.assertRaisesRegex(RuntimeErrorSafe, "běžný soubor"):
                connect(
                    self.plan, state_dir=self.state, proc_root=self.proc,
                    pppd_path=self.pppd, preflight=self.passing_preflight,
                    popen=self.fake_popen, require_root=False,
                )
        finally:
            os.close(reader_fd)
        self.assertFalse((self.state / "instance.json").exists())

    def test_cleanup_stale_evidence_only_when_pid_is_absent(self):
        self.test_connect_records_only_managed_process_identity()
        import shutil
        shutil.rmtree(self.proc / "4321")
        message = cleanup_stale_instance(
            state_dir=self.state, proc_root=self.proc,
            require_root=False, confirm=True,
        )
        self.assertIn("byla odstraněna", message)
        self.assertFalse((self.state / "instance.json").exists())

    def test_cleanup_refuses_pid_reuse(self):
        self.test_connect_records_only_managed_process_identity()
        (self.proc / "4321" / "cmdline").write_bytes(b"/usr/sbin/other\\0")
        with self.assertRaisesRegex(RuntimeErrorSafe, "PID je obsazen"):
            cleanup_stale_instance(
                state_dir=self.state, proc_root=self.proc,
                require_root=False, confirm=True,
            )
        self.assertTrue((self.state / "instance.json").exists())

    def test_cleanup_requires_confirmation(self):
        with self.assertRaisesRegex(RuntimeErrorSafe, "potvrzení"):
            cleanup_stale_instance(
                state_dir=self.state, proc_root=self.proc,
                require_root=False, confirm=False,
            )


    def test_status_reports_link_only_from_fresh_managed_log(self):
        self.test_connect_records_only_managed_process_identity()
        with (self.state / "pppd.log").open("a", encoding="utf-8") as handle:
            handle.write("Using interface ppp0\\nConnect: ppp0 <--> eth0\\nlocal IP address 203.0.113.10\\n")
        iface = self.root / "sys" / "class" / "net" / "ppp0"
        iface.mkdir(parents=True)
        (iface / "flags").write_text("0x1003", encoding="ascii")
        status = inspect_instance(state_dir=self.state, proc_root=self.proc,
            sysfs_root=self.root / "sys", require_root=False)
        self.assertIn("ppp0 je UP", status)
        self.assertIn("potvrzuje vyjednání", status)

    def test_status_does_not_claim_link_up_when_interface_is_down(self):
        self.test_connect_records_only_managed_process_identity()
        with (self.state / "pppd.log").open("a", encoding="utf-8") as handle:
            handle.write("Using interface ppp0\\nlocal IP address 203.0.113.10\\n")
        iface = self.root / "sys" / "class" / "net" / "ppp0"
        iface.mkdir(parents=True)
        (iface / "flags").write_text("0x1002", encoding="ascii")
        status = inspect_instance(state_dir=self.state, proc_root=self.proc,
            sysfs_root=self.root / "sys", require_root=False)
        self.assertIn("není ve stavu UP", status)

    def test_status_rejects_ambiguous_multiple_ppp_interfaces(self):
        self.test_connect_records_only_managed_process_identity()
        with (self.state / "pppd.log").open("a", encoding="utf-8") as handle:
            handle.write("Using interface ppp0\\nUsing interface ppp1\\n")
        status = inspect_instance(state_dir=self.state, proc_root=self.proc,
            sysfs_root=self.root / "sys", require_root=False)
        self.assertIn("více PPP rozhraní", status)


if __name__ == "__main__":
    unittest.main()
