# -*- coding: utf-8 -*-
"""Офлайн-тесты CHECK_WIN v1.1.0 (Windows не нужен: все системные вызовы замокированы).
Запуск: python -m unittest test_diagnostic -v"""
import importlib.util
import io
import os
import tempfile
import time
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

spec = importlib.util.spec_from_file_location("diag", os.path.join(os.path.dirname(os.path.abspath(__file__)), "diagnostic.py"))
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)


class TestFixesOfOldBugs(unittest.TestCase):
    def test_wu_stopped_manual_is_ok(self):
        with mock.patch.object(diag, "ps_json", return_value={"Status": "Stopped", "StartType": "Manual"}):
            status, text = diag.check_windows_update()
        self.assertEqual(status, "ok")

    def test_wu_disabled_is_error(self):
        with mock.patch.object(diag, "ps_json", return_value={"Status": "Stopped", "StartType": "Disabled"}):
            status, _ = diag.check_windows_update()
        self.assertEqual(status, "error")

    def test_sysfiles_locale_independent(self):
        for out, want in [("Healthy\n", "ok"), ("Repairable\n", "error"),
                          ("NonRepairable\n", "error"), ("ERR: нет модуля\n", "unknown")]:
            with mock.patch.object(diag, "run_ps", return_value=out):
                status, _ = diag.check_system_files()
            self.assertEqual(status, want, out)

    def test_run_ps_forces_utf8(self):
        fake = types.SimpleNamespace(stdout="ok", stderr="", returncode=0)
        with mock.patch.object(diag.subprocess, "run", return_value=fake) as m:
            diag.run_ps("Get-Date")
        cmd = m.call_args[0][0]
        self.assertIn("OutputEncoding", cmd[-1])
        self.assertEqual(m.call_args[1]["encoding"], "utf-8")

    def test_ps_json_parses_with_noise(self):
        with mock.patch.object(diag, "run_ps", return_value='warn\n{"A":1}\ntrailing'):
            self.assertEqual(diag.ps_json("x"), {"A": 1})

    def test_temp_candidates_include_windows_temp(self):
        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\Windows", "TEMP": "", "TMP": ""}):
            cands = diag.temp_dir_candidates()
        self.assertIn(os.path.join(r"C:\Windows", "Temp"), cands)
        self.assertNotIn("C:WindowsTemp", cands)


class TestTempCleanupSafety(unittest.TestCase):
    def test_cleanup_skips_symlinks_and_new_files(self):
        with tempfile.TemporaryDirectory() as base:
            tmp = os.path.join(base, "temp"); os.makedirs(tmp)
            outside = os.path.join(base, "outside"); os.makedirs(outside)
            old = time.time() - 3 * 86400
            def mk(p, age_old=True):
                with open(p, "w") as fh:
                    fh.write("x" * 100)
                if age_old: os.utime(p, (old, old))
            mk(os.path.join(tmp, "old.bin"))
            mk(os.path.join(tmp, "new.bin"), age_old=False)
            mk(os.path.join(outside, "victim.bin"))
            os.symlink(outside, os.path.join(tmp, "link"), target_is_directory=True)
            with mock.patch.object(diag, "temp_dir_candidates", return_value=[tmp]):
                removed, freed, errors = diag.clean_temp_files(1)
            self.assertEqual(removed, 1)
            self.assertFalse(os.path.exists(os.path.join(tmp, "old.bin")))
            self.assertTrue(os.path.exists(os.path.join(tmp, "new.bin")))
            self.assertTrue(os.path.exists(os.path.join(outside, "victim.bin")))


class TestEventClassification(unittest.TestCase):
    EV = [
        {"T": "2026-11-29 10:00:00", "P": "Microsoft-Windows-Kernel-Power", "I": 41, "L": 1, "M": "unexpected shutdown"},
        {"T": "2026-11-29 11:00:00", "P": "storahci", "I": 129, "L": 3, "M": "Reset to device"},
        {"T": "2026-11-29 11:05:00", "P": "disk", "I": 153, "L": 3, "M": "IO retried"},
        {"T": "2026-11-29 12:00:00", "P": "Display", "I": 4101, "L": 3, "M": "driver recovered"},
        {"T": "2026-11-29 12:30:00", "P": "Microsoft-Windows-WHEA-Logger", "I": 17, "L": 2, "M": "corrected hw error"},
        {"T": "2026-11-29 13:00:00", "P": "Application Hang", "I": 1002, "L": 2, "M": "hang"},
        {"T": "2026-11-29 13:01:00", "P": "Application Hang", "I": 1002, "L": 2, "M": "hang"},
        {"T": "2026-11-29 13:02:00", "P": "Application Hang", "I": 1002, "L": 2, "M": "hang"},
        {"T": "2026-11-29 14:00:00", "P": "Microsoft-Windows-DistributedCOM", "I": 10016, "L": 2, "M": "noise"},
    ]

    def test_freeze_markers_detected(self):
        status, text, cats, other = diag.classify_events(self.EV)
        self.assertEqual(status, "error")
        self.assertEqual(cats["power"]["count"], 1)
        self.assertEqual(cats["storage"]["count"], 2)
        self.assertEqual(cats["gpu"]["count"], 1)
        self.assertEqual(cats["whea"]["count"], 1)
        self.assertEqual(cats["hangs"]["count"], 3)
        self.assertEqual(sum(v for _, v in other), 0)  # DCOM-шум отфильтрован

    def test_clean_log_is_ok(self):
        status, *_ = diag.classify_events([])
        self.assertEqual(status, "ok")

    def test_event_log_empty_is_ok(self):
        with mock.patch.object(diag, "ps_json", return_value=[]):
            status, text = diag.check_event_log()
        self.assertEqual(status, "ok")

    def test_event_log_unreadable_is_unknown(self):
        with mock.patch.object(diag, "ps_json", return_value=None):
            status, _ = diag.check_event_log()
        self.assertEqual(status, "unknown")

    def test_classify_ignores_non_dict(self):
        status, *_ = diag.classify_events([None, "junk", 42])
        self.assertEqual(status, "ok")

    def test_hangs_only_warn(self):
        ev = [e for e in self.EV if e["P"] == "Application Hang"]
        status, *_ = diag.classify_events(ev)
        self.assertEqual(status, "warn")


class TestDiskLatency(unittest.TestCase):
    @staticmethod
    def snap(n, base, transfers, ts, queue=0):
        return {"AvgDisksecPerTransfer": n, "AvgDisksecPerTransfer_Base": base,
                "DiskTransfersPersec": transfers, "Timestamp_Sys100NS": ts,
                "CurrentDiskQueueLength": queue}

    def test_60ms(self):
        a = self.snap(0, 0, 0, 0)
        b = self.snap(int(0.06 * 300 * 1e7), 300, 300, int(3 * 1e7), queue=4)
        lat, iops, q = diag.compute_disk_latency(a, b)
        self.assertAlmostEqual(lat, 0.06, places=6)
        self.assertAlmostEqual(iops, 100, places=3)
        self.assertEqual(q, 4)

    def test_idle(self):
        a = self.snap(5, 5, 5, 0)
        b = self.snap(5, 5, 5, int(3 * 1e7))
        self.assertIsNone(diag.compute_disk_latency(a, b))

    def test_status_thresholds(self):
        def mk(lat):
            a = self.snap(0, 0, 0, 0)
            b = self.snap(int(lat * 100 * 1e7), 100, 100, int(3 * 1e7))
            return {"A": a, "B": b}
        for lat, want in [(0.005, "ok"), (0.08, "warn"), (0.35, "error")]:
            with mock.patch.object(diag, "ps_json", return_value=mk(lat)):
                status, text = diag.check_disk_latency()
            self.assertEqual(status, want, f"{lat}: {text}")


class TestDiskHealth(unittest.TestCase):
    def test_predict_failure_is_error(self):
        data = {"Disks": [{"Name": "SSD", "Health": "Healthy"}], "PredictFail": ["SCSI\\..."]}
        with mock.patch.object(diag, "ps_json", return_value=data):
            status, text = diag.check_disk_health()
        self.assertEqual(status, "error")
        self.assertIn("резервную копию", text)

    def test_hot_disk_warns(self):
        data = {"Disks": [{"Name": "NVMe", "Health": "Healthy", "Temp": 75}], "PredictFail": []}
        with mock.patch.object(diag, "ps_json", return_value=data):
            status, text = diag.check_disk_health()
        self.assertEqual(status, "warn")
        self.assertIn("75", text)

    def test_single_disk_dict_wrapped(self):
        data = {"Disks": {"Name": "HDD", "Health": "Healthy"}, "PredictFail": None}
        with mock.patch.object(diag, "ps_json", return_value=data):
            status, _ = diag.check_disk_health()
        self.assertEqual(status, "ok")


class TestMemory(unittest.TestCase):
    def _vm(self, percent, available_gb):
        return types.SimpleNamespace(percent=percent, available=int(available_gb * 2**30))

    def test_high_ram_error(self):
        info = {"AutoManaged": True, "TotalVirtKB": 40e6, "FreeVirtKB": 20e6, "PageFiles": []}
        with mock.patch.object(diag.psutil, "virtual_memory", return_value=self._vm(96, 0.5)), \
             mock.patch.object(diag, "ps_json", return_value=info):
            status, text = diag.check_memory()
        self.assertEqual(status, "error")

    def test_no_pagefile_error(self):
        info = {"AutoManaged": False, "TotalVirtKB": 16e6, "FreeVirtKB": 8e6, "PageFiles": []}
        with mock.patch.object(diag.psutil, "virtual_memory", return_value=self._vm(50, 8)), \
             mock.patch.object(diag, "ps_json", return_value=info):
            status, text = diag.check_memory()
        self.assertEqual(status, "error")
        self.assertIn("ОТКЛЮЧЁН", text)

    def test_normal_ok(self):
        info = {"AutoManaged": True, "TotalVirtKB": 40e6, "FreeVirtKB": 25e6, "PageFiles": [{"Name": "c:\\pagefile.sys"}]}
        with mock.patch.object(diag.psutil, "virtual_memory", return_value=self._vm(60, 6)), \
             mock.patch.object(diag, "ps_json", return_value=info):
            status, text = diag.check_memory()
        self.assertEqual(status, "ok")


class TestPowerAndFixes(unittest.TestCase):
    def test_fast_startup_warn(self):
        info = {"FastStartup": 1, "RebootPending": False, "Thermal": []}
        with mock.patch.object(diag, "ps_json", return_value=info), \
             mock.patch.object(diag, "run_native", return_value=("GUID: 381b4222-f694-41f0-9685-ff5bb260df2e", 0)), \
             mock.patch.object(diag.psutil, "boot_time", return_value=time.time() - 86400):
            status, text = diag.check_power()
        self.assertEqual(status, "warn")
        self.assertIn("быстрый запуск", text)

    def test_fix_power(self):
        with mock.patch.object(diag, "run_ps", return_value="DISABLED\n"):
            self.assertIn("отключён", diag.fix_power())
        with mock.patch.object(diag, "run_ps", return_value="ALREADY\n"):
            self.assertIn("уже", diag.fix_power())

    def test_fix_memory(self):
        with mock.patch.object(diag, "run_ps", return_value="ENABLED\n"):
            self.assertIn("включено", diag.fix_memory())

    def test_wu_fix_skips_when_not_disabled(self):
        with mock.patch.object(diag, "ps_json", return_value={"StartType": "Manual"}), \
             mock.patch.object(diag, "run_ps") as m:
            msg = diag.fix_windows_update()
        m.assert_not_called()
        self.assertIn("не требуется", msg)


class TestStallMonitor(unittest.TestCase):
    def test_detects_stall_and_writes_csv(self):
        clock = [0.0]
        calls = [0]
        logs = []
        mon = None
        def fake_sleep(dt):
            calls[0] += 1
            extra = 1.2 if calls[0] == 3 else 0.0
            clock[0] += dt + extra
            if calls[0] >= 6:
                mon._stop.set()
        with tempfile.TemporaryDirectory() as d:
            csv_path = os.path.join(d, "stalls.csv")
            mon = diag.StallMonitor(threshold=0.5, log=logs.append, csv_path=csv_path,
                                    sleep=fake_sleep, clock=lambda: clock[0],
                                    snapshot=lambda: {"cpu": 99, "ram": 80, "top": "chrome 90%"})
            mon._run()
            self.assertEqual(mon.stats["stalls"], 1)
            self.assertAlmostEqual(mon.stats["max"], 1.2, places=6)
            with open(csv_path, encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("stall_s", content)
            self.assertIn("1.20", content)
            self.assertIn("chrome 90%", content)
        self.assertTrue(any("ПОДВИСАНИЕ" in m for m in logs))


class TestCli(unittest.TestCase):
    def test_exit_code_equals_problems(self):
        fake_checks = [
            ("a", "A", lambda: ("ok", "fine"), None),
            ("b", "B", lambda: ("warn", "meh"), None),
            ("c", "C", lambda: ("error", "bad"), None),
            ("d", "D", lambda: ("unknown", "?"), None),
        ]
        buf = io.StringIO()
        with mock.patch.object(diag, "CHECKS", fake_checks), redirect_stdout(buf):
            problems = diag.run_cli()
        self.assertEqual(problems, 2)
        out = buf.getvalue()
        self.assertIn("ОШИБКА", out)
        self.assertIn("Итого проблем: 2", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)