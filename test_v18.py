import importlib.util, os, unittest
from unittest import mock
spec = importlib.util.spec_from_file_location("diag", os.path.join(os.path.dirname(os.path.abspath(__file__)), "diagnostic.py"))
diag = importlib.util.module_from_spec(spec); spec.loader.exec_module(diag)

class TestMemoryFix(unittest.TestCase):
    def test_critical_protected(self):
        self.assertTrue(diag._is_critical_proc("csrss.exe"))
        self.assertFalse(diag._is_critical_proc("chrome.exe"))

    def test_hogs_exclude_idle(self):
        class P:
            def __init__(s, pid, name, rss):
                s.info = {"pid": pid, "name": name, "memory_info": type("M", (), {"rss": rss})()}
        data = [P(0, "System Idle Process", 10**9), P(4, "System", 10**9),
                P(100, "chrome.exe", 800*2**20), P(200, "csrss.exe", 50*2**20)]
        with mock.patch.object(diag.psutil, "process_iter", return_value=data):
            h = diag.memory_hogs()
        self.assertEqual([x["name"] for x in h], ["chrome.exe", "csrss.exe"])
        self.assertTrue(h[1]["critical"])

    def test_close_blocks_critical(self):
        p = mock.Mock(); p.name.return_value = "lsass.exe"
        with mock.patch.object(diag.psutil, "Process", return_value=p):
            res = diag.close_processes([123])
        p.terminate.assert_not_called()
        self.assertIn("системный", res[0][2])

    def test_close_normal(self):
        p = mock.Mock(); p.name.return_value = "chrome.exe"
        with mock.patch.object(diag.psutil, "Process", return_value=p):
            res = diag.close_processes([123])
        p.terminate.assert_called_once()
        self.assertEqual(res[0][2], "закрыт")

    def test_fix_memory_trims_when_high(self):
        vm = type("V", (), {"percent": 99, "available": 100*2**20})()
        with mock.patch.object(diag, "run_ps", return_value="ALREADY"), \
             mock.patch.object(diag.psutil, "virtual_memory", return_value=vm), \
             mock.patch.object(diag, "trim_working_sets", return_value=(40, 900*2**20)) as t, \
             mock.patch.object(diag, "memory_hogs", return_value=[{"name": "chrome.exe", "ram_mb": 900}]):
            msg = diag.fix_memory()
        t.assert_called_once()
        self.assertIn("900 МБ", msg)

    def test_dry_run_blocks_trim_and_close(self):
        diag.set_dry_run(True)
        try:
            self.assertEqual(diag.trim_working_sets(), (0, 0))
            p = mock.Mock(); p.name.return_value = "chrome.exe"
            with mock.patch.object(diag.psutil, "Process", return_value=p):
                res = diag.close_processes([1])
            p.terminate.assert_not_called()
            self.assertIn("проба", res[0][2])
        finally:
            diag.set_dry_run(False)

class TestStability(unittest.TestCase):
    def test_autofix_plan(self):
        res = {"memory": ("error", ""), "disk": ("ok", ""), "events": ("error", ""), "cpu": ("warn", "")}
        plan = diag.plan_autofix(res)
        keys = [k for k, _t, _f in plan]
        self.assertIn("memory", keys); self.assertIn("events", keys)
        self.assertNotIn("disk", keys); self.assertNotIn("cpu", keys)  # у cpu нет исправления

    def test_fix_stability_dry(self):
        diag.set_dry_run(True)
        try:
            with mock.patch.object(diag, "run_ps", return_value="ALREADY"), \
                 mock.patch.object(diag, "events_breakdown", return_value=[("Foo/1", 5)]), \
                 mock.patch.object(diag, "run_native") as m:
                msg = diag.fix_stability()
            m.assert_not_called()
            self.assertIn("проба", msg)
        finally:
            diag.set_dry_run(False)

if __name__ == "__main__":
    unittest.main(verbosity=2)