# -*- coding: utf-8 -*-
"""Тесты нового блока v1.3.0 (вирусы/программы/реестр/hosts/задачи/точки восстановления)."""
import importlib.util, os, tempfile, time, types, unittest
from datetime import datetime
from unittest import mock

spec = importlib.util.spec_from_file_location("diag", os.path.join(os.path.dirname(os.path.abspath(__file__)), "diagnostic.py"))
diag = importlib.util.module_from_spec(spec); spec.loader.exec_module(diag)

CLEAN_VIRUS = {"SigAge": 0, "QuickAge": 1, "ExPaths": [], "ExProc": [], "ExExt": [],
               "Threats": [], "Detections": [], "AV": ["Microsoft Defender Antivirus"]}

class TestVirus(unittest.TestCase):
    def test_active_threat_error(self):
        d = dict(CLEAN_VIRUS, Threats=[{"ThreatName": "Trojan:Win32/X", "IsActive": True, "SeverityID": 5}])
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_virus()
        self.assertEqual(s, "error"); self.assertIn("АКТИВНЫЕ", t)

    def test_suspicious_exclusions_error(self):
        d = dict(CLEAN_VIRUS, ExPaths=["C:\\", "C:\\Users\\x\\AppData\\Local\\Temp"], ExExt=["exe"])
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_virus()
        self.assertEqual(s, "error"); self.assertIn("исключения", t)

    def test_legit_exclusion_ok(self):
        d = dict(CLEAN_VIRUS, ExPaths=["D:\\Builds\\project"])
        with mock.patch.object(diag, "ps_json", return_value=d):
            self.assertEqual(diag.check_virus()[0], "ok")

    def test_old_signatures_error(self):
        with mock.patch.object(diag, "ps_json", return_value=dict(CLEAN_VIRUS, SigAge=9)):
            self.assertEqual(diag.check_virus()[0], "error")

    def test_stale_signatures_warn(self):
        with mock.patch.object(diag, "ps_json", return_value=dict(CLEAN_VIRUS, SigAge=4)):
            self.assertEqual(diag.check_virus()[0], "warn")

    def test_no_quick_scan_warn(self):
        with mock.patch.object(diag, "ps_json", return_value=dict(CLEAN_VIRUS, QuickAge=30)):
            self.assertEqual(diag.check_virus()[0], "warn")

    def test_third_party_av_ok(self):
        d = {"SigAge": None, "QuickAge": None, "ExPaths": [], "ExProc": [], "ExExt": [],
             "Threats": [], "Detections": [], "AV": ["Kaspersky Internet Security"]}
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_virus()
        self.assertEqual(s, "ok"); self.assertIn("Kaspersky", t)

    def test_two_av_warn(self):
        d = dict(CLEAN_VIRUS, AV=["Microsoft Defender Antivirus", "Avast Free"])
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_virus()
        self.assertEqual(s, "warn"); self.assertIn("конфликты", t)

    def test_clean_ok(self):
        with mock.patch.object(diag, "ps_json", return_value=CLEAN_VIRUS):
            s, t = diag.check_virus()
        self.assertEqual(s, "ok"); self.assertIn("угроз нет", t)

    def test_fix_virus_flow(self):
        got = []
        pref = {"ExPaths": ["C:\\", "D:\\Builds"], "ExExt": ["exe", "log"]}
        fake_proc = types.SimpleNamespace(poll=lambda: 0, kill=lambda: None)
        with mock.patch.object(diag, "ps_json", side_effect=[pref, []]), \
             mock.patch.object(diag, "run_ps", return_value="") as mps, \
             mock.patch.object(diag.subprocess, "Popen", return_value=fake_proc):
            msg = diag.fix_virus(progress=lambda p, n="": got.append(p))
        self.assertIn("Снято подозрительных исключений: 2", msg)
        self.assertIn("активных угроз нет", msg)
        self.assertEqual(got[-1], 100)
        calls = [c[0][0] for c in mps.call_args_list]
        self.assertIn("Remove-MpPreference -ExclusionPath 'C:\\' -EA SilentlyContinue", calls)
        self.assertIn("Remove-MpPreference -ExclusionExtension 'exe' -EA SilentlyContinue", calls)
        self.assertIn("Update-MpSignature -EA SilentlyContinue", calls)
        self.assertFalse(any("D:\\Builds" in c for c in calls))

    def test_fix_virus_reports_threats(self):
        fake_proc = types.SimpleNamespace(poll=lambda: 0, kill=lambda: None)
        with mock.patch.object(diag, "ps_json", side_effect=[{"ExPaths": [], "ExExt": []}, ["Trojan:Win32/Y"]]), \
             mock.patch.object(diag, "run_ps", return_value=""), \
             mock.patch.object(diag.subprocess, "Popen", return_value=fake_proc):
            msg = diag.fix_virus()
        self.assertIn("ОБНАРУЖЕНЫ", msg); self.assertIn("Trojan:Win32/Y", msg)

    def test_fix_virus_cancel(self):
        import threading
        ev = threading.Event(); ev.set()
        fake_proc = types.SimpleNamespace(poll=lambda: None, kill=lambda: None)
        with mock.patch.object(diag, "ps_json", return_value={"ExPaths": [], "ExExt": []}), \
             mock.patch.object(diag, "run_ps", return_value=""), \
             mock.patch.object(diag.subprocess, "Popen", return_value=fake_proc):
            msg = diag.fix_virus(cancel=ev)
        self.assertIn("отменено", msg)

APPS = [
    {"DisplayName": "Google Chrome", "DisplayVersion": "120", "Publisher": "Google LLC", "InstallDate": "20240101", "UninstallString": "x"},
    {"DisplayName": "Google Chrome", "DisplayVersion": "120", "Publisher": "Google LLC", "InstallDate": "20240101", "UninstallString": "x"},
    {"DisplayName": "Hidden Component", "SystemComponent": 1, "Publisher": "MS", "UninstallString": "x"},
    {"DisplayName": "Conduit Toolbar", "Publisher": "", "UninstallString": "x"},
    {"DisplayName": "SomeApp", "DisplayVersion": "1", "Publisher": "", "UninstallString": "x",
     "InstallDate": datetime.fromtimestamp(time.time() - 2 * 86400).strftime("%Y%m%d")},
]

class TestInstalled(unittest.TestCase):
    def test_dedup_and_systemcomponent(self):
        with mock.patch.object(diag, "ps_json", return_value=APPS):
            s, t = diag.check_installed()
        self.assertIn("3 программ", t)
        self.assertEqual(s, "warn")

    def test_pup_flagged(self):
        with mock.patch.object(diag, "ps_json", return_value=APPS):
            self.assertIn("PUP: 1", diag.check_installed()[1])

    def test_recent_counted(self):
        with mock.patch.object(diag, "ps_json", return_value=APPS):
            s, t = diag.check_installed()
        self.assertIn("новых за 7 дн.: 1", t)
        self.assertIn("подозревайте новые", t)

    def test_clean_ok(self):
        apps = [{"DisplayName": "7-Zip", "Publisher": "Igor Pavlov", "UninstallString": "x"}]
        with mock.patch.object(diag, "ps_json", return_value=apps):
            self.assertEqual(diag.check_installed()[0], "ok")

REG_CLEAN = {"Shell": "explorer.exe",
             "Userinit": os.environ.get("SystemRoot", r"C:\Windows") + r"\system32\userinit.exe,",
             "IFEO": [], "Policies": [], "AppInit": "", "Run": []}

class TestRegistry(unittest.TestCase):
    def test_clean_ok(self):
        with mock.patch.object(diag, "ps_json", return_value=REG_CLEAN):
            self.assertEqual(diag.check_registry()[0], "ok")

    def test_shell_hijack_error(self):
        with mock.patch.object(diag, "ps_json", return_value=dict(REG_CLEAN, Shell="C:\\evil.exe")):
            s, t = diag.check_registry()
        self.assertEqual(s, "error"); self.assertIn("Shell", t)

    def test_userinit_hijack_error(self):
        with mock.patch.object(diag, "ps_json", return_value=dict(REG_CLEAN, Userinit="C:\\evil.exe,")):
            self.assertEqual(diag.check_registry()[0], "error")

    def test_ifeo_taskmgr_error(self):
        d = dict(REG_CLEAN, IFEO=[{"Exe": "taskmgr.exe", "Dbg": "C:\\evil.exe"}])
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_registry()
        self.assertEqual(s, "error"); self.assertIn("IFEO", t)

    def test_ifeo_other_warn(self):
        d = dict(REG_CLEAN, IFEO=[{"Exe": "someapp.exe", "Dbg": "debugger.exe"}])
        with mock.patch.object(diag, "ps_json", return_value=d):
            self.assertEqual(diag.check_registry()[0], "warn")

    def test_policies_error_and_fix(self):
        d = dict(REG_CLEAN, Policies=[{"Key": "HKCU", "Name": "DisableTaskMgr"}])
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_registry()
        self.assertEqual(s, "error"); self.assertIn("DisableTaskMgr", t)
        with mock.patch.object(diag, "ps_json", return_value=["policy:DisableTaskMgr", "shell"]):
            msg = diag.fix_registry()
        self.assertIn("снята блокировка DisableTaskMgr", msg)
        self.assertIn("explorer.exe", msg)

    def test_suspicious_run_error(self):
        d = dict(REG_CLEAN, Run=[{"Name": "upd", "Cmd": "powershell -encodedcommand SQBFAFgA"}])
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_registry()
        self.assertEqual(s, "error"); self.assertIn("подозрительная автозагрузка", t)

    def test_temp_run_error(self):
        d = dict(REG_CLEAN, Run=[{"Name": "x", "Cmd": '"C:\\Users\\u\\AppData\\Local\\Temp\\abc.exe"'}])
        with mock.patch.object(diag, "ps_json", return_value=d):
            self.assertEqual(diag.check_registry()[0], "error")

    def test_orphan_run_warn(self):
        d = dict(REG_CLEAN, Run=[{"Name": "old", "Cmd": '"C:\\Missing\\app.exe"'}])
        with mock.patch.object(diag, "ps_json", return_value=d), \
             mock.patch.object(diag.os.path, "exists", return_value=False):
            s, t = diag.check_registry()
        self.assertEqual(s, "warn"); self.assertIn("битые записи", t)

    def test_legit_appdata_run_ok(self):
        d = dict(REG_CLEAN, Run=[{"Name": "Discord", "Cmd": '"C:\\Users\\u\\AppData\\Local\\Discord\\Update.exe" --processStart Discord.exe'}])
        with mock.patch.object(diag, "ps_json", return_value=d), \
             mock.patch.object(diag.os.path, "exists", return_value=True):
            self.assertEqual(diag.check_registry()[0], "ok")

    def test_run_cmd_path(self):
        self.assertEqual(diag._run_cmd_path('"C:\\A B\\x.exe" /min'), "C:\\A B\\x.exe")
        self.assertEqual(diag._run_cmd_path("C:\\Tools\\x.exe -a"), "C:\\Tools\\x.exe")
        self.assertIsNone(diag._run_cmd_path("rundll32.exe shell32.dll,ControlRunDLL"))

class TestHosts(unittest.TestCase):
    def _write(self, content):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "hosts")
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        return p

    def test_security_block_error(self):
        p = self._write("0.0.0.0 windowsupdate.microsoft.com\n127.0.0.1 localhost\n")
        with mock.patch.object(diag, "_hosts_path", return_value=p):
            s, t = diag.check_hosts()
        self.assertEqual(s, "error"); self.assertIn("антивирусов", t)

    def test_redirect_error(self):
        p = self._write("185.1.2.3 google.com\n")
        with mock.patch.object(diag, "_hosts_path", return_value=p):
            s, t = diag.check_hosts()
        self.assertEqual(s, "error"); self.assertIn("перенаправляет", t)

    def test_local_block_of_popular_ok(self):
        p = self._write("0.0.0.0 ads.google.com\n")
        with mock.patch.object(diag, "_hosts_path", return_value=p):
            self.assertEqual(diag.check_hosts()[0], "ok")

    def test_big_hosts_warn(self):
        p = self._write("\n".join(f"0.0.0.0 ads{i}.example.com" for i in range(2500)))
        with mock.patch.object(diag, "_hosts_path", return_value=p):
            s, t = diag.check_hosts()
        self.assertEqual(s, "warn"); self.assertIn("раздут", t)

    def test_clean_ok(self):
        p = self._write("# comment\n127.0.0.1 localhost\n")
        with mock.patch.object(diag, "_hosts_path", return_value=p):
            self.assertEqual(diag.check_hosts()[0], "ok")

    def test_fix_backup_and_reset(self):
        p = self._write("0.0.0.0 windowsupdate.microsoft.com\n")
        with mock.patch.object(diag, "_hosts_path", return_value=p):
            msg = diag.fix_hosts()
        self.assertIn("сброшен", msg); self.assertIn(".bak", msg)
        with open(p, encoding="utf-8") as f:
            self.assertIn("127.0.0.1       localhost", f.read())
        baks = [x for x in os.listdir(os.path.dirname(p)) if x.endswith(".bak")]
        self.assertEqual(len(baks), 1)
        with open(os.path.join(os.path.dirname(p), baks[0]), encoding="utf-8") as f:
            self.assertIn("windowsupdate", f.read())

class TestTasks(unittest.TestCase):
    def test_suspicious_error(self):
        tasks = [{"Name": "Updater", "Path": "\\", "State": "Ready",
                  "Exe": "powershell", "Args": "-encodedcommand SQBFAFgA"}]
        with mock.patch.object(diag, "ps_json", return_value=tasks):
            s, t = diag.check_tasks()
        self.assertEqual(s, "error"); self.assertIn("Подозрительные", t)

    def test_clean_ok(self):
        tasks = [{"Name": "GoogleUpdate", "Path": "\\", "State": "Ready",
                  "Exe": "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe", "Args": "/c"}]
        with mock.patch.object(diag, "ps_json", return_value=tasks):
            self.assertEqual(diag.check_tasks()[0], "ok")

class TestRestore(unittest.TestCase):
    def test_disabled_warn(self):
        with mock.patch.object(diag, "ps_json", return_value={"Points": [], "Interval": 0}):
            s, t = diag.check_restore()
        self.assertEqual(s, "warn"); self.assertIn("ОТКЛЮЧЕНА", t)

    def test_no_points_warn(self):
        with mock.patch.object(diag, "ps_json", return_value={"Points": [], "Interval": 1}):
            self.assertEqual(diag.check_restore()[0], "warn")

    def test_fresh_point_ok(self):
        fresh = datetime.now().strftime("%Y%m%d") + "120000.000000+000"
        d = {"Points": [{"SequenceNumber": 1, "Description": "x", "CreationTime": fresh}], "Interval": 1}
        with mock.patch.object(diag, "ps_json", return_value=d):
            s, t = diag.check_restore()
        self.assertEqual(s, "ok"); self.assertIn("Последняя точка", t)

    def test_old_point_warn(self):
        d = {"Points": [{"CreationTime": "20250101120000.000000+000"}], "Interval": 1}
        with mock.patch.object(diag, "ps_json", return_value=d):
            self.assertEqual(diag.check_restore()[0], "warn")

    def test_fix_created(self):
        with mock.patch.object(diag, "run_ps", return_value="CREATED\n"):
            self.assertIn("создана", diag.fix_restore())

class TestSignatures(unittest.TestCase):
    def test_all_new_have_progress_cancel(self):
        import inspect
        for fn in (diag.check_virus, diag.check_installed, diag.check_registry, diag.check_hosts,
                   diag.check_tasks, diag.check_restore, diag.fix_virus, diag.fix_registry,
                   diag.fix_hosts, diag.fix_restore):
            sig = inspect.signature(fn)
            self.assertIn("progress", sig.parameters, fn.__name__)
            self.assertIn("cancel", sig.parameters, fn.__name__)

if __name__ == "__main__":
    unittest.main(verbosity=2)