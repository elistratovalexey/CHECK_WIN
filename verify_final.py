import ast, hashlib, importlib.util, inspect, os, re, sys

P = "diagnostic.py"
src = open(P, encoding="utf-8").read()
print("строк:", len(src.splitlines()), "| байт:", len(src.encode("utf-8")))
print("sha256:", hashlib.sha256(src.encode("utf-8")).hexdigest())

ok = True
try:
    tree = ast.parse(src)
    print("СИНТАКСИС: OK")
except SyntaxError as e:
    print(f"СИНТАКСИС: ОШИБКА строка {e.lineno}: {e.msg}")
    sys.exit(1)

for k, v in {"rootwmi": "root\\wmi", "HKLM:SYSTEM": "пути реестра",
             "HKCU:SOFTWARE": "пути реестра", "CurrentControlSetControl": "пути реестра",
             '_sysdrive() + ""': "check_disk_space", 'rstrip(":")': "check_filesystem"}.items():
    if k in src:
        print("ПОВРЕЖДЕНИЕ (потерян слэш):", v); ok = False
for m in re.finditer(r"[A-Za-z0-9+/]{2000,}={0,2}", src):
    print("БЛОБ base64 на строке", src[:m.start()].count("\n") + 1); ok = False

spec = importlib.util.spec_from_file_location("diag", P)
d = importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
print("версия:", d.APP_VERSION, "| CHECKS:", len(d.CHECKS), "| TWEAKS:", len(d.TWEAKS), "| PROFILES:", len(d.PROFILES))
if (d.APP_VERSION, len(d.CHECKS), len(d.TWEAKS), len(d.PROFILES)) != ("1.7.0", 28, 9, 3):
    print("НЕ СОВПАЛИ контрольные количества"); ok = False

for key, title, chk, fix in d.CHECKS:
    for fn in (chk, fix):
        if fn is None:
            continue
        pars = inspect.signature(fn).parameters
        if "progress" not in pars or "cancel" not in pars:
            print("СИГНАТУРА:", getattr(fn, "__name__", fn)); ok = False
for t in d.TWEAKS:
    for k in ("key", "title", "desc", "detect", "apply", "revert", "reboot"):
        if k not in t:
            print("TWEAK поле", k, "у", t.get("key")); ok = False

need = {"_build_services_tab", "_build_startup_tab", "_build_cleanup_tab", "_build_trends_tab",
        "_build_uninstall_tab", "_toggle_dry", "_generic_confirm", "_mk_tree", "_run_bg",
        "_record_run", "_draw_trends", "_save_and_close", "_export_report", "_confirm_fixes",
        "_confirm_uninstall", "_run_profile", "_rebuild_drivers", "_rebuild_cleanup",
        "_rebuild_services", "_rebuild_startup", "_rebuild_app_rows"}
app = next((n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "App"), None)
have = {n.name for n in ast.walk(app) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))} if app else set()
miss = need - have
if miss:
    print("В GUI НЕ ХВАТАЕТ:", ", ".join(sorted(miss))); ok = False

print("ИТОГ:", "ВСЁ ЦЕЛО" if ok else "ЕСТЬ ПРОБЛЕМЫ")
sys.exit(0 if ok else 1)