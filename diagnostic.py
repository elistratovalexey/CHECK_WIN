import subprocess
import sys
import os
import ctypes
import threading
import queue
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from datetime import datetime

try:
    import psutil
except ImportError:
    psutil = None

APP_VERSION = "1.0.0"

# ---------- ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ----------

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

def run_ps(command: str, timeout: int = 600) -> str:
    """Выполняет PowerShell-команду и возвращает объединённый вывод."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="ignore",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        return (result.stdout or "") + (result.stderr or "")
    except subprocess.TimeoutExpired:
        return "[!] Команда не завершилась за отведённое время."
    except Exception as e:
        return f"[!] Ошибка выполнения: {e}"

# ---------- ПРОВЕРКИ ----------
# Каждая функция возвращает (статус: "ok"/"warn"/"error"/"unknown", текст)

def check_disk_space():
    if psutil is None:
        return "unknown", "psutil не установлен"
    usage = psutil.disk_usage("C:\\")
    free_gb = usage.free / (1024**3)
    total_gb = usage.total / (1024**3)
    text = f"{free_gb:.1f} ГБ свободно из {total_gb:.1f} ГБ"
    if free_gb < 10:
        return "error", text
    elif free_gb < 20:
        return "warn", text
    return "ok", text

def check_windows_update():
    out = run_ps("Get-Service wuauserv | Select-Object -ExpandProperty Status")
    if "Running" in out:
        return "ok", "Служба запущена"
    return "error", "Служба не запущена"

def check_defender():
    out = run_ps("Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled")
    if "True" in out:
        return "ok", "Защита в реальном времени включена"
    elif "False" in out:
        return "error", "Защита в реальном времени отключена"
    return "unknown", "Не удалось определить (возможно, сторонний антивирус)"

def check_system_files():
    out = run_ps("DISM /Online /Cleanup-Image /ScanHealth", timeout=900)
    if "No component store corruption detected" in out:
        return "ok", "Повреждений не обнаружено"
    elif "repairable" in out.lower():
        return "error", "Обнаружены исправимые повреждения"
    return "unknown", "Результат неопределён (см. лог)"

def check_network():
    out = run_ps("Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name | Format-Table -HideTableHeaders")
    if not out.strip():
        return "error", "Нет активных сетевых адаптеров"
    ping = run_ps("Test-Connection 8.8.8.8 -Count 2 -Quiet")
    if "True" in ping:
        return "ok", "Есть подключение к интернету"
    return "error", "Нет ответа от 8.8.8.8"

def check_temp_files():
    temp_dirs = [os.environ.get("TEMP", ""), os.environ.get("TMP", ""), "C:\\Windows\\Temp"]
    total_size = 0
    for d in set(filter(None, temp_dirs)):
        if os.path.isdir(d):
            for root, _, files in os.walk(d):
                for f in files:
                    try:
                        total_size += os.path.getsize(os.path.join(root, f))
                    except OSError:
                        pass
    size_mb = total_size / (1024**2)
    text = f"~{size_mb:.1f} МБ временных файлов"
    if size_mb > 2048:
        return "warn", text
    return "ok", text

# ---------- ИСПРАВЛЕНИЯ ----------

def fix_windows_update():
    for c in [
        "Set-Service -Name wuauserv -StartupType Manual -ErrorAction SilentlyContinue",
        "Start-Service wuauserv -ErrorAction SilentlyContinue",
        "Set-Service -Name bits -StartupType Manual -ErrorAction SilentlyContinue",
        "Start-Service bits -ErrorAction SilentlyContinue",
        "Set-Service -Name cryptsvc -StartupType Automatic -ErrorAction SilentlyContinue",
        "Start-Service cryptsvc -ErrorAction SilentlyContinue",
    ]:
        run_ps(c)
    return "Службы обновления запущены (если были отключены)."

def fix_defender():
    run_ps("Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue")
    status = run_ps("Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled")
    if "True" in status:
        return "Защита в реальном времени включена."
    return "Не удалось включить автоматически (требуется перезагрузка или вмешательство политики)."

def fix_system_files():
    out = run_ps("DISM /Online /Cleanup-Image /RestoreHealth", timeout=1800)
    if "completed successfully" in out.lower():
        return "Восстановление системных файлов завершено успешно."
    return "Восстановление завершилось с замечаниями (см. лог)."

def fix_temp_files():
    cmd = r'''
    $paths = @("$env:TEMP", "C:\Windows\Temp")
    foreach ($p in $paths) {
        if (Test-Path $p) {
            Get-ChildItem -Path $p -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } |
                Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
        }
    }
    '''
    run_ps(cmd)
    return "Временные файлы (старше 1 дня) удалены."

def fix_network():
    run_ps("ipconfig /flushdns")
    run_ps("netsh winsock reset")
    run_ps("netsh int ip reset")
    return "Сброс сетевых настроек выполнен. Рекомендуется перезагрузка."

# ---------- ГРАФИЧЕСКИЙ ИНТЕРФЕЙС ----------

STATUS_LABELS = {
    "ok":      ("OK",      "#2e7d32"),
    "warn":    ("ВНИМАНИЕ","#ef6c00"),
    "error":   ("ОШИБКА",  "#c62828"),
    "unknown": ("?",       "#616161"),
}

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"CHECK_WIN — Диагностика и исправление Windows 11  (v{APP_VERSION})")
        self.geometry("820x640")
        self.minsize(720, 560)

        self.log_queue = queue.Queue()
        self.check_vars = {}
        self.status_labels = {}
        self.result_labels = {}
        self.checks = [
            ("disk",     "Свободное место на диске C:",       check_disk_space,     None),
            ("wu",       "Служба Windows Update",             check_windows_update, fix_windows_update),
            ("defender", "Защита Microsoft Defender",         check_defender,       fix_defender),
            ("sysfiles", "Целостность системных файлов",      check_system_files,   fix_system_files),
            ("network",  "Сеть и интернет",                   check_network,        fix_network),
            ("temp",     "Временные файлы",                   check_temp_files,     fix_temp_files),
        ]

        self._build_ui()
        self.after(100, self._poll_log_queue)

        if not is_admin():
            self._log("[!] Программа запущена БЕЗ прав администратора.")
            self._log("    Некоторые проверки и исправления будут недоступны.")
            messagebox.showwarning(
                "Нет прав администратора",
                "Для полной диагностики и исправлений запустите программу\n"
                "от имени администратора (правый клик → «Запуск от имени администратора»)."
            )

    def _build_ui(self):
        # Верхняя панель кнопок
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Button(top, text="Проверить всё", command=self.run_all_checks).pack(side="left", padx=(0, 6))
        ttk.Button(top, text="Исправить выбранное", command=self.run_fixes).pack(side="left", padx=6)
        ttk.Button(top, text="Выход", command=self.destroy).pack(side="right")

        # Таблица проверок
        table = ttk.Frame(self, padding=(8, 0))
        table.pack(fill="x")
        table.columnconfigure(1, weight=1)

        header_font = ("Segoe UI", 9, "bold")
        ttk.Label(table, text="", font=header_font).grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Label(table, text="Проверка", font=header_font).grid(row=0, column=1, sticky="w")
        ttk.Label(table, text="Статус", font=header_font).grid(row=0, column=2, sticky="w", padx=6)
        ttk.Label(table, text="Результат", font=header_font).grid(row=0, column=3, sticky="w")

        for i, (key, title, _check, _fix) in enumerate(self.checks, start=1):
            var = tk.BooleanVar(value=True)
            self.check_vars[key] = var
            ttk.Checkbutton(table, variable=var).grid(row=i, column=0, sticky="w", padx=(0, 6))
            ttk.Label(table, text=title).grid(row=i, column=1, sticky="w")
            status = ttk.Label(table, text="—", foreground="#616161")
            status.grid(row=i, column=2, sticky="w", padx=6)
            result = ttk.Label(table, text="не проверялось", foreground="#616161")
            result.grid(row=i, column=3, sticky="w")
            self.status_labels[key] = status
            self.result_labels[key] = result

        # Лог
        log_frame = ttk.LabelFrame(self, text="Лог", padding=6)
        log_frame.pack(fill="both", expand=True, padx=8, pady=8)
        self.log_widget = scrolledtext.ScrolledText(log_frame, height=12, state="disabled",
                                                    font=("Consolas", 9), wrap="word")
        self.log_widget.pack(fill="both", expand=True)

        # Строка статуса
        self.status_var = tk.StringVar(value="Готово к работе.")
        status_bar = ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w", padding=4)
        status_bar.pack(fill="x", side="bottom")

    # --- Логирование ---
    def _log(self, message):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_queue.put(f"[{ts}] {message}\n")

    def _poll_log_queue(self):
        try:
            while True:
                msg = self.log_queue.get_nowait()
                self.log_widget.configure(state="normal")
                self.log_widget.insert("end", msg)
                self.log_widget.see("end")
                self.log_widget.configure(state="disabled")
        except queue.Empty:
            pass
        self.after(100, self._poll_log_queue)

    def _set_status(self, key, status, text):
        label, color = STATUS_LABELS.get(status, ("?", "#000000"))
        self.status_labels[key].configure(text=label, foreground=color)
        self.result_labels[key].configure(text=text)

    # --- Проверки ---
    def run_all_checks(self):
        self.status_var.set("Выполняется проверка...")
        for key, _title, _check, _fix in self.checks:
            self._set_status(key, "unknown", "проверяется...")
        threading.Thread(target=self._checks_worker, daemon=True).start()

    def _checks_worker(self):
        problems = 0
        for key, title, check_fn, _fix in self.checks:
            self._log(f"Проверка: {title}...")
            try:
                status, text = check_fn()
            except Exception as e:
                status, text = "unknown", f"Ошибка: {e}"
            self.after(0, self._set_status, key, status, text)
            self._log(f"  → {STATUS_LABELS.get(status, ('?',))[0]}: {text}")
            if status in ("warn", "error"):
                problems += 1
        self.after(0, lambda: self.status_var.set(
            f"Проверка завершена. Найдено проблем: {problems}."))

    # --- Исправления ---
    def run_fixes(self):
        selected = [(key, title, fix_fn)
                    for key, title, _check, fix_fn in self.checks
                    if self.check_vars[key].get() and fix_fn is not None]
        if not selected:
            messagebox.showinfo("Нечего исправлять",
                                "Не выбрано ни одной проверки с доступным исправлением.")
            return
        confirm = messagebox.askyesno(
            "Подтверждение",
            "Будут выполнены следующие исправления:\n\n" +
            "\n".join(f"• {t}" for _, t, _ in selected) +
            "\n\nПродолжить?"
        )
        if not confirm:
            return
        self.status_var.set("Выполняется исправление...")
        threading.Thread(target=self._fix_worker, args=(selected,), daemon=True).start()

    def _fix_worker(self, selected):
        for key, title, fix_fn in selected:
            self._log(f"Исправление: {title}...")
            try:
                result = fix_fn()
            except Exception as e:
                result = f"Ошибка: {e}"
            self._log(f"  → {result}")
        self.after(0, lambda: self.status_var.set(
            "Исправления выполнены. Некоторые могут требовать перезагрузки."))

if __name__ == "__main__":
    # При сборке через --windowed консоль не нужна, но логика остаётся
    app = App()
    app.mainloop()