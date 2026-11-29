import subprocess
import sys
import os
import shutil
import ctypes
import psutil
from datetime import datetime

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def run_ps(command: str, timeout: int = 600) -> str:
    """Выполняет PowerShell-команду и возвращает stdout/stderr."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="ignore"
        )
        return (result.stdout or "") + (result.stderr or "")
    except subprocess.TimeoutExpired:
        return "[!] Команда не завершилась за отведённое время."
    except Exception as e:
        return f"[!] Ошибка выполнения: {e}"

# ---------- ДИАГНОСТИКА ----------

def check_disk_space():
    print("\n--- [1] Свободное место на системном диске ---")
    usage = psutil.disk_usage("C:\\")
    free_gb = usage.free / (1024**3)
    total_gb = usage.total / (1024**3)
    print(f"Свободно: {free_gb:.1f} ГБ из {total_gb:.1f} ГБ ({100-usage.percent:.1f}% свободно)")
    if free_gb < 10:
        print("[!] КРИТИЧЕСКИ МАЛО МЕСТА (< 10 ГБ).")
        return False
    elif free_gb < 20:
        print("[i] Места мало (< 20 ГБ), рекомендуется очистка.")
        return True
    else:
        print("[OK] Объём свободного места в норме.")
        return True

def check_windows_update():
    print("\n--- [2] Служба Windows Update ---")
    out = run_ps("Get-Service wuauserv | Select-Object -ExpandProperty Status")
    status = out.strip()
    if "Running" in status:
        print("[OK] Служба Windows Update запущена.")
        return True
    else:
        print("[!] Служба Windows Update НЕ запущена.")
        return False

def check_defender():
    print("\n--- [3] Антивирус Microsoft Defender ---")
    out = run_ps("Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled")
    if "True" in out:
        print("[OK] Защита в реальном времени включена.")
        return True
    elif "False" in out:
        print("[!] Защита в реальном времени ОТКЛЮЧЕНА.")
        return False
    else:
        print("[?] Не удалось определить статус (возможно, сторонний антивирус).")
        return True  # не считаем проблемой, если Defender не используется

def check_system_files():
    print("\n--- [4] Целостность системных файлов (DISM ScanHealth) ---")
    print("Выполняется проверка... это может занять несколько минут.")
    out = run_ps("DISM /Online /Cleanup-Image /ScanHealth", timeout=900)
    if "No component store corruption detected" in out:
        print("[OK] Повреждений не обнаружено.")
        return True
    elif "The component store is repairable" in out or "repairable" in out.lower():
        print("[!] Обнаружены исправимые повреждения.")
        return False
    else:
        print("[i] Результат проверки:")
        for line in out.splitlines():
            if any(k in line.lower() for k in ["error", "corrupt", "repair", "completed"]):
                print("   ", line.strip())
        return False

def check_network():
    print("\n--- [5] Сетевые адаптеры и подключение ---")
    out = run_ps("Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name, LinkSpeed | Format-Table -HideTableHeaders")
    if out.strip():
        print("[OK] Активные сетевые адаптеры:")
        print(out.strip())
    else:
        print("[!] Нет активных сетевых адаптеров.")
        return False

    ping = run_ps("Test-Connection 8.8.8.8 -Count 2 -Quiet")
    if "True" in ping:
        print("[OK] Доступ в интернет есть.")
        return True
    else:
        print("[!] Нет ответа от 8.8.8.8. Проверьте подключение.")
        return False

def check_temp_files():
    print("\n--- [6] Временные файлы ---")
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
    print(f"Общий размер временных файлов: ~{size_mb:.1f} МБ")
    if size_mb > 2048:
        print("[i] Много временных файлов (>2 ГБ). Рекомендуется очистка.")
        return False
    else:
        print("[OK] Объём временных файлов умеренный.")
        return True

# ---------- ИСПРАВЛЕНИЕ ----------

def fix_windows_update():
    print("\n[ИСПРАВЛЕНИЕ] Запуск службы Windows Update и связанных служб...")
    cmds = [
        "Set-Service -Name wuauserv -StartupType Manual -ErrorAction SilentlyContinue",
        "Start-Service wuauserv -ErrorAction SilentlyContinue",
        "Set-Service -Name bits -StartupType Manual -ErrorAction SilentlyContinue",
        "Start-Service bits -ErrorAction SilentlyContinue",
        "Set-Service -Name cryptsvc -StartupType Automatic -ErrorAction SilentlyContinue",
        "Start-Service cryptsvc -ErrorAction SilentlyContinue"
    ]
    for c in cmds:
        run_ps(c)
    print("[OK] Службы обновления запущены (если были отключены).")

def fix_defender():
    print("\n[ИСПРАВЛЕНИЕ] Попытка включить защиту в реальном времени...")
    # Основной способ через PowerShell
    run_ps("Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue")
    # Проверка
    status = run_ps("Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled")
    if "True" in status:
        print("[OK] Защита в реальном времени включена.")
    else:
        print("[!] Не удалось включить автоматически. Возможно, требуется перезагрузка или вмешательство политики.")

def fix_system_files():
    print("\n[ИСПРАВЛЕНИЕ] Восстановление системных файлов через DISM RestoreHealth...")
    print("Это может занять 10–20 минут. Пожалуйста, подождите.")
    out = run_ps("DISM /Online /Cleanup-Image /RestoreHealth", timeout=1800)
    if "The operation completed successfully" in out or "completed successfully" in out.lower():
        print("[OK] Восстановление системных файлов завершено успешно.")
    else:
        print("[!] Возможны проблемы при восстановлении. Ключевые строки:")
        for line in out.splitlines():
            if any(k in line.lower() for k in ["error", "fail", "corrupt", "completed"]):
                print("   ", line.strip())
        print("Рекомендация: повторите запуск от администратора или проверьте подключение к Windows Update.")

def fix_temp_files():
    print("\n[ИСПРАВЛЕНИЕ] Очистка временных файлов (безопасно, пропускает занятые файлы)...")
    # Удаляем файлы старше 1 дня, чтобы не трогать активные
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
    print("[OK] Временные файлы (старше 1 дня) удалены. Занятые файлы пропущены.")

def fix_network():
    print("\n[ИСПРАВЛЕНИЕ] Сброс сетевых настроек (может потребовать перезагрузки)...")
    # Сброс кэша DNS и регистрация DNS
    run_ps("ipconfig /flushdns")
    run_ps("netsh winsock reset")
    run_ps("netsh int ip reset")
    print("[OK] Выполнен сброс сетевых компонентов. Рекомендуется перезагрузить компьютер.")

# ---------- ГЛАВНАЯ ФУНКЦИЯ ----------

def main():
    print("=" * 60)
    print("  Диагностика и ИСПРАВЛЕНИЕ проблем Windows 11")
    print(f"  Запуск: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    if not is_admin():
        print("\n[!] Программа запущена БЕЗ прав администратора.")
        print("    Многие исправления будут недоступны.")
        print("    Перезапустите от имени администратора для полного функционала.\n")
        input("Нажмите Enter, чтобы продолжить в ограниченном режиме, или закройте окно...")

    problems = {}

    # Диагностика
    problems['disk'] = not check_disk_space()
    problems['wu'] = not check_windows_update()
    problems['defender'] = not check_defender()
    problems['sysfiles'] = not check_system_files()
    problems['network'] = not check_network()
    problems['temp'] = not check_temp_files()

    # Автоматическое исправление только тех проблем, которые можно исправить скриптом
    print("\n" + "=" * 60)
    print("  АВТОМАТИЧЕСКОЕ ИСПРАВЛЕНИЕ")
    print("=" * 60)

    if problems['wu']:
        fix_windows_update()
    if problems['defender']:
        fix_defender()
    if problems['sysfiles']:
        fix_system_files()
    if problems['temp']:
        fix_temp_files()
    if problems['network']:
        fix_network()

    # Проблема с диском (место) — только предупреждение, автоочистку больших файлов не делаем
    if problems['disk']:
        print("\n[!] Свободного места на диске C: по-прежнему мало.")
        print("    Рекомендация: используйте «Очистку диска» или удалите ненужные файлы вручную.")

    print("\n" + "=" * 60)
    print("  ГОТОВО. Некоторые исправления могут требовать перезагрузки.")
    print("=" * 60)
    input("\nНажмите Enter для выхода...")

if __name__ == "__main__":
    main()