#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# CHECK_WIN — Диагностика и исправление Windows 11 + поиск причин периодических подвисаний
# v1.2.0
#
# Новое в 1.2.0 (по замечаниям):
#   * ПРОЦЕНТ ВЫПОЛНЕНИЯ у каждого пункта: прогресс-бар в таблице + текст %.
#     DISM/SFC дают настоящий прогресс (потоковое чтение вывода dism.exe / sfc.exe).
#   * Галочки активны у ВСЕХ пунктов: они выбирают, что проверять и что исправлять.
#     Кнопки «Выбрать все / Снять все», проверка только выбранного.
#   * Новые проверки/исправления против фризов:
#       - TRIM для SSD (fsutil DisableDeleteNotify) + включение;
#       - «грязный» том / chkdsk + планирование проверки при загрузке (chkntfs /c);
#       - SysMain/Superfetch (фризы на HDD) + остановка/отключение;
#       - HAGS (аппаратное планирование GPU, микрофризы) + отключение;
#       - автозагрузка (список, предупреждение о перегрузе);
#       - USB selective suspend и PCIe ASPM (DPC-задержки) + отключение на AC;
#       - троттлинг ЦП (Kernel-Processor-Power 37) в анализе событий.
#   * Монитор подвисаний: в CSV добавлены загрузка диска в момент фриза и активное окно.
#   * Отмена теперь убивает долгий DISM/SFC, а не только останавливает очередь.
#
# База 1.1.0: JSON вместо локализованного текста, Repair-WindowsImage, сырые счётчики диска,
# безопасная очистка temp, файловый лог, CLI (--cli / --monitor), thread-safe GUI.

import argparse
import codecs
import csv
import ctypes
import json
import logging
import os
import queue
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from logging.handlers import RotatingFileHandler

try:
    import psutil
except ImportError:
    psutil = None

APP_VERSION = "1.5.0"
IS_WIN = os.name == "nt"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# ---------- ФАЙЛОВЫЙ ЛОГ ----------

def _default_log_dir():
    if IS_WIN:
        base = os.environ.get("ProgramData", r"C:\ProgramData")
        return os.path.join(base, "CHECK_WIN", "logs")
    return os.path.join(os.path.expanduser("~"), ".check_win", "logs")

LOG_DIR = _default_log_dir()
try:
    os.makedirs(LOG_DIR, exist_ok=True)
    _fh = RotatingFileHandler(os.path.join(LOG_DIR, "check_win.log"),
                              maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    _fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger = logging.getLogger("check_win")
    logger.setLevel(logging.INFO)
    logger.addHandler(_fh)
except OSError:
    logger = logging.getLogger("check_win")
    logger.addHandler(logging.NullHandler())

# ---------- ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ----------

def is_admin():
    if not IS_WIN:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def relaunch_as_admin():
    if not IS_WIN:
        return False
    if getattr(sys, "frozen", False):
        exe, params = sys.executable, " ".join(sys.argv[1:])
    else:
        exe = sys.executable
        params = " ".join(['"' + os.path.abspath(__file__) + '"'] + sys.argv[1:])
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return rc > 32
    except Exception:
        return False

_PS_PREFIX = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
              "$ProgressPreference='SilentlyContinue'; ")

def run_ps(command: str, timeout: int = 600) -> str:
    """PowerShell: вывод в UTF-8, вердикты по JSON/enum, а не по локализованному тексту."""
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-Command", _PS_PREFIX + command],
            capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",
            creationflags=CREATE_NO_WINDOW if IS_WIN else 0,
        )
        out = r.stdout or ""
        if r.returncode != 0:
            out += "\n" + (r.stderr or "")
            logger.debug("PS rc=%s cmd=%s err=%s", r.returncode, command[:200], (r.stderr or "")[:500])
        return out
    except subprocess.TimeoutExpired:
        return "[!] Команда не завершилась за отведённое время."
    except Exception as e:
        return f"[!] Ошибка выполнения: {e}"

def ps_json(command: str, timeout: int = 120):
    out = run_ps(command, timeout)
    starts = [i for i in (out.find("["), out.find("{")) if i >= 0]
    if not starts:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(out[min(starts):])
        return obj
    except ValueError:
        return None

def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]

def _oem_encoding():
    if IS_WIN:
        try:
            return "cp%d" % ctypes.windll.kernel32.GetOEMCP()
        except Exception:
            return "cp866"
    return "utf-8"

def run_native(args, timeout: int = 600):
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout,
                           encoding=_oem_encoding(), errors="replace",
                           creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        return (r.stdout or "") + (r.stderr or ""), r.returncode
    except subprocess.TimeoutExpired:
        return "[!] Таймаут команды.", -1
    except Exception as e:
        return f"[!] Ошибка: {e}", -1

def _report(progress, pct, note=""):
    """Безопасный вызов колбэка прогресса: progress(0..100, примечание)."""
    if progress is None:
        return
    try:
        progress(max(0.0, min(100.0, float(pct))), note)
    except Exception:
        pass

_PCT_RE = re.compile(r"(\d{1,3}(?:[.,]\d+)?)\s*%")

def run_stream(args, progress=None, timeout: int = 600,
               pct_from: float = 0.0, pct_to: float = 100.0, cancel=None):
    """Потоковый запуск dism/sfc и т.п.: читает вывод, парсит 'NN%', дергает progress.
    Автоопределение UTF-16LE (sfc) против OEM (dism). Убивает процесс по таймауту/отмене.
    Возвращает (returncode, полный_текст)."""
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
    except Exception as e:
        return -1, f"[!] Ошибка запуска: {e}"
    killed = {"timeout": False, "cancel": False}

    def _kill(kind):
        killed[kind] = True
        try:
            p.kill()
        except Exception:
            pass

    def _watch():
        end = time.monotonic() + timeout
        while p.poll() is None:
            if cancel is not None and cancel.is_set():
                _kill("cancel")
                return
            if time.monotonic() > end:
                _kill("timeout")
                return
            time.sleep(0.1)

    watcher = threading.Thread(target=_watch, daemon=True)
    watcher.start()
    dec = None
    buf = b""
    parts = []
    last = -1.0
    fd = p.stdout.fileno()
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            if dec is None:
                buf += chunk
                if len(buf) < 4 and b"\x00" not in buf:
                    continue
                if b"\x00" in buf[:64]:
                    dec = codecs.getincrementaldecoder("utf-16-le")(errors="replace")
                else:
                    dec = codecs.getincrementaldecoder(_oem_encoding())(errors="replace")
                chunk, buf = buf, b""
            text = dec.decode(chunk)
            parts.append(text)
            for m in _PCT_RE.finditer(text):
                try:
                    v = float(m.group(1).replace(",", "."))
                except ValueError:
                    continue
                if 0 <= v <= 100 and v > last:
                    last = v
                    _report(progress, pct_from + (v / 100.0) * (pct_to - pct_from))
    except OSError:
        pass
    finally:
        if dec is None and buf:
            parts.append(buf.decode(_oem_encoding(), errors="replace"))
        try:
            p.stdout.close()
        except Exception:
            pass
    rc = p.wait()
    watcher.join(timeout=1)
    text = "".join(parts)
    if killed["timeout"]:
        text += "\n[!] Таймаут — процесс остановлен."
    if killed["cancel"]:
        text += "\n[!] Отменено пользователем."
    return rc, text

def is_reparse(path) -> bool:
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except OSError:
        return True

def temp_dir_candidates():
    dirs = [tempfile.gettempdir(), os.environ.get("TEMP", ""), os.environ.get("TMP", ""),
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")]
    seen, out = set(), []
    for d in dirs:
        if d:
            key = os.path.normcase(os.path.abspath(d))
            if key not in seen:
                seen.add(key)
                out.append(d)
    return out

def _walk_safe(top):
    for root, dirs, files in os.walk(top, topdown=True, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not is_reparse(os.path.join(root, d))]
        yield root, dirs, files

def _sysdrive():
    return os.environ.get("SystemDrive", "C:") if IS_WIN else "/"

# ---------- ПРОВЕРКИ ----------
# Сигнатура у всех: (progress=None, cancel=None) -> (status, text)

def check_disk_space(progress=None, cancel=None):
    if psutil is None:
        return "unknown", "psutil не установлен"
    _report(progress, 20)
    drive = _sysdrive() + "\\" if IS_WIN else "/"
    try:
        u = psutil.disk_usage(drive)
    except OSError as e:
        return "unknown", f"Нет данных по диску {drive}: {e}"
    free_gb, total_gb = u.free / 2**30, u.total / 2**30
    text = f"{free_gb:.1f} ГБ свободно из {total_gb:.1f} ГБ"
    _report(progress, 100)
    if free_gb < 10:
        return "error", text + " (мало места: подвисания из-за подкачки/обновлений)"
    if free_gb < 20:
        return "warn", text
    return "ok", text

def check_memory(progress=None, cancel=None):
    if psutil is None:
        return "unknown", "psutil не установлен"
    _report(progress, 10, "ОЗУ")
    vm = psutil.virtual_memory()
    ram_pct, avail_gb = vm.percent, vm.available / 2**30
    _report(progress, 40, "коммит и подкачка")
    info = ps_json(
        "$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; "
        "$pf=@(Get-CimInstance Win32_PageFileUsage -EA SilentlyContinue | "
        "Select-Object Name,AllocatedBaseSize,CurrentUsage); "
        "[pscustomobject]@{AutoManaged=[bool]$cs.AutomaticManagedPagefile; "
        "TotalVirtKB=[double]$os.TotalVirtualMemorySize; FreeVirtKB=[double]$os.FreeVirtualMemory; "
        "PageFiles=$pf} | ConvertTo-Json -Compress -Depth 3")
    commit_pct, pf_desc = None, "?"
    no_pagefile = False
    if isinstance(info, dict):
        total, free = info.get("TotalVirtKB") or 0, info.get("FreeVirtKB") or 0
        if total > 0:
            commit_pct = 100.0 * (total - free) / total
        auto = bool(info.get("AutoManaged"))
        pfs = as_list(info.get("PageFiles"))
        if not auto and not pfs:
            no_pagefile = True
            pf_desc = "ОТКЛЮЧЁН"
        elif auto:
            pf_desc = "авто"
        else:
            pf_desc = "задан вручную"
        logger.info("memory: commit=%.1f%% auto=%s pagefiles=%s", commit_pct or -1, auto, pfs)
    status = "ok"
    if ram_pct >= 95 or (commit_pct is not None and commit_pct >= 95) or no_pagefile:
        status = "error"
    elif ram_pct >= 85 or (commit_pct is not None and commit_pct >= 85):
        status = "warn"
    c = f", коммит {commit_pct:.0f}%" if commit_pct is not None else ""
    _report(progress, 100)
    return status, f"ОЗУ {ram_pct:.0f}% (свободно {avail_gb:.1f} ГБ){c}, подкачка: {pf_desc}"

def check_cpu_load(progress=None, cancel=None):
    if psutil is None:
        return "unknown", "psutil не установлен"
    _report(progress, 5, "замер ЦП (2 с)")
    cpu = psutil.cpu_percent(interval=2)
    _report(progress, 40, "процессы")
    procs = list(psutil.process_iter(["pid", "name"]))
    for p in procs:
        try:
            p.cpu_percent(None)
        except Exception:
            pass
    _report(progress, 55, "замер процессов (1 с)")
    time.sleep(1.0)
    ncpu = psutil.cpu_count() or 1
    rows = []
    for p in procs:
        try:
            c = p.cpu_percent(None) / ncpu
            rss = p.memory_info().rss
            h = p.num_handles() if IS_WIN and hasattr(p, "num_handles") else 0
            rows.append((c, rss, h, p.info["name"] or "?", p.pid))
        except Exception:
            continue
    _report(progress, 90)
    top_cpu = sorted(rows, key=lambda r: r[0], reverse=True)[:5]
    top_ram = sorted(rows, key=lambda r: r[1], reverse=True)[:3]
    top_h = sorted(rows, key=lambda r: r[2], reverse=True)[:3]
    logger.info("CPU top: %s", [(r[3], round(r[0], 1)) for r in top_cpu])
    logger.info("RAM top: %s", [(r[3], round(r[1] / 2**20)) for r in top_ram])
    if IS_WIN:
        logger.info("Handles top: %s", [(r[3], r[2]) for r in top_h])
        for c, rss, h, name, pid in top_h:
            if h > 20000:
                return "warn", f"ЦП {cpu:.0f}%; утечка дескрипторов? {name} ({pid}): {h} handles"
    status = "warn" if cpu >= 90 else "ok"
    lead = ", ".join(f"{r[3]} {r[0]:.0f}%" for r in top_cpu[:3] if r[0] >= 1) or "нет активных"
    _report(progress, 100)
    return status, f"ЦП {cpu:.0f}% (топ: {lead})"

def check_disk_health(progress=None, cancel=None):
    _report(progress, 10, "SMART/Health")
    data = ps_json(
        "$out=@(); foreach ($d in @(Get-PhysicalDisk -EA SilentlyContinue)) { "
        "$r = $d | Get-StorageReliabilityCounter -EA SilentlyContinue; "
        "$out += [pscustomobject]@{Name=[string]$d.FriendlyName; Bus=[string]$d.BusType; "
        "Media=[string]$d.MediaType; Health=[string]$d.HealthStatus; Temp=$r.Temperature; "
        "Wear=$r.Wear; ReadErr=$r.ReadErrorsTotal; WriteErr=$r.WriteErrorsTotal} }; "
        "$fp=@(Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_FailurePredictStatus "
        "-EA SilentlyContinue | Where-Object PredictFailure | Select-Object -ExpandProperty InstanceName); "
        "[pscustomobject]@{Disks=$out; PredictFail=$fp} | ConvertTo-Json -Compress -Depth 4", timeout=180)
    _report(progress, 70)
    data = data if isinstance(data, dict) else {}
    disks = as_list(data.get("Disks"))
    predict = as_list(data.get("PredictFail"))
    if not disks:
        fb = ps_json("Get-CimInstance Win32_DiskDrive | Select-Object Model,Status | ConvertTo-Json -Compress")
        disks = [dict(Name=d.get("Model"), Health=("Healthy" if d.get("Status") == "OK" else "Warning"))
                 for d in as_list(fb)]
    if not disks:
        return "unknown", "Нет данных о дисках (нужны права администратора?)"
    if predict:
        return "error", f"SMART прогнозирует отказ ({len(predict)} диск.) — СРОЧНО сделайте резервную копию!"
    status, notes = "ok", []
    for d in disks:
        h = (d.get("Health") or "Unknown")
        name = d.get("Name") or "?"
        if h == "Unhealthy":
            status = "error"; notes.append(f"{name}: Unhealthy — срочный backup!")
        elif h == "Warning" and status != "error":
            status = "warn"; notes.append(f"{name}: Warning")
        t = d.get("Temp")
        if isinstance(t, (int, float)) and t >= 70:
            status = "warn" if status == "ok" else status
            notes.append(f"{name}: {t}°C (перегрев)")
        wear = d.get("Wear")
        if isinstance(wear, (int, float)) and wear >= 90:
            status = "warn" if status == "ok" else status
            notes.append(f"{name}: износ {wear}%")
        errs = (d.get("ReadErr") or 0) + (d.get("WriteErr") or 0)
        if isinstance(errs, (int, float)) and errs > 0:
            logger.info("disk %s: ошибки чтения/записи=%s", name, errs)
    _report(progress, 100)
    return status, ("; ".join(notes) if notes else f"{len(disks)} диск(а): Healthy")

def compute_disk_latency(a: dict, b: dict):
    """(dN/F)/dD по сырым счётчикам PERF_AVERAGE_TIMER, F=1e7. Локаль-независимо."""
    try:
        dn = float(b["AvgDisksecPerTransfer"]) - float(a["AvgDisksecPerTransfer"])
        db = float(b["AvgDisksecPerTransfer_Base"]) - float(a["AvgDisksecPerTransfer_Base"])
        dt = (float(b["Timestamp_Sys100NS"]) - float(a["Timestamp_Sys100NS"])) / 1e7
        iops = (float(b["DiskTransfersPersec"]) - float(a["DiskTransfersPersec"])) / dt if dt > 0 else 0.0
        queue = int(b.get("CurrentDiskQueueLength") or 0)
        if db <= 0 or dt <= 0:
            return None
        return (dn / 1e7) / db, iops, queue
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        return None

_LAT_SNAP = ("Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter \"Name='_Total'\" | "
             "Select-Object AvgDisksecPerTransfer,AvgDisksecPerTransfer_Base,DiskTransfersPersec,"
             "CurrentDiskQueueLength,Timestamp_Sys100NS | ConvertTo-Json -Compress")

def check_disk_latency(progress=None, cancel=None):
    _report(progress, 10, "снимок 1")
    a = ps_json(_LAT_SNAP, timeout=60)
    for i, pct in enumerate((30, 50, 70)):
        _report(progress, pct, f"замер {i + 1}/3 с")
        time.sleep(1.0)
    _report(progress, 80, "снимок 2")
    b = ps_json(_LAT_SNAP, timeout=60)
    if not isinstance(a, dict) or not isinstance(b, dict):
        return "unknown", "Не удалось прочитать счётчики диска"
    res = compute_disk_latency(a, b)
    _report(progress, 100)
    if res is None:
        return "ok", "Диск простаивал во время замера"
    lat, iops, queue = res
    ms = lat * 1000
    text = f"{ms:.0f} мс/операция, {iops:.0f} IOPS, очередь {queue}"
    logger.info("disk latency: %.1f ms, iops=%.0f, queue=%s", ms, iops, queue)
    if ms > 200:
        return "error", text + " (диск не успевает — типичная причина подвисаний)"
    if ms > 50:
        return "warn", text + " (высокая задержка; для SSD норма < 10 мс)"
    return "ok", text

def check_trim(progress=None, cancel=None):
    """TRIM (DisableDeleteNotify): отключённый TRIM → деградация SSD и фризы со временем."""
    _report(progress, 30)
    out, rc = run_native(["fsutil", "behavior", "query", "DisableDeleteNotify"], timeout=30)
    _report(progress, 90)
    m = re.search(r"NTFS\s+DisableDeleteNotify\s*=\s*(\d)", out, re.IGNORECASE)
    if not m:
        m = re.search(r"DisableDeleteNotify\s*=\s*(\d)", out, re.IGNORECASE)
    if not m:
        return "unknown", "Нет данных о TRIM (нужны права администратора?)"
    _report(progress, 100)
    if m.group(1) == "0":
        return "ok", "TRIM включён (NTFS)"
    return "warn", "TRIM ОТКЛЮЧЁН — SSD со временем начинает подвисать (запустите исправление)"

def _volume_dirty():
    """True/False/None по fsutil dirty query (парсим EN и RU варианты)."""
    out, rc = run_native(["fsutil", "dirty", "query", _sysdrive()], timeout=30)
    low = out.lower()
    if "not dirty" in low or "не является грязным" in low or "не помечен" in low or ("не " in low and "грязн" in low):
        return False
    if "dirty" in low or "грязн" in low:
        return True
    return None

def check_filesystem(progress=None, cancel=None):
    """«Грязный» том + HealthStatus: признаки того, что нужен chkdsk."""
    _report(progress, 20, "dirty-бит")
    dirty = _volume_dirty()
    _report(progress, 60, "HealthStatus тома")
    letter = _sysdrive().rstrip(":\\") or "C"
    health = run_ps(f"try {{ (Get-Volume -DriveLetter '{letter}').HealthStatus.ToString() }} catch {{ 'NA' }}",
                    timeout=60).strip().splitlines()
    health = health[-1].strip() if health else ""
    _report(progress, 100)
    if dirty:
        return "error", "Том помечен как «грязный» — нужна проверка диска при загрузке (исправление)"
    if health in ("Unhealthy",):
        return "error", f"Состояние тома: {health}"
    if health in ("Scan Needed", "Warning", "Spot Fix Needed"):
        return "warn", f"Состояние тома: {health} — рекомендуется chkdsk"
    if dirty is None and health not in ("Healthy",):
        return "unknown", "Нет данных (нужны права администратора?)"
    return "ok", "Том не «грязный», состояние Healthy"

# Категории событий, важных для диагностики подвисаний
_EVT_POWER = {("Microsoft-Windows-Kernel-Power", 41), ("EventLog", 6008),
              ("Microsoft-Windows-WER-SystemErrorReporting", 1001), ("BugCheck", 1001)}
_EVT_STORAGE = {("disk", 7), ("disk", 11), ("disk", 51), ("disk", 153),
              ("storahci", 129), ("stornvme", 129), ("iaStorA", 129), ("iaStorAC", 129),
              ("iaStorAVC", 129), ("Ntfs", 55), ("Ntfs", 137), ("Microsoft-Windows-Ntfs", 55),
              ("volmgr", 161), ("volsnap", 36)}
_EVT_GPU_PROVIDERS = {"Display", "nvlddmkm", "amdkmdag", "amdwddmg", "igfx"}
_EVT_WHEA = "Microsoft-Windows-WHEA-Logger"
_EVT_HANG = {("Application Hang", 1002)}
_EVT_THROTTLE = {("Microsoft-Windows-Kernel-Processor-Power", 37), ("Microsoft-Windows-Kernel-Processor-Power", 38)}
_EVT_NOISE = {("Microsoft-Windows-DistributedCOM", 10016), ("Microsoft-Windows-DistributedCOM", 10028)}
_CAT_NAMES = {"power": "питание/BSOD", "storage": "диск/контроллер", "gpu": "видеодрайвер",
              "whea": "WHEA (железо)", "hangs": "зависания приложений", "throttle": "троттлинг ЦП"}

def classify_events(events):
    cats = {k: {"count": 0, "last": "", "samples": []} for k in _CAT_NAMES}
    other = {}
    for e in events:
        if not isinstance(e, dict):
            continue
        p, i = e.get("P") or "", int(e.get("I") or 0)
        pair, t = (p, i), e.get("T") or ""
        if pair in _EVT_NOISE:
            continue
        cat = None
        if pair in _EVT_POWER:
            cat = "power"
        elif pair in _EVT_STORAGE:
            cat = "storage"
        elif p in _EVT_GPU_PROVIDERS:
            cat = "gpu"
        elif p == _EVT_WHEA:
            cat = "whea"
        elif pair in _EVT_HANG:
            cat = "hangs"
        elif pair in _EVT_THROTTLE:
            cat = "throttle"
        if cat:
            c = cats[cat]
            c["count"] += 1
            c["last"] = max(c["last"], t)
            if len(c["samples"]) < 3:
                c["samples"].append(f"{t} {p}/{i}: {(e.get('M') or '')[:120]}")
        elif int(e.get("L") or 4) <= 2:
            key = f"{p}/{i}"
            other[key] = other.get(key, 0) + 1
    other_top = sorted(other.items(), key=lambda kv: kv[1], reverse=True)[:5]
    hard = sum(cats[k]["count"] for k in ("power", "storage", "gpu", "whea"))
    hangs, oth, thr = cats["hangs"]["count"], sum(other.values()), cats["throttle"]["count"]
    if hard > 0:
        status = "error"
    elif hangs > 0 or thr > 0 or oth >= 30:
        status = "warn"
    else:
        status = "ok"
    parts = [f"{_CAT_NAMES[k]}: {v['count']}" for k, v in cats.items() if v["count"]]
    text = ", ".join(parts) if parts else "критичных событий нет"
    if oth:
        text += f"; прочих ошибок: {oth}"
    return status, text, cats, other_top

def _minidump_info():
    d = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Minidump")
    try:
        files = [os.path.join(d, f) for f in os.listdir(d) if f.lower().endswith(".dmp")]
        if not files:
            return 0, None
        newest = max(files, key=os.path.getmtime)
        return len(files), datetime.fromtimestamp(os.path.getmtime(newest)).strftime("%Y-%m-%d %H:%M")
    except OSError:
        return 0, None

_EVT_SELECT = ("foreach ($e in {src}) {{ [pscustomobject]@{{T=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); "
               "P=[string]$e.ProviderName; I=[int]$e.Id; L=[int]$e.Level; "
               "M= if ($e.Message) {{ ($e.Message -split \"`r?`n\")[0] }} else {{ '' }} }} }}")

def _evt_query(since_stmt, filter_body, max_events, progress, pct, note):
    _report(progress, pct, note)
    src = f"@(Get-WinEvent -FilterHashtable {filter_body} -MaxEvents {max_events} -EA SilentlyContinue)"
    body = _EVT_SELECT.replace("{src}", src).replace("{{", "{").replace("}}", "}")
    cmd = since_stmt + f"$sel=@({body}); if ($sel.Count -eq 0) {{ '[]' }} else {{ ConvertTo-Json -InputObject $sel -Compress -Depth 3 }}"
    return ps_json(cmd, timeout=300)

def check_event_log(days=7, progress=None, cancel=None):
    since = f"$since=(Get-Date).AddDays(-{int(days)}); "
    q1 = _evt_query(since, "@{LogName='System';Level=1,2;StartTime=$since}", 1500, progress, 10, "System: ошибки")
    q2 = _evt_query(since, "@{LogName='System';Id=41,6008,1001,4101,129,153,51,55,137,161,17,18,19,37;StartTime=$since}",
                    1500, progress, 45, "System: маркеры фризов")
    q3 = _evt_query(since, "@{LogName='Application';ProviderName='Application Hang';Id=1002;StartTime=$since}",
                    500, progress, 75, "Application: зависания")
    if q1 is None and q2 is None and q3 is None:
        return "unknown", "Не удалось прочитать журнал событий"
    merged = {}
    for q in (q1, q2, q3):
        for e in as_list(q):
            if isinstance(e, dict):
                merged[(e.get("T"), e.get("P"), e.get("I"))] = e
    events = list(merged.values())
    status, text, cats, other_top = classify_events(events)
    for k, v in cats.items():
        for s in v["samples"]:
            logger.info("event [%s] %s", k, s)
        if v["count"]:
            logger.info("event [%s] всего=%s последнее=%s", k, v["count"], v["last"])
    for key, cnt in other_top:
        logger.info("event other: %s x%s", key, cnt)
    dumps, newest = _minidump_info()
    if dumps:
        text += f"; дампов BSOD: {dumps} (последний {newest})"
        logger.info("minidumps: %s, последний %s", dumps, newest)
    _report(progress, 100)
    return status, f"за {days} дн.: " + text

def check_devices(progress=None, cancel=None):
    _report(progress, 15, "проблемные устройства")
    bad = ps_json("@(Get-CimInstance Win32_PnPEntity -EA SilentlyContinue | "
                  "Where-Object { $_.ConfigManagerErrorCode -ne 0 } | "
                  "Select-Object Name,ConfigManagerErrorCode) | ConvertTo-Json -Compress", timeout=180)
    _report(progress, 55, "драйверы")
    drv = ps_json("@(Get-CimInstance Win32_PnPSignedDriver -EA SilentlyContinue | "
                  "Where-Object { $_.DeviceClass -in 'DISPLAY','NET','HDC','SCSIADAPTER','DISKDRIVE','MEDIA' } | "
                  "Select-Object DeviceName,DeviceClass,DriverVersion,DriverDate,DriverProviderName) "
                  "| ConvertTo-Json -Compress -Depth 3", timeout=180)
    if bad is None and drv is None:
        return "unknown", "Нет данных об устройствах"
    bad = as_list(bad)
    real = [d for d in bad if int(d.get("ConfigManagerErrorCode") or 0) != 22]
    disabled = [d for d in bad if int(d.get("ConfigManagerErrorCode") or 0) == 22]
    for d in real:
        logger.info("device problem: %s код %s", d.get("Name"), d.get("ConfigManagerErrorCode"))
    old = []
    for d in as_list(drv):
        date = str(d.get("DriverDate") or "")[:8]
        prov = str(d.get("DriverProviderName") or "")
        if len(date) == 8 and date.isdigit() and "Microsoft" not in prov:
            year = int(date[:4])
            if year and datetime.now().year - year >= 6:
                old.append(f"{d.get('DeviceName')} ({date[:4]})")
    if old:
        logger.info("старые драйверы (>=6 лет): %s", "; ".join(old[:10]))
    _report(progress, 100)
    if real:
        return "error", f"Проблемных устройств: {len(real)} (см. лог)"
    parts = []
    if disabled:
        parts.append(f"отключено: {len(disabled)}")
    if old:
        parts.append(f"старых драйверов: {len(old)}")
    if parts:
        return "warn", ", ".join(parts) + " (см. лог)"
    return "ok", "Проблемных устройств нет"

def check_gpu(progress=None, cancel=None):
    """HAGS (Hardware-accelerated GPU Scheduling): на части GPU даёт микрофризы."""
    _report(progress, 40)
    out = run_ps("(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers' "
                 "-Name HwSchMode -EA SilentlyContinue).HwSchMode", timeout=60).strip()
    _report(progress, 100)
    val = out.splitlines()[-1].strip() if out else ""
    if val == "2":
        return "warn", "HAGS включён — на некоторых GPU вызывает микрофризы (можно отключить, нужна перезагрузка)"
    if val == "1":
        return "ok", "HAGS отключён"
    return "ok", "HAGS не поддерживается/нет данных"

def check_sysmain(progress=None, cancel=None):
    """SysMain (Superfetch): на HDD — частая причина фризов из-за фоновой предвыборки."""
    _report(progress, 30, "служба")
    info = ps_json("Get-Service SysMain -EA SilentlyContinue | Select-Object "
                   "@{n='Status';e={$_.Status.ToString()}},@{n='StartType';e={$_.StartType.ToString()}} "
                   "| ConvertTo-Json -Compress")
    _report(progress, 70, "тип системного диска")
    media = ps_json("@(Get-PhysicalDisk -EA SilentlyContinue | Select-Object -ExpandProperty MediaType) "
                    "| ConvertTo-Json -Compress")
    _report(progress, 100)
    if not isinstance(info, dict):
        return "ok", "Служба SysMain отсутствует"
    st, start = info.get("Status"), info.get("StartType")
    has_hdd = any(str(m) == "HDD" for m in as_list(media))
    if start == "Disabled" or st != "Running":
        return "ok", f"SysMain не активна ({st}/{start})"
    if has_hdd:
        return "warn", "SysMain работает, в системе есть HDD — возможны фризы (можно отключить)"
    return "ok", "SysMain работает (SSD — обычно не мешает)"

def check_startup(progress=None, cancel=None):
    _report(progress, 30, "ключи Run")
    data = ps_json(
        "$run=@(); foreach ($k in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run') { "
        "$p=Get-ItemProperty $k -EA SilentlyContinue; if ($p) { $p.PSObject.Properties | "
        "Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { "
        "$run += [pscustomobject]@{Name=$_.Name; Cmd=[string]$_.Value} } } }; "
        "$sc=@(Get-CimInstance Win32_StartupCommand -EA SilentlyContinue | "
        "Select-Object @{n='Name';e={$_.Name}},@{n='Cmd';e={[string]$_.Command}}); "
        "[pscustomobject]@{Run=$run; Startup=$sc} | ConvertTo-Json -Compress -Depth 4", timeout=120)
    _report(progress, 90)
    if not isinstance(data, dict):
        return "unknown", "Нет данных об автозагрузке"
    seen, items = set(), []
    for it in as_list(data.get("Run")) + as_list(data.get("Startup")):
        key = (str(it.get("Name") or "").lower(), str(it.get("Cmd") or "").lower())
        if key not in seen:
            seen.add(key)
            items.append(it)
    for it in items:
        logger.info("startup: %s -> %s", it.get("Name"), str(it.get("Cmd"))[:160])
    _report(progress, 100)
    n = len(items)
    if n >= 15:
        return "warn", f"{n} записей автозагрузки — отключите лишнее (Диспетчер задач → Автозагрузка)"
    return "ok", f"{n} записей автозагрузки (список в логе)"

_POWER_PLANS = {
    "381b4222-f694-41f0-9685-ff5bb260df2e": "Сбалансированная",
    "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c": "Высокая производительность",
    "a1841308-3541-4fab-bc81-f71556f20b4a": "Экономия энергии",
    "e9a42b02-d5df-448d-aa66-ad3f9c1c9c4b": "Максимальная производительность",
}
_USB_SUB, _USB_SET = "2a737441-1930-4402-8d77-b2bebba308a3", "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"
_PCIE_SUB, _PCIE_SET = "501a4d13-42af-4429-9fd1-a8218c268e20", "ee12f906-d277-404b-b6da-e5fa1a576df5"

def _power_ac_index(sub, setting):
    """Текущий AC-индекс настройки питания: парсим 0xXXXXXXXX (не зависит от локали)."""
    out, _ = run_native(["powercfg", "/q", "SCHEME_CURRENT", sub, setting], timeout=30)
    m = re.findall(r"0x([0-9a-fA-F]{8})", out)
    return int(m[0], 16) if m else None

def check_power(progress=None, cancel=None):
    notes, status = [], "ok"
    _report(progress, 10, "быстрый запуск/ожидание перезагрузки")
    info = ps_json(
        "$hb=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' "
        "-Name HiberbootEnabled -EA SilentlyContinue).HiberbootEnabled; "
        "$rb=(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') "
        "-or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'); "
        "$tz=@(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -EA SilentlyContinue | "
        "Select-Object -ExpandProperty CurrentTemperature); "
        "[pscustomobject]@{FastStartup=$hb; RebootPending=$rb; Thermal=$tz} | ConvertTo-Json -Compress")
    if isinstance(info, dict):
        if info.get("FastStartup") == 1:
            status = "warn"
            notes.append("быстрый запуск ВКЛ (частая причина фризов после выключения)")
        if info.get("RebootPending"):
            status = "warn"
            notes.append("ожидается перезагрузка для обновлений")
        for t in as_list(info.get("Thermal")):
            if isinstance(t, (int, float)) and t > 0:
                c = t / 10.0 - 273.15
                if c >= 90:
                    status = "warn"
                    notes.append(f"перегрев ACPI-зоны: {c:.0f}°C")
    if psutil is not None:
        up_days = (time.time() - psutil.boot_time()) / 86400
        if up_days >= 7:
            status = "warn"
            notes.append(f"аптайм {up_days:.0f} дн. — перезагрузите ПК")
    _report(progress, 40, "схема питания")
    out, _ = run_native(["powercfg", "/getactivescheme"], timeout=30)
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", out)
    if m:
        guid = m.group(1).lower()
        logger.info("power scheme: %s", _POWER_PLANS.get(guid, guid))
        if guid == "a1841308-3541-4fab-bc81-f71556f20b4a":
            status = "warn"
            notes.append("схема «Экономия энергии» (троттлинг)")
    _report(progress, 65, "USB selective suspend")
    usb = _power_ac_index(_USB_SUB, _USB_SET)
    if usb is not None and usb != 0:
        status = "warn"
        notes.append("USB selective suspend ВКЛ (фризы USB/звука)")
    _report(progress, 85, "PCIe ASPM")
    pcie = _power_ac_index(_PCIE_SUB, _PCIE_SET)
    if pcie is not None and pcie != 0:
        status = "warn"
        notes.append("PCIe ASPM ВКЛ (DPC-задержки шины)")
    _report(progress, 100)
    return status, "; ".join(notes) if notes else "Настройки питания в порядке"

def check_windows_update(progress=None, cancel=None):
    _report(progress, 40)
    info = ps_json("Get-Service wuauserv | Select-Object "
                   "@{n='Status';e={$_.Status.ToString()}},@{n='StartType';e={$_.StartType.ToString()}} "
                   "| ConvertTo-Json -Compress")
    _report(progress, 100)
    if not isinstance(info, dict):
        return "unknown", "Не удалось получить статус службы"
    st, start = info.get("Status"), info.get("StartType")
    if start == "Disabled":
        return "error", "Служба ОТКЛЮЧЕНА (обновления не работают)"
    if st == "Running":
        return "ok", "Служба запущена"
    return "ok", f"Остановлена, тип запуска {start} — нормально (запуск по требованию)"

def check_defender(progress=None, cancel=None):
    _report(progress, 40)
    out = run_ps("try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { 'NA' }", timeout=120)
    _report(progress, 100)
    if "True" in out:
        return "ok", "Защита в реальном времени включена"
    if "False" in out:
        return "error", "Защита в реальном времени отключена"
    return "unknown", "Не удалось определить (сторонний антивирус?)"

def check_network(progress=None, cancel=None):
    _report(progress, 20, "адаптеры и пинг")
    data = ps_json(
        "$up=@(Get-NetAdapter -EA SilentlyContinue | Where-Object Status -eq 'Up'); $ping=$false; "
        "if ($up.Count -gt 0) { foreach ($t in '77.88.8.8','8.8.8.8','1.1.1.1') { "
        "if (Test-Connection $t -Count 1 -Quiet -EA SilentlyContinue) { $ping=$true; break } } }; "
        "[pscustomobject]@{Adapters=$up.Count; Internet=$ping} | ConvertTo-Json -Compress", timeout=120)
    _report(progress, 100)
    if not isinstance(data, dict):
        return "unknown", "Не удалось проверить сеть"
    if not data.get("Adapters"):
        return "error", "Нет активных сетевых адаптеров"
    if data.get("Internet"):
        return "ok", "Есть подключение к интернету"
    return "error", "Адаптер активен, но интернет недоступен (пинги не проходят)"

def _image_health():
    out = run_ps("try { (Repair-WindowsImage -Online -CheckHealth).ImageHealthState.ToString() } catch { 'ERR' }",
                 timeout=120)
    return out.strip().splitlines()[-1].strip() if out.strip() else ""

def check_system_files(progress=None, cancel=None):
    """DISM ScanHealth с РЕАЛЬНЫМ прогрессом (dism.exe /English), вердикт — по CheckHealth (enum)."""
    _report(progress, 2, "DISM ScanHealth")
    rc, text = run_stream(["dism", "/Online", "/Cleanup-Image", "/ScanHealth", "/English"],
                          progress=progress, timeout=2400, pct_from=2, pct_to=90, cancel=cancel)
    logger.info("DISM ScanHealth rc=%s tail=%s", rc, text[-400:])
    _report(progress, 93, "итоговое состояние")
    val = _image_health()
    if val not in ("Healthy", "Repairable", "NonRepairable"):
        low = text.lower()
        if "no component store corruption detected" in low:
            val = "Healthy"
        elif "non-repairable" in low or "not repairable" in low:
            val = "NonRepairable"
        elif "repairable" in low:
            val = "Repairable"
    _report(progress, 100)
    if val == "Healthy":
        return "ok", "Повреждений хранилища компонентов не обнаружено"
    if val == "Repairable":
        return "error", "Обнаружены исправимые повреждения (запустите исправление)"
    if val == "NonRepairable":
        return "error", "Хранилище повреждено неисправимо (нужен источник восстановления)"
    return "unknown", "Результат неопределён (см. лог; нужны права администратора)"

def check_temp_files(progress=None, cancel=None):
    total = 0
    dirs = [d for d in temp_dir_candidates() if os.path.isdir(d)]
    for i, d in enumerate(dirs):
        _report(progress, 10 + 80 * i / max(1, len(dirs)), os.path.basename(d) or d)
        for root, _dirs, files in _walk_safe(d):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    mb = total / 2**20
    _report(progress, 100)
    text = f"~{mb:.0f} МБ временных файлов"
    return ("warn", text) if mb > 2048 else ("ok", text)

# ---------- ИСПРАВЛЕНИЯ ----------
# Сигнатура у всех: (progress=None, cancel=None) -> текст результата

def fix_windows_update(progress=None, cancel=None):
    _report(progress, 20)
    info = ps_json("Get-Service wuauserv | Select-Object "
                   "@{n='StartType';e={$_.StartType.ToString()}} | ConvertTo-Json -Compress")
    if isinstance(info, dict) and info.get("StartType") != "Disabled":
        _report(progress, 100)
        return "Служба не отключена — вмешательство не требуется (запустится по требованию)."
    cmds = ["Set-Service wuauserv -StartupType Manual",
            "Start-Service wuauserv -EA SilentlyContinue",
            "Set-Service bits -StartupType Manual -EA SilentlyContinue",
            "Start-Service bits -EA SilentlyContinue",
            "Start-Service cryptsvc -EA SilentlyContinue"]
    for i, c in enumerate(cmds):
        _report(progress, 30 + 60 * i / len(cmds))
        run_ps(c, timeout=120)
    _report(progress, 100)
    return "Тип запуска wuauserv восстановлен (Manual), службы запущены."

def fix_defender(progress=None, cancel=None):
    _report(progress, 30)
    run_ps("Set-MpPreference -DisableRealtimeMonitoring $false -EA SilentlyContinue", timeout=120)
    _report(progress, 70)
    ok = "True" in run_ps("try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { 'NA' }", timeout=120)
    _report(progress, 100)
    if ok:
        return "Защита в реальном времени включена."
    return "Не удалось включить (Tamper Protection/политики). Включите вручную в «Безопасность Windows»."

def _scan_cbs_log():
    p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Logs", "CBS", "CBS.log")
    try:
        with open(p, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 2_000_000))
            data = f.read().decode("utf-8", errors="replace")
        return data.count("Cannot repair member file")
    except OSError:
        return None

def fix_system_files(progress=None, cancel=None):
    """DISM RestoreHealth (прогресс 1–60%) → SFC /scannow (64–96%) → вердикт по CBS.log."""
    _report(progress, 1, "DISM RestoreHealth")
    rc, text = run_stream(["dism", "/Online", "/Cleanup-Image", "/RestoreHealth", "/NoRestart", "/English"],
                          progress=progress, timeout=3600, pct_from=1, pct_to=60, cancel=cancel)
    logger.info("DISM RestoreHealth rc=%s tail=%s", rc, text[-400:])
    _report(progress, 62, "проверка состояния")
    val = _image_health()
    ok = val == "Healthy" or "restore operation completed successfully" in text.lower()
    msg = "DISM: восстановление завершено успешно. " if ok else "DISM: завершилось с замечаниями (см. лог). "
    if cancel is not None and cancel.is_set():
        return msg + "Отменено пользователем."
    _report(progress, 64, "SFC /scannow")
    rc2, text2 = run_stream(["sfc", "/scannow"], progress=progress, timeout=2400,
                            pct_from=64, pct_to=96, cancel=cancel)
    logger.info("SFC rc=%s tail=%s", rc2, text2[-400:])
    _report(progress, 98, "анализ CBS.log")
    bad = _scan_cbs_log()
    if bad is None:
        msg += "SFC выполнен; подробности в %WinDir%\\Logs\\CBS\\CBS.log."
    elif bad == 0:
        msg += "SFC: неисправимых файлов не найдено (по CBS.log)."
    else:
        msg += f"SFC: {bad} записей «Cannot repair» в CBS.log — возможен repair install (обновление поверх)."
    _report(progress, 100)
    return msg

def fix_network(progress=None, cancel=None):
    _report(progress, 15, "flushdns")
    run_native(["ipconfig", "/flushdns"], timeout=60)
    _report(progress, 45, "winsock reset")
    run_native(["netsh", "winsock", "reset"], timeout=120)
    _report(progress, 80, "ip reset")
    run_native(["netsh", "int", "ip", "reset"], timeout=120)
    _report(progress, 100)
    return "Сброс сетевых настроек выполнен. ТРЕБУЕТСЯ перезагрузка."

def fix_memory(progress=None, cancel=None):
    _report(progress, 40)
    out = run_ps("$cs=Get-CimInstance Win32_ComputerSystem; "
                 "if (-not $cs.AutomaticManagedPagefile) { "
                 "Set-CimInstance -InputObject $cs -Property @{AutomaticManagedPagefile=$true}; 'ENABLED' } "
                 "else { 'ALREADY' }", timeout=120)
    _report(progress, 100)
    if "ENABLED" in out:
        return "Автоматическое управление файлом подкачки включено. Перезагрузите ПК."
    if "ALREADY" in out:
        return "Файл подкачки уже управляется системой — изменений не требуется."
    return "Не удалось изменить настройки подкачки (см. лог)."

def fix_power(progress=None, cancel=None):
    """Быстрый запуск OFF + USB selective suspend OFF + PCIe ASPM OFF (на AC). Всё обратимо."""
    msgs = []
    _report(progress, 15, "быстрый запуск")
    out = run_ps("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power'; "
                 "$v=(Get-ItemProperty $k -Name HiberbootEnabled -EA SilentlyContinue).HiberbootEnabled; "
                 "if ($v -eq 1) { Set-ItemProperty $k -Name HiberbootEnabled -Value 0; 'DISABLED' } "
                 "else { 'ALREADY' }", timeout=60)
    msgs.append("Быстрый запуск отключён." if "DISABLED" in out else "Быстрый запуск уже отключён/недоступен.")
    _report(progress, 45, "USB selective suspend OFF")
    _, rc1 = run_native(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", _USB_SUB, _USB_SET, "0"], timeout=30)
    msgs.append("USB selective suspend отключён (AC)." if rc1 == 0 else "USB suspend: не удалось.")
    _report(progress, 70, "PCIe ASPM OFF")
    _, rc2 = run_native(["powercfg", "/setacvalueindex", "SCHEME_CURRENT", _PCIE_SUB, _PCIE_SET, "0"], timeout=30)
    msgs.append("PCIe ASPM отключён (AC)." if rc2 == 0 else "PCIe ASPM: не удалось.")
    _report(progress, 90, "применение схемы")
    run_native(["powercfg", "/setactive", "SCHEME_CURRENT"], timeout=30)
    _report(progress, 100)
    msgs.append("Вернуть: powercfg /setacvalueindex SCHEME_CURRENT <GUID> <GUID> 1.")
    return " ".join(msgs)

def fix_trim(progress=None, cancel=None):
    _report(progress, 30)
    out, _ = run_native(["fsutil", "behavior", "query", "DisableDeleteNotify"], timeout=30)
    m = re.search(r"DisableDeleteNotify\s*=\s*(\d)", out, re.IGNORECASE)
    if m and m.group(1) == "0":
        _report(progress, 100)
        return "TRIM уже включён — изменений не требуется."
    _report(progress, 60)
    out, rc = run_native(["fsutil", "behavior", "set", "DisableDeleteNotify", "0"], timeout=30)
    _report(progress, 100)
    if rc == 0:
        return "TRIM включён (NTFS). Эффект накопительный: фризы SSD уменьшатся со временем."
    return "Не удалось включить TRIM (нужны права администратора)."

def fix_filesystem(progress=None, cancel=None):
    _report(progress, 30, "проверка dirty-бита")
    dirty = _volume_dirty()
    if dirty is False:
        _report(progress, 100)
        return "Том не «грязный» — планирование chkdsk не требуется."
    _report(progress, 60, "chkntfs /c")
    out, rc = run_native(["chkntfs", "/c", _sysdrive()], timeout=60)
    _report(progress, 100)
    if rc == 0:
        return ("Проверка диска (chkdsk) запланирована на следующую загрузку. Перезагрузите ПК "
                "(может занять долго). Отмена: chkntfs /d.")
    return "Не удалось запланировать проверку (нужны права администратора)."

def fix_sysmain(progress=None, cancel=None):
    _report(progress, 30, "остановка SysMain")
    out = run_ps("$s=Get-Service SysMain -EA SilentlyContinue; "
                 "if ($s -and $s.StartType.ToString() -eq 'Disabled') { 'ALREADY' } "
                 "elseif ($s) { Stop-Service SysMain -Force -EA SilentlyContinue; "
                 "Set-Service SysMain -StartupType Disabled; 'DISABLED' } else { 'ABSENT' }", timeout=120)
    _report(progress, 100)
    if "DISABLED" in out:
        return "SysMain остановлена и отключена. Вернуть: Set-Service SysMain -StartupType Automatic; Start-Service SysMain."
    if "ALREADY" in out:
        return "SysMain уже отключена."
    return "Служба SysMain отсутствует."

def fix_gpu(progress=None, cancel=None):
    _report(progress, 40)
    out = run_ps("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers'; "
                 "$v=(Get-ItemProperty $k -Name HwSchMode -EA SilentlyContinue).HwSchMode; "
                 "if ($v -eq 2) { Set-ItemProperty $k -Name HwSchMode -Value 1; 'DISABLED' } "
                 "else { 'ALREADY' }", timeout=60)
    _report(progress, 100)
    if "DISABLED" in out:
        return "HAGS отключён. Перезагрузите ПК (вернуть: HwSchMode=2 или переключатель в Параметрах экрана)."
    return "HAGS уже отключён или не поддерживается — изменений не требуется."

def clean_temp_files(max_age_days=1, progress=None):
    """Только файлы старше N дней, без входа в junction/symlink. (удалено, байт, ошибок)."""
    cutoff = time.time() - max_age_days * 86400
    removed = freed = errors = 0
    dirs = [d for d in temp_dir_candidates() if os.path.isdir(d) and not is_reparse(d)]
    for i, d in enumerate(dirs):
        _report(progress, 5 + 85 * i / max(1, len(dirs)), os.path.basename(d) or d)
        for root, _dirs, files in _walk_safe(d):
            for f in files:
                pth = os.path.join(root, f)
                try:
                    if is_reparse(pth):
                        continue
                    st = os.stat(pth)
                    if st.st_mtime < cutoff:
                        size = st.st_size
                        os.remove(pth)
                        removed += 1
                        freed += size
                except OSError:
                    errors += 1
        for root, dirs2, files in os.walk(d, topdown=False, onerror=lambda e: None):
            if root == d:
                continue
            try:
                if not is_reparse(root) and not os.listdir(root):
                    os.rmdir(root)
            except OSError:
                pass
    _report(progress, 100)
    return removed, freed, errors

def fix_temp_files(progress=None, cancel=None):
    removed, freed, errors = clean_temp_files(1, progress=progress)
    return f"Удалено {removed} файлов (~{freed / 2**20:.0f} МБ), пропущено (заняты/нет доступа): {errors}."

# ---------- МОНИТОР ПОДВИСАНИЙ ----------

def _foreground_proc():
    """Имя процесса активного окна в момент фриза (жертва, помогает понять контекст)."""
    if not IS_WIN or psutil is None:
        return ""
    try:
        import ctypes.wintypes as wt
        u = ctypes.windll.user32
        hwnd = u.GetForegroundWindow()
        pid = wt.DWORD()
        u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return psutil.Process(pid.value).name()
    except Exception:
        return ""

class StallMonitor:
    """Ловит «замирания»: sleep(0.1) фактически длился >= threshold → фризы планировщика.
    CSV: время, длительность, ЦП, ОЗУ, загрузка диска, активное окно, топ-процессы."""

    def __init__(self, threshold=0.5, interval=0.1, log=None, csv_path=None,
                 sleep=time.sleep, clock=time.perf_counter, snapshot=None):
        self.threshold, self.interval = float(threshold), float(interval)
        self.log = log or (lambda m: None)
        self.csv_path = csv_path or os.path.join(LOG_DIR, "stalls.csv")
        self._sleep, self._clock = sleep, clock
        self._snapshot = snapshot or self._default_snapshot
        self._stop = threading.Event()
        self._thread = None
        self.stats = {"stalls": 0, "max": 0.0, "total": 0.0}

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="StallMonitor")
        self._thread.start()
        self.log(f"[МОНИТОР] Запущен: порог {self.threshold:.1f} с, лог: {self.csv_path}")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        s = self.stats
        self.log(f"[МОНИТОР] Остановлен. Подвисаний: {s['stalls']}, макс: {s['max']:.2f} с, "
                 f"суммарно: {s['total']:.1f} с. Отметки времени сверьте с журналом событий.")

    def _default_snapshot(self):
        snap = {"cpu": -1, "ram": -1, "disk": -1, "fg": "", "top": ""}
        if psutil is None:
            return snap
        try:
            snap["cpu"] = psutil.cpu_percent(None)
            snap["ram"] = psutil.virtual_memory().percent
            snap["fg"] = _foreground_proc()
            try:
                io1 = psutil.disk_io_counters()
            except Exception:
                io1 = None
            t1 = time.perf_counter()
            procs = list(psutil.process_iter(["name"]))
            for p in procs:
                try:
                    p.cpu_percent(None)
                except Exception:
                    pass
            time.sleep(0.3)
            dt_ms = max(1.0, (time.perf_counter() - t1) * 1000)
            try:
                io2 = psutil.disk_io_counters()
                if io1 is not None and io2 is not None:
                    busy = ((io2.read_time - io1.read_time) + (io2.write_time - io1.write_time)) / dt_ms * 100
                    snap["disk"] = round(max(0.0, min(100.0, busy)))
            except Exception:
                pass
            ncpu = psutil.cpu_count() or 1
            rows = []
            for p in procs:
                try:
                    rows.append((p.cpu_percent(None) / ncpu, p.info["name"] or "?"))
                except Exception:
                    pass
            rows.sort(reverse=True)
            snap["top"] = "; ".join(f"{n} {c:.0f}%" for c, n in rows[:3] if c >= 1)
        except Exception:
            pass
        return snap

    def _write_row(self, ts, stall, snap):
        try:
            new = not os.path.exists(self.csv_path)
            with open(self.csv_path, "a", newline="", encoding="utf-8") as f:
                w = csv.writer(f, delimiter=";")
                if new:
                    w.writerow(["time", "stall_s", "cpu_pct", "ram_pct", "disk_busy_pct", "foreground", "top_processes"])
                w.writerow([ts, f"{stall:.2f}", snap.get("cpu", -1), snap.get("ram", -1),
                            snap.get("disk", -1), snap.get("fg", ""), snap.get("top", "")])
        except OSError as e:
            logger.warning("stall csv: %s", e)

    def _run(self):
        if psutil is not None:
            try:
                psutil.cpu_percent(None)
            except Exception:
                pass
        while not self._stop.is_set():
            t0 = self._clock()
            self._sleep(self.interval)
            stall = self._clock() - t0 - self.interval
            if stall >= self.threshold and not self._stop.is_set():
                self.stats["stalls"] += 1
                self.stats["max"] = max(self.stats["max"], stall)
                self.stats["total"] += stall
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                snap = self._snapshot()
                self._write_row(ts, stall, snap)
                self.log(f"[МОНИТОР] ПОДВИСАНИЕ {stall:.2f} с в {ts} | "
                         f"ЦП {snap.get('cpu', -1):.0f}%, ОЗУ {snap.get('ram', -1):.0f}%, "
                         f"диск {snap.get('disk', -1)}% | окно: {snap.get('fg', '')} | {snap.get('top', '')}")
# =====================================================================
# НОВОЕ В 1.3.0: вирусы, установленные программы, реестр, hosts,
#               задачи планировщика, точки восстановления
# =====================================================================

# --- 1) Антивирусная проверка: Defender (угрозы, сигнатуры, исключения) + сторонние АВ ---

_SUSP_EXCL_RE = re.compile(
    r"(?i)(^[a-z]:\\?$)|(\\temp(\\|$))|(\\appdata(\\|$))|(\\downloads(\\|$))|(^[a-z]:\\programdata\\?$)")
_SUSP_EXTS = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "scr", "com", "pif", "tmp"}

_VIRUS_PS = (
    "$st=Get-MpComputerStatus -EA SilentlyContinue; $pref=Get-MpPreference -EA SilentlyContinue; "
    "$thr=@(Get-MpThreat -EA SilentlyContinue | Select-Object ThreatName,SeverityID,IsActive); "
    "$det=@(Get-MpThreatDetection -EA SilentlyContinue | Sort-Object InitialDetectionTime -Descending | "
    "Select-Object -First 5 @{n='T';e={if($_.InitialDetectionTime){$_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')}}},ProcessName,ThreatID); "
    "$av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -EA SilentlyContinue | "
    "Select-Object -ExpandProperty displayName); "
    "[pscustomobject]@{SigAge=$st.AntivirusSignatureAge; QuickAge=$st.QuickScanAge; "
    "ExPaths=@($pref.ExclusionPath); ExProc=@($pref.ExclusionProcess); ExExt=@($pref.ExclusionExtension); "
    "Threats=$thr; Detections=$det; AV=$av} | ConvertTo-Json -Compress -Depth 4")

def check_virus(progress=None, cancel=None):
    """Активные угрозы Defender, свежесть сигнатур/сканирований, подозрительные исключения
    (любимый приём малвари — исключить Temp/диск из проверки), конфликт нескольких АВ."""
    _report(progress, 15, "Defender: угрозы и сигнатуры")
    data = ps_json(_VIRUS_PS, timeout=180)
    _report(progress, 70, "анализ")
    if not isinstance(data, dict):
        return "unknown", "Нет данных Defender (сторонний антивирус или нет прав)"
    av = [str(a) for a in as_list(data.get("AV")) if a]
    threats = [t for t in as_list(data.get("Threats")) if isinstance(t, dict)]
    active = [str(t.get("ThreatName") or "?") for t in threats if t.get("IsActive")]
    dets = [d for d in as_list(data.get("Detections")) if isinstance(d, dict)]
    ex_paths = [str(x) for x in as_list(data.get("ExPaths")) if x]
    ex_proc = [str(x) for x in as_list(data.get("ExProc")) if x]
    ex_ext = [str(x) for x in as_list(data.get("ExExt")) if x]
    susp = [x for x in ex_paths if _SUSP_EXCL_RE.search(x)]
    susp += ["." + x.lstrip(".") for x in ex_ext if x.lower().lstrip(".") in _SUSP_EXTS]
    for t in threats:
        logger.info("virus threat: %s active=%s sev=%s", t.get("ThreatName"), t.get("IsActive"), t.get("SeverityID"))
    for d in dets:
        logger.info("virus detection: %s %s", d.get("T"), d.get("ProcessName"))
    for x in susp:
        logger.info("virus suspicious exclusion: %s", x)
    sig, quick = data.get("SigAge"), data.get("QuickAge")
    has_defender = sig is not None or quick is not None or threats or dets
    _report(progress, 100)
    if active:
        return "error", f"АКТИВНЫЕ угрозы: {', '.join(active[:3])} — лечите немедленно (исправление)"
    if susp:
        return "error", f"Подозрительные исключения Defender: {len(susp)} (приём малвари) — см. лог"
    if not has_defender:
        if av:
            return "ok", f"Сторонний антивирус: {', '.join(av[:2])} — журналы смотрите в нём"
        return "unknown", "Антивирус не обнаружен"
    notes, status = [], "ok"
    if isinstance(sig, (int, float)):
        if sig >= 7:
            status = "error"; notes.append(f"сигнатуры устарели на {sig:.0f} дн.")
        elif sig >= 3:
            status = "warn"; notes.append(f"сигнатуры {sig:.0f} дн. не обновлялись")
    if isinstance(quick, (int, float)) and quick >= 14:
        status = "warn" if status == "ok" else status
        notes.append(f"быстрое сканирование не выполнялось {quick:.0f} дн.")
    if dets:
        status = "warn" if status == "ok" else status
        notes.append(f"недавние обнаружения: {len(dets)} (проверьте карантин)")
    if ex_proc:
        status = "warn" if status == "ok" else status
        notes.append(f"исключены процессы: {len(ex_proc)}")
    if len(av) > 1:
        status = "warn" if status == "ok" else status
        notes.append(f"{len(av)} антивируса одновременно — конфликты и фризы")
    base_txt = f"сигнатуры {sig if sig is not None else '?'} дн., скан {quick if quick is not None else '?'} дн. назад"
    return status, (base_txt + "; " + "; ".join(notes)) if notes else (base_txt + " — угроз нет")

def _defender_quick_scan(progress, cancel, pct_from=12.0, pct_to=90.0, timeout=2400):
    """Start-MpScan не даёт процентов — показываем честный индикатор по времени (с подписью)."""
    args = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-Command", "Start-MpScan -ScanType QuickScan"]
    try:
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
    except Exception as e:
        return f"[!] Не удалось запустить сканирование: {e}"
    t0 = time.monotonic()
    while p.poll() is None:
        if cancel is not None and cancel.is_set():
            try:
                p.kill()
            except Exception:
                pass
            return "Сканирование отменено пользователем."
        el = time.monotonic() - t0
        if el > timeout:
            try:
                p.kill()
            except Exception:
                pass
            return "Сканирование превысило таймаут и было остановлено."
        _report(progress, min(pct_to, pct_from + el / 12.0), f"быстрое сканирование, {int(el)} с")
        time.sleep(2)
    return None

def fix_virus(progress=None, cancel=None):
    """Снять подозрительные исключения → обновить сигнатуры → быстрое сканирование → отчёт."""
    msgs = []
    _report(progress, 2, "подозрительные исключения")
    pref = ps_json("$p=Get-MpPreference -EA SilentlyContinue; "
                   "[pscustomobject]@{ExPaths=@($p.ExclusionPath); ExExt=@($p.ExclusionExtension)} "
                   "| ConvertTo-Json -Compress -Depth 3")
    removed = 0
    if isinstance(pref, dict):
        for x in as_list(pref.get("ExPaths")):
            x = str(x)
            if _SUSP_EXCL_RE.search(x):
                run_ps("Remove-MpPreference -ExclusionPath '" + x.replace("'", "''") + "' -EA SilentlyContinue", timeout=60)
                removed += 1
                logger.info("virus fix: снято исключение %s", x)
        for x in as_list(pref.get("ExExt")):
            x = str(x)
            if x.lower().lstrip(".") in _SUSP_EXTS:
                run_ps("Remove-MpPreference -ExclusionExtension '" + x.replace("'", "''") + "' -EA SilentlyContinue", timeout=60)
                removed += 1
    if removed:
        msgs.append(f"Снято подозрительных исключений: {removed}.")
    _report(progress, 8, "обновление сигнатур")
    run_ps("Update-MpSignature -EA SilentlyContinue", timeout=900)
    _report(progress, 12, "быстрое сканирование Defender")
    err = _defender_quick_scan(progress, cancel)
    if err:
        return (" ".join(msgs) + " " + err).strip()
    _report(progress, 94, "результаты сканирования")
    thr = ps_json("@(Get-MpThreat -EA SilentlyContinue | Where-Object IsActive | "
                  "Select-Object -ExpandProperty ThreatName) | ConvertTo-Json -Compress")
    active = [str(t) for t in as_list(thr)]
    _report(progress, 100)
    if active:
        msgs.append("ОБНАРУЖЕНЫ активные угрозы: " + ", ".join(active[:5]) +
                    " — откройте «Безопасность Windows → Защита от вирусов → Журнал защиты» и обезвредьте.")
    else:
        msgs.append("Сканирование завершено: активных угроз нет.")
    return " ".join(msgs)

# --- 2) Установленные программы: PUP/адварь, без издателя, недавние установки (связь с фризами) ---

_APPS_PS = (
    "$keys='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
    "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
    "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; "
    "$apps=@(Get-ItemProperty $keys -EA SilentlyContinue | Where-Object DisplayName | "
    "Select-Object DisplayName,DisplayVersion,Publisher,InstallDate,SystemComponent,UninstallString); "
    "ConvertTo-Json -InputObject $apps -Compress -Depth 3")

_PUP_RE = re.compile(r"(?i)\b(conduit|babylon|ask toolbar|search ?guard|browser ?manager|driverpack|"
                     r"cryptotab|mediaget|globalupdate|crossrider|installcore|softonic|opencandy|amonetize)\b")

def check_installed(progress=None, cancel=None):
    _report(progress, 15, "список программ (Uninstall)")
    apps = ps_json(_APPS_PS, timeout=180)
    _report(progress, 70, "анализ")
    if apps is None:
        return "unknown", "Не удалось прочитать список программ"
    seen, items = set(), []
    for a in as_list(apps):
        if not isinstance(a, dict):
            continue
        if str(a.get("SystemComponent") or "") in ("1", "True"):
            continue
        name = str(a.get("DisplayName") or "").strip()
        if not name:
            continue
        key = (name.lower(), str(a.get("DisplayVersion") or ""))
        if key in seen:
            continue
        seen.add(key)
        items.append(a)
    no_pub = [a for a in items if not str(a.get("Publisher") or "").strip()
              and str(a.get("UninstallString") or "").strip()]
    pup = [a for a in items if _PUP_RE.search(str(a.get("DisplayName") or ""))]
    cutoff = datetime.fromtimestamp(time.time() - 7 * 86400).strftime("%Y%m%d")
    recent = [a for a in items if len(str(a.get("InstallDate") or "")) == 8
              and str(a.get("InstallDate")).isdigit() and str(a.get("InstallDate")) >= cutoff]
    for a in pup:
        logger.info("installed PUP?: %s %s", a.get("DisplayName"), a.get("Publisher"))
    for a in no_pub[:30]:
        logger.info("installed no publisher: %s", a.get("DisplayName"))
    for a in recent:
        logger.info("installed recently (%s): %s", a.get("InstallDate"), a.get("DisplayName"))
    _report(progress, 100)
    status = "ok"
    if pup:
        status = "warn"
    elif len(no_pub) >= 5:
        status = "warn"
    text = (f"{len(items)} программ; без издателя: {len(no_pub)}; похоже на PUP: {len(pup)}; "
            f"новых за 7 дн.: {len(recent)}")
    if recent:
        text += " (если фризы начались недавно — подозревайте новые программы, см. лог)"
    return status, text

# --- 3) Реестр: автозагрузка-малварь, подмена Winlogon, IFEO-хайджеки, политики-блокировки ---

_REG_PS = (
    "$wl=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -EA SilentlyContinue; "
    "$ifeo=@(Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options' -EA SilentlyContinue | "
    "ForEach-Object { $d=(Get-ItemProperty $_.PSPath -Name Debugger -EA SilentlyContinue).Debugger; "
    "if ($d) { [pscustomobject]@{Exe=$_.PSChildName; Dbg=[string]$d} } }); "
    "$pol=@(); foreach ($k in 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',"
    "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System') { "
    "$p=Get-ItemProperty $k -EA SilentlyContinue; if ($p) { foreach ($n in 'DisableTaskMgr','DisableRegistryTools','DisableCMD') { "
    "if ($p.$n) { $pol += [pscustomobject]@{Key=$k; Name=$n} } } } }; "
    "$ai=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows' -Name AppInit_DLLs -EA SilentlyContinue).AppInit_DLLs; "
    "$run=@(); foreach ($k in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run') { "
    "$p=Get-ItemProperty $k -EA SilentlyContinue; if ($p) { $p.PSObject.Properties | "
    "Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { "
    "$run += [pscustomobject]@{Name=$_.Name; Cmd=[string]$_.Value} } } }; "
    "[pscustomobject]@{Shell=[string]$wl.Shell; Userinit=[string]$wl.Userinit; IFEO=$ifeo; "
    "Policies=$pol; AppInit=[string]$ai; Run=$run} | ConvertTo-Json -Compress -Depth 4")

_SUSP_RUN_RE = re.compile(
    r"(?i)(powershell[^ ]*\s+.*(-enc\b|-encodedcommand|-windowstyle\s+hidden|-w\s+hidden))|"
    r"(mshta\s+(http|vbscript|javascript))|(regsvr32.*/i:http)|(rundll32.*javascript)|"
    r"((wscript|cscript).*\.(vbs|js|vbe|jse))|(\\windows\\temp\\)|(\\appdata\\local\\temp\\)|(\\appdata\\roaming\\[^\\]*\.exe)")

_IFEO_SYSTEM = {"taskmgr.exe", "regedit.exe", "cmd.exe", "powershell.exe", "explorer.exe",
                "msconfig.exe", "mmc.exe", "services.exe", "procexp.exe", "procexp64.exe", "autoruns.exe"}

def _run_cmd_path(cmd):
    """Извлекает путь к исполняемому файлу из команды автозагрузки (консервативно)."""
    cmd = str(cmd or "").strip()
    if not cmd:
        return None
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 1 else None
    if re.match(r"(?i)^(rundll32|regsvr32|mshta|wscript|cscript|powershell|cmd)", cmd):
        return None
    m = re.match(r"^([A-Za-z]:\\[^ ]+\.(exe|dll|bat|cmd|vbs|js|scr))(\s|$)", cmd, re.IGNORECASE)
    return m.group(1) if m else None

def check_registry(progress=None, cancel=None):
    _report(progress, 15, "Winlogon / IFEO / политики")
    data = ps_json(_REG_PS, timeout=180)
    _report(progress, 65, "автозагрузка Run")
    if not isinstance(data, dict):
        return "unknown", "Не удалось прочитать реестр (нужны права администратора?)"
    errs, warns = [], []
    shell = str(data.get("Shell") or "").strip()
    if shell and shell.lower() != "explorer.exe":
        errs.append(f"Winlogon Shell подменён: {shell[:60]}")
    userinit = str(data.get("Userinit") or "").strip().rstrip(",").lower()
    sr = os.environ.get("SystemRoot", r"C:\Windows").lower()
    if userinit and userinit not in (sr + "\\system32\\userinit.exe", "c:\\windows\\system32\\userinit.exe"):
        errs.append(f"Winlogon Userinit подменён: {userinit[:60]}")
    for x in as_list(data.get("IFEO")):
        if not isinstance(x, dict):
            continue
        exe = str(x.get("Exe") or "").lower()
        logger.info("registry IFEO debugger: %s -> %s", exe, x.get("Dbg"))
        if exe in _IFEO_SYSTEM:
            errs.append(f"IFEO-хайджек {exe}")
        else:
            warns.append(f"IFEO Debugger: {exe}")
    pol = [p for p in as_list(data.get("Policies")) if isinstance(p, dict)]
    if pol:
        errs.append("политики блокируют системные инструменты: " + ", ".join(str(p.get("Name")) for p in pol))
    ai = str(data.get("AppInit") or "").strip()
    if ai:
        warns.append(f"AppInit_DLLs не пуст: {ai[:60]}")
    susp_run, orphan_run = [], []
    for r in as_list(data.get("Run")):
        if not isinstance(r, dict):
            continue
        cmd = str(r.get("Cmd") or "")
        if _SUSP_RUN_RE.search(cmd):
            susp_run.append(str(r.get("Name")))
            logger.info("registry suspicious Run: %s -> %s", r.get("Name"), cmd[:160])
            continue
        path = _run_cmd_path(cmd)
        if path:
            expanded = os.path.expandvars(path)
            is_win_abs = bool(re.match(r"^[A-Za-z]:[\\/]", expanded)) or expanded.startswith("\\\\")
            if is_win_abs and not os.path.exists(expanded):
                orphan_run.append(str(r.get("Name")))
                logger.info("registry orphan Run: %s -> %s", r.get("Name"), path)
    if susp_run:
        errs.append(f"подозрительная автозагрузка: {len(susp_run)} (см. лог)")
    if orphan_run:
        warns.append(f"битые записи автозагрузки: {len(orphan_run)}")
    _report(progress, 100)
    if errs:
        return "error", "; ".join(errs)
    if warns:
        return "warn", "; ".join(warns)
    return "ok", "Ключевые ветви реестра в порядке"

_FIX_REG_PS = (
    "$done=@(); "
    "foreach ($k in 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',"
    "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System') { "
    "foreach ($n in 'DisableTaskMgr','DisableRegistryTools','DisableCMD') { "
    "if ((Get-ItemProperty $k -Name $n -EA SilentlyContinue).$n) { "
    "Remove-ItemProperty $k -Name $n -EA SilentlyContinue; $done += \"policy:$n\" } } }; "
    "$wl='HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'; "
    "$shell=(Get-ItemProperty $wl -Name Shell -EA SilentlyContinue).Shell; "
    "if ($shell -and $shell -ne 'explorer.exe') { Set-ItemProperty $wl -Name Shell -Value 'explorer.exe'; $done += 'shell' }; "
    "$ui=(Get-ItemProperty $wl -Name Userinit -EA SilentlyContinue).Userinit; "
    "$def=\"$env:SystemRoot\\system32\\userinit.exe,\"; "
    "if ($ui -and $ui -ne $def) { Set-ItemProperty $wl -Name Userinit -Value $def; $done += 'userinit' }; "
    "ConvertTo-Json -InputObject @($done) -Compress")

def fix_registry(progress=None, cancel=None):
    """Снимает политики-блокировки (диспетчер задач/regedit/cmd), возвращает Shell/Userinit.
    IFEO/AppInit/подозрительный Run — только отчёт (удалять вслепую опасно)."""
    _report(progress, 30, "снятие блокировок и восстановление Winlogon")
    done = ps_json(_FIX_REG_PS, timeout=120)
    _report(progress, 100)
    actions = [str(x) for x in as_list(done)]
    if not actions:
        return "Исправимых нарушений не найдено (IFEO/Run/AppInit — см. лог, чистите вручную)."
    human = []
    for a in actions:
        if a.startswith("policy:"):
            human.append("снята блокировка " + a.split(":", 1)[1])
        elif a == "shell":
            human.append("Winlogon Shell возвращён explorer.exe")
        elif a == "userinit":
            human.append("Userinit восстановлен")
    return "Выполнено: " + "; ".join(human) + ". Рекомендуется перезагрузка и повторная проверка."

# --- 4) Файл hosts: блокировка обновлений АВ, фишинговые редиректы, раздутый hosts (фризы DNS) ---

_LOOPBACK = {"127.0.0.1", "0.0.0.0", "::1", "::0"}
_SEC_DOMAINS = ("windowsupdate", "update.microsoft", "download.microsoft", "defender", "mp.microsoft",
                "kaspersky", "drweb", "eset", "avast", "avg.com", "mcafee", "norton", "symantec",
                "bitdefender", "malwarebytes", "virustotal")
_POPULAR_DOMAINS = ("google.", "youtube.", "facebook.", "instagram.", "vk.com", "ok.ru", "sberbank",
                    "gosuslugi", "yandex.", "mail.ru", "apple.com", "paypal.", "binance.", "coinbase")

def _hosts_path():
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")

def check_hosts(progress=None, cancel=None):
    _report(progress, 30, "чтение hosts")
    path = _hosts_path()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError:
        return "ok", "Файл hosts отсутствует (это нормально)"
    entries = []
    for line in content.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            entries.append((parts[0].lower(), [h.lower() for h in parts[1:]]))
    _report(progress, 70, "анализ записей")
    sec_hits, redir_hits = [], []
    for ip, names in entries:
        for n in names:
            if any(d in n for d in _SEC_DOMAINS):
                sec_hits.append(f"{ip} {n}")
            elif ip not in _LOOPBACK and any(n == d or d in n for d in _POPULAR_DOMAINS):
                redir_hits.append(f"{ip} {n}")
    for h in sec_hits + redir_hits:
        logger.info("hosts suspicious: %s", h)
    _report(progress, 100)
    if sec_hits:
        return "error", f"hosts блокирует/подменяет домены обновлений и антивирусов: {len(sec_hits)} (исправление)"
    if redir_hits:
        return "error", f"hosts перенаправляет популярные сайты: {len(redir_hits)} (фишинг? исправление)"
    if len(content) > 100_000 or len(entries) > 2000:
        return "warn", f"hosts раздут: {len(entries)} записей — возможны сетевые подвисания (исправление сбросит)"
    if entries:
        return "ok", f"{len(entries)} записей, подозрительных нет"
    return "ok", "hosts чистый"

_HOSTS_DEFAULT = ("# Copyright (c) 1993-2009 Microsoft Corp.\n"
                  "# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n"
                  "# localhost name resolution is handled within DNS itself.\n"
                  "127.0.0.1       localhost\n"
                  "::1             localhost\n")

def fix_hosts(progress=None, cancel=None):
    """Резервная копия hosts → сброс к стандартному. Откат: вернуть .bak вручную."""
    _report(progress, 30, "резервная копия")
    path = _hosts_path()
    try:
        with open(path, "rb") as f:
            old = f.read()
    except OSError:
        return "Файл hosts отсутствует — сброс не требуется."
    bak = path + ".checkwin-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".bak"
    try:
        with open(bak, "wb") as f:
            f.write(old)
        _report(progress, 70, "сброс hosts")
        with open(path, "w", encoding="ascii", errors="replace") as f:
            f.write(_HOSTS_DEFAULT)
    except OSError as e:
        return f"Не удалось изменить hosts (нужны права администратора): {e}"
    _report(progress, 100)
    return f"hosts сброшен к стандартному. Резервная копия: {os.path.basename(bak)} (рядом с hosts)."

# --- 5) Планировщик задач: персистентность малвари вне ветки Microsoft ---

_TASKS_PS = (
    "$t=@(Get-ScheduledTask -EA SilentlyContinue | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' }); "
    "$out=foreach ($x in $t) { $a=($x.Actions | Select-Object -First 1); "
    "[pscustomobject]@{Name=$x.TaskName; Path=$x.TaskPath; State=$x.State.ToString(); "
    "Exe=[string]$a.Execute; Args=[string]$a.Arguments} }; "
    "ConvertTo-Json -InputObject @($out) -Compress -Depth 3")

def check_tasks(progress=None, cancel=None):
    _report(progress, 20, "задачи планировщика (не Microsoft)")
    tasks = ps_json(_TASKS_PS, timeout=240)
    _report(progress, 75, "анализ действий")
    if tasks is None:
        return "unknown", "Не удалось прочитать планировщик (нужны права администратора?)"
    items = [t for t in as_list(tasks) if isinstance(t, dict)]
    susp = []
    for t in items:
        cmd = (str(t.get("Exe") or "") + " " + str(t.get("Args") or "")).strip()
        if cmd and _SUSP_RUN_RE.search(cmd):
            susp.append(str(t.get("Path")) + str(t.get("Name")))
            logger.info("tasks suspicious: %s%s -> %s", t.get("Path"), t.get("Name"), cmd[:160])
    _report(progress, 100)
    if susp:
        return "error", f"Подозрительные задачи: {len(susp)} (см. лог; удалите через taskschd.msc после проверки)"
    return "ok", f"{len(items)} сторонних задач, подозрительных нет"

# --- 6) Точки восстановления: страховка ПЕРЕД любыми исправлениями ---

_RESTORE_PS = (
    "$pts=@(Get-ComputerRestorePoint -EA SilentlyContinue | Select-Object SequenceNumber,Description,CreationTime); "
    "$cfg=Get-CimInstance -Namespace root/default -ClassName SystemRestoreConfig -EA SilentlyContinue; "
    "[pscustomobject]@{Points=$pts; Interval=$cfg.RPSessionInterval} | ConvertTo-Json -Compress -Depth 3")

def check_restore(progress=None, cancel=None):
    _report(progress, 30, "защита системы и точки")
    data = ps_json(_RESTORE_PS, timeout=120)
    _report(progress, 100)
    if not isinstance(data, dict):
        return "unknown", "Нет данных (нужны права администратора?)"
    if data.get("Interval") == 0:
        return "warn", "Защита системы ОТКЛЮЧЕНА — перед исправлениями нет отката (исправление включит)"
    pts = [p for p in as_list(data.get("Points")) if isinstance(p, dict)]
    if not pts:
        return "warn", "Точек восстановления нет — создайте перед исправлениями (исправление)"
    dates = [str(p.get("CreationTime") or "")[:8] for p in pts]
    dates = [d for d in dates if len(d) == 8 and d.isdigit()]
    if not dates:
        return "ok", f"{len(pts)} точек восстановления"
    last = max(dates)
    age = (datetime.now() - datetime.strptime(last, "%Y%m%d")).days
    if age >= 14:
        return "warn", f"Последняя точка {last[:4]}-{last[4:6]}-{last[6:]} ({age} дн. назад) — обновите"
    return "ok", f"Последняя точка {last[:4]}-{last[4:6]}-{last[6:]}, всего {len(pts)}"

def fix_restore(progress=None, cancel=None):
    _report(progress, 30, "включение защиты системы")
    out = run_ps("try { Enable-ComputerRestore -Drive \"$env:SystemDrive\\\" -EA Stop; "
                 "Checkpoint-Computer -Description 'CHECK_WIN before fixes' -RestorePointType MODIFY_SETTINGS -EA Stop; "
                 "'CREATED' } catch { 'ERR: ' + $_.Exception.Message }", timeout=600)
    _report(progress, 100)
    if "CREATED" in out:
        return "Точка восстановления «CHECK_WIN before fixes» создана. Теперь можно применять исправления."
    logger.info("restore fix: %s", out.strip()[:300])
    return ("Не удалось создать точку (возможно, точка уже создавалась за последние 24 ч, "
            "или служба защищена политикой). Подробности в логе.")
# =====================================================================
# НОВОЕ В 1.4.0: вкладка «Ускорение» — обратимые твики производительности
# =====================================================================

_R_VFX  = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects"
_R_PERS = r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize"
_R_WM   = r"HKCU:\Control Panel\Desktop\WindowMetrics"
_R_DESK = r"HKCU:\Control Panel\Desktop"
_R_BG   = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications"
_R_GCS  = r"HKCU:\System\GameConfigStore"
_R_GDVR = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR"
_R_DSH  = r"HKLM:\SOFTWARE\Policies\Microsoft\Dsh"
_R_DO   = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"
_HP_GUID  = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"   # Высокая производительность
_BAL_GUID = "381b4222-f694-41f0-9685-ff5bb260df2e"   # Сбалансированная

def _reg_get(path, name):
    out = run_ps(f"(Get-ItemProperty '{path}' -Name '{name}' -EA SilentlyContinue).'{name}'", timeout=30)
    return out.strip().splitlines()[-1].strip() if out.strip() else ""

def _reg_set(path, name, value, kind="DWord"):
    val = ("'" + str(value) + "'") if kind == "String" else str(int(value))
    cmd = (f"if (-not (Test-Path '{path}')) {{ New-Item -Path '{path}' -Force | Out-Null }}; "
           f"New-ItemProperty -Path '{path}' -Name '{name}' -Value {val} -PropertyType {kind} -Force | Out-Null; 'OK'")
    return "OK" in run_ps(cmd, timeout=30)

def _reg_del(path, name):
    return "OK" in run_ps(f"Remove-ItemProperty -Path '{path}' -Name '{name}' -EA SilentlyContinue; 'OK'", timeout=30)

def _active_plan():
    out, _ = run_native(["powercfg", "/getactivescheme"], timeout=30)
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", out)
    return m.group(1).lower() if m else ""

def _set_plan(guid):
    _, rc = run_native(["powercfg", "/setactive", guid], timeout=30)
    if rc == 0:
        return True
    out, rc2 = run_native(["powercfg", "-duplicatescheme", guid], timeout=30)
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", out)
    if rc2 == 0 and m:
        _, rc3 = run_native(["powercfg", "/setactive", m.group(1)], timeout=30)
        return rc3 == 0
    return False

def _menudelay_on():
    v = _reg_get(_R_DESK, "MenuShowDelay")
    try:
        return int(v) <= 100
    except (TypeError, ValueError):
        return False

TWEAKS = [
    {"key": "visualfx", "title": "Визуальные эффекты → «Наилучшее быстродействие»",
     "desc": "Отключает тени/анимации/сглаживание (VisualFXSetting=2). Заметно бодрее на слабых ПК и ВМ. Откат: 0 (выбор Windows).",
     "detect": lambda: _reg_get(_R_VFX, "VisualFXSetting") == "2",
     "apply":  lambda: _reg_set(_R_VFX, "VisualFXSetting", 2),
     "revert": lambda: _reg_set(_R_VFX, "VisualFXSetting", 0), "reboot": False},
    {"key": "transparency", "title": "Прозрачность окон → Выкл",
     "desc": "EnableTransparency=0: эффекты акрила/мика грузят GPU. Откат: 1.",
     "detect": lambda: _reg_get(_R_PERS, "EnableTransparency") == "0",
     "apply":  lambda: _reg_set(_R_PERS, "EnableTransparency", 0),
     "revert": lambda: _reg_set(_R_PERS, "EnableTransparency", 1), "reboot": False},
    {"key": "animations", "title": "Анимация сворачивания/разворачивания → Выкл",
     "desc": "MinAnimate=0: окна открываются мгновенно. Откат: 1.",
     "detect": lambda: _reg_get(_R_WM, "MinAnimate") == "0",
     "apply":  lambda: _reg_set(_R_WM, "MinAnimate", "0", "String"),
     "revert": lambda: _reg_set(_R_WM, "MinAnimate", "1", "String"), "reboot": False},
    {"key": "menudelay", "title": "Задержка меню → 50 мс",
     "desc": "MenuShowDelay: по умолчанию 400 мс — меню «тормозят». Откат: 400.",
     "detect": _menudelay_on,
     "apply":  lambda: _reg_set(_R_DESK, "MenuShowDelay", "50", "String"),
     "revert": lambda: _reg_set(_R_DESK, "MenuShowDelay", "400", "String"), "reboot": False},
    {"key": "backgroundapps", "title": "Фоновые приложения UWP → Выкл",
     "desc": "GlobalUserDisabled=1: магазины/почта/виджеты не едят ЦП в фоне. Откат: 0.",
     "detect": lambda: _reg_get(_R_BG, "GlobalUserDisabled") == "1",
     "apply":  lambda: _reg_set(_R_BG, "GlobalUserDisabled", 1),
     "revert": lambda: _reg_set(_R_BG, "GlobalUserDisabled", 0), "reboot": False},
    {"key": "gamedvr", "title": "Game DVR / запись игр → Выкл",
     "desc": "GameDVR_Enabled=0 + AppCaptureEnabled=0: фоновая запись держит GPU-энкодер и даёт микрофризы в играх. Откат: 1.",
     "detect": lambda: _reg_get(_R_GCS, "GameDVR_Enabled") == "0",
     "apply":  lambda: _reg_set(_R_GCS, "GameDVR_Enabled", 0) and _reg_set(_R_GDVR, "AppCaptureEnabled", 0),
     "revert": lambda: _reg_set(_R_GCS, "GameDVR_Enabled", 1) and _reg_set(_R_GDVR, "AppCaptureEnabled", 1),
     "reboot": False},
    {"key": "widgets", "title": "Виджеты Windows 11 → Выкл (политика)",
     "desc": "AllowNewsAndInterests=0: виджеты постоянно висят в памяти и лезут в сеть. Нужен админ. Откат: удаление политики.",
     "detect": lambda: _reg_get(_R_DSH, "AllowNewsAndInterests") == "0",
     "apply":  lambda: _reg_set(_R_DSH, "AllowNewsAndInterests", 0),
     "revert": lambda: _reg_del(_R_DSH, "AllowNewsAndInterests"), "reboot": False},
    {"key": "deliveryopt", "title": "Раздача обновлений другим ПК (P2P) → Выкл",
     "desc": "DODownloadMode=0: Optimization не отдаёт обновления в сеть и не грузит диск. Нужен админ. Откат: удаление политики.",
     "detect": lambda: _reg_get(_R_DO, "DODownloadMode") == "0",
     "apply":  lambda: _reg_set(_R_DO, "DODownloadMode", 0),
     "revert": lambda: _reg_del(_R_DO, "DODownloadMode"), "reboot": False},
    {"key": "powerplan", "title": "Схема питания → «Высокая производительность»",
     "desc": "Убирает троттлинг ЦП. На ноутбуке растёт расход батареи. Откат: «Сбалансированная».",
     "detect": lambda: _active_plan() == _HP_GUID,
     "apply":  lambda: _set_plan(_HP_GUID),
     "revert": lambda: _set_plan(_BAL_GUID), "reboot": False},
]

def tweaks_status(progress=None):
    """[(key, True/False/None)] — применён ли твик сейчас."""
    out = []
    for i, t in enumerate(TWEAKS):
        try:
            on = bool(t["detect"]())
        except Exception:
            on = None
        out.append((t["key"], on))
        _report(progress, 100 * (i + 1) / len(TWEAKS), t["title"])
    return out

def apply_tweaks(keys, revert=False, progress=None, cancel=None):
    """Применить/откатить выбранные твики. Возвращает [(key, ok)]."""
    sel = [t for t in TWEAKS if t["key"] in set(keys)]
    results = []
    for i, t in enumerate(sel):
        if cancel is not None and cancel.is_set():
            break
        _report(progress, 100 * i / max(1, len(sel)), ("Откат: " if revert else "") + t["title"])
        try:
            ok = bool((t["revert"] if revert else t["apply"])())
        except Exception as e:
            logger.info("tweak %s error: %s", t["key"], e)
            ok = False
        results.append((t["key"], ok))
        logger.info("tweak %s %s -> %s", t["key"], "revert" if revert else "apply", ok)
    _report(progress, 100)
    return results

# =====================================================================
# НОВОЕ В 1.5.0 — вся очередь идей:
#  1) winget: обновления программ   2) авто-точка восстановления (GUI)
#  3) DPC/ISR + трасса WPR          4) HTML-отчёт
#  5) загрузка/эффект твиков        6) трей-монитор (pystray, опционально)
#  7) драйверы Windows Update       8) настройки JSON
#  9) тема dark/light + sv-ttk (GUI, опционально)
# =====================================================================

# --- 8) Настройки между запусками ---
SETTINGS_PATH = os.path.join(LOG_DIR, "settings.json")
_DEFAULT_SETTINGS = {"checks": None, "tweaks": None, "threshold": 0.5, "auto_restore": True,
                     "theme": "dark", "perf_before": None, "perf_after": None}

def load_settings():
    try:
        with open(SETTINGS_PATH, encoding="utf-8") as f:
            data = json.load(f)
        out = dict(_DEFAULT_SETTINGS)
        out.update(data if isinstance(data, dict) else {})
        return out
    except (OSError, ValueError):
        return dict(_DEFAULT_SETTINGS)

def save_settings(settings):
    try:
        with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
            json.dump(settings, f, ensure_ascii=False, indent=1)
        return True
    except OSError:
        return False

# --- 1) winget: устаревшие программы ---
def _parse_winget(out):
    items = []
    for line in out.splitlines():
        line = line.rstrip()
        if not line or set(line.strip()) <= {"-", " "}:
            continue
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) >= 4 and parts[-1] in ("winget", "msstore"):
            items.append({"name": parts[0], "id": parts[1], "version": parts[2], "available": parts[3]})
    return items

def check_winget(progress=None, cancel=None):
    _report(progress, 10, "winget upgrade")
    out, rc = run_native(["winget", "upgrade", "--include-unknown", "--accept-source-agreements"], timeout=240)
    _report(progress, 80, "анализ")
    items = _parse_winget(out)
    for it in items:
        logger.info("winget: %s [%s] %s -> %s", it["name"], it["id"], it["version"], it["available"])
    _report(progress, 100)
    if items:
        return "warn", f"{len(items)} программ с обновлениями (список в логе) — обновите"
    if rc == 0:
        return "ok", "Все программы актуальны (winget)"
    return "unknown", "winget недоступен или ошибка"

def fix_winget(progress=None, cancel=None):
    _report(progress, 1, "winget upgrade --all")
    rc, text = run_stream(["winget", "upgrade", "--all", "--silent",
                           "--accept-package-agreements", "--accept-source-agreements"],
                          progress=progress, timeout=3600, pct_from=1, pct_to=98, cancel=cancel)
    logger.info("winget rc=%s tail=%s", rc, text[-400:])
    _report(progress, 100)
    if rc == 0:
        return "Обновление программ завершено (winget)."
    return f"winget завершился с кодом {rc} (часть пакетов могла требовать ручного шага, см. лог)."

# --- 3) DPC/ISR: нагрузка ядра драйверами + трасса WPR для анализа по драйверам ---
_DPC_SNAP = ("Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter \"Name='_Total'\" | "
             "Select-Object PercentDPCTime, PercentInterruptTime, Timestamp_Sys100NS | ConvertTo-Json -Compress")

def compute_dpc(a, b):
    try:
        dt = float(b["Timestamp_Sys100NS"]) - float(a["Timestamp_Sys100NS"])
        if dt <= 0:
            return None
        dpc = (float(b["PercentDPCTime"]) - float(a["PercentDPCTime"])) / dt * 100
        intr = (float(b["PercentInterruptTime"]) - float(a["PercentInterruptTime"])) / dt * 100
        return max(0.0, dpc), max(0.0, intr)
    except (KeyError, TypeError, ValueError):
        return None

def check_dpc(progress=None, cancel=None):
    _report(progress, 15, "снимок 1")
    a = ps_json(_DPC_SNAP, timeout=60)
    for i, p in enumerate((35, 55, 75)):
        _report(progress, p, f"замер {i+1}/3 с")
        time.sleep(1.0)
    _report(progress, 85, "снимок 2")
    b = ps_json(_DPC_SNAP, timeout=60)
    if not isinstance(a, dict) or not isinstance(b, dict):
        return "unknown", "Нет данных счётчиков DPC"
    res = compute_dpc(a, b)
    _report(progress, 100)
    if res is None:
        return "unknown", "Не удалось вычислить DPC"
    dpc, intr = res
    text = f"DPC {dpc:.1f}%, прерывания {intr:.1f}%"
    logger.info("dpc: %.2f%% interrupts: %.2f%%", dpc, intr)
    if dpc >= 15 or intr >= 15:
        return "error", text + " — драйвер грузит ядро (исправление соберёт трассу)"
    if dpc >= 5 or intr >= 5:
        return "warn", text + " — повышенная нагрузка драйверов"
    return "ok", text

def fix_dpc(progress=None, cancel=None):
    """30-с трасса WPR (профиль CPU, включает DPC/ISR) → анализ по драйверам в WPA/LatencyMon."""
    etl = os.path.join(LOG_DIR, "dpc_trace.etl")
    _report(progress, 5, "wpr -start CPU")
    out, rc = run_native(["wpr", "-start", "CPU", "-filemode"], timeout=60)
    if rc != 0:
        return "WPR недоступен. Установите LatencyMon и запустите его во время фриза."
    for i in range(30):
        if cancel is not None and cancel.is_set():
            run_native(["wpr", "-cancel"], timeout=60)
            return "Сбор трассы отменён."
        _report(progress, 5 + 85 * (i + 1) / 30, f"запись трассы {i+1}/30 с")
        time.sleep(1.0)
    _report(progress, 92, "wpr -stop")
    out, rc = run_native(["wpr", "-stop", etl], timeout=300)
    _report(progress, 100)
    if rc == 0:
        return f"Трасса сохранена: {etl}. Откройте в Windows Performance Analyzer (DPC/ISR по драйверам) или LatencyMon."
    return "Не удалось остановить трассу (см. лог)."

# --- 5) Время загрузки и эффект твиков ---
_BOOT_PS = (
    "$ev=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';Id=100} -MaxEvents 10 -EA SilentlyContinue); "
    "$out=foreach ($e in $ev) { [xml]$x=$e.ToXml(); $d=@{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name]=$n.'#text' }; "
    "[pscustomobject]@{T=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Boot=[int]$d['BootTime']; Main=[int]$d['MainPathBootTime']; Post=[int]$d['BootPostBootTime']} }; "
    "ConvertTo-Json -InputObject @($out) -Compress")

def _boot_stats(boots):
    vals = [b.get("Boot") for b in boots if isinstance(b, dict)
            and isinstance(b.get("Boot"), (int, float)) and b.get("Boot") > 0]
    if not vals:
        return None, None
    last = vals[0] / 1000.0
    prev = sorted(vals[1:])
    med = None
    if prev:
        mid = len(prev) // 2
        med = (prev[mid] if len(prev) % 2 else (prev[mid - 1] + prev[mid]) / 2) / 1000.0
    return last, med

def check_boot(progress=None, cancel=None):
    _report(progress, 30, "журнал загрузки")
    boots = as_list(ps_json(_BOOT_PS, timeout=120))
    _report(progress, 100)
    last, med = _boot_stats(boots)
    if last is None:
        return "unknown", "Нет данных о загрузках (журнал Diagnostics-Performance пуст/отключён)"
    for b in boots[:10]:
        logger.info("boot: %s %s мс", b.get("T"), b.get("Boot"))
    text = f"последняя загрузка {last:.0f} с"
    if med:
        text += f", обычно {med:.0f} с"
        if last > max(60.0, med * 1.5):
            return "warn", text + " — загрузка заметно медленнее обычного"
    elif last > 90:
        return "warn", text + " — долгая загрузка"
    return "ok", text

def perf_snapshot():
    """Метрики «до/после» твиков: время загрузки + DPC%."""
    snap = {"boot_s": None, "dpc_pct": None, "t": datetime.now().strftime("%Y-%m-%d %H:%M")}
    try:
        last, _ = _boot_stats(as_list(ps_json(_BOOT_PS, timeout=120)))
        snap["boot_s"] = round(last, 1) if last else None
    except Exception:
        pass
    try:
        a = ps_json(_DPC_SNAP, timeout=60)
        time.sleep(2)
        b = ps_json(_DPC_SNAP, timeout=60)
        r = compute_dpc(a, b) if isinstance(a, dict) and isinstance(b, dict) else None
        if r:
            snap["dpc_pct"] = round(r[0], 2)
    except Exception:
        pass
    return snap

# --- 7) Драйверы через Windows Update + прошивки дисков ---
_WUDRV_PS = (
    "$s=New-Object -ComObject Microsoft.Update.Session; $sr=$s.CreateUpdateSearcher(); "
    "$r=$sr.Search(\"IsInstalled=0 AND Type='Driver'\"); "
    "$u=@($r.Updates | Select-Object Title); ConvertTo-Json -InputObject $u -Compress")

def check_drivers_update(progress=None, cancel=None):
    _report(progress, 20, "поиск драйверов в Windows Update")
    data = ps_json(_WUDRV_PS, timeout=300)
    _report(progress, 80, "прошивки дисков")
    fw = ps_json("@(Get-PhysicalDisk -EA SilentlyContinue | Select-Object FriendlyName, FirmwareVersion) "
                 "| ConvertTo-Json -Compress")
    for d in as_list(fw):
        if isinstance(d, dict):
            logger.info("firmware: %s = %s", d.get("FriendlyName"), d.get("FirmwareVersion"))
    _report(progress, 100)
    if data is None:
        return "unknown", "Не удалось опросить Windows Update"
    ups = [u for u in as_list(data) if isinstance(u, dict)]
    for u in ups:
        logger.info("wu driver: %s", u.get("Title"))
    if ups:
        return "warn", f"{len(ups)} обновлений драйверов в Windows Update (исправление откроет необязательные обновления)"
    return "ok", "Обновлений драйверов в Windows Update нет"

def fix_drivers_update(progress=None, cancel=None):
    _report(progress, 50)
    try:
        os.startfile("ms-settings:windowsupdate-optionalupdates")
        _report(progress, 100)
        return ("Открыты «Необязательные обновления» — отметьте драйверы и установите. "
                "Прошивки SSD обновляйте утилитой производителя (версии в логе).")
    except Exception:
        _report(progress, 100)
        return "Откройте Параметры → Центр обновления → Дополнительные параметры → Необязательные обновления."

# --- 4) HTML-отчёт ---
def read_stalls_csv(limit=200):
    p = os.path.join(LOG_DIR, "stalls.csv")
    try:
        with open(p, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f, delimiter=";"))
        return rows[-limit:]
    except OSError:
        return []

def export_html_report(results, tweaks=(), stalls=(), path=None, perf=None):
    """results=[(key,title,status,text)]; tweaks=[(key,title,on)]; stalls=[dict]; perf={'before':..,'after':..}."""
    def esc(s):
        return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    counts = {"ok": 0, "warn": 0, "error": 0, "unknown": 0}
    colors = {"ok": "#3fb96f", "warn": "#e8a13c", "error": "#e5534b", "unknown": "#8b90a0"}
    rows = []
    for key, title, status, text in results:
        counts[status] = counts.get(status, 0) + 1
        rows.append(f"<tr><td>{esc(title)}</td><td style='color:{colors.get(status, '#fff')}'>"
                    f"{status.upper()}</td><td>{esc(text)}</td></tr>")
    twrows = "".join(f"<tr><td>{esc(t)}</td><td>{'включено' if on else ('выключено' if on is False else '?')}</td></tr>"
                     for _, t, on in tweaks)
    strows = "".join(f"<tr><td>{esc(r.get('time', ''))}</td><td>{esc(r.get('stall_s', ''))}</td>"
                     f"<td>{esc(r.get('cpu_pct', ''))}</td><td>{esc(r.get('ram_pct', ''))}</td>"
                     f"<td>{esc(r.get('disk_busy_pct', ''))}</td><td>{esc(r.get('top_processes', ''))}</td></tr>"
                     for r in stalls)
    perfhtml = ""
    if perf and (perf.get("before") or perf.get("after")):
        perfhtml = ("<h2>Эффект твиков (до/после)</h2><table><tr><th></th><th>Загрузка, с</th><th>DPC, %</th></tr>")
        for label, key in (("До", "before"), ("После", "after")):
            p = perf.get(key) or {}
            perfhtml += f"<tr><td>{label}</td><td>{esc(p.get('boot_s', '—'))}</td><td>{esc(p.get('dpc_pct', '—'))}</td></tr>"
        perfhtml += "</table>"
    html = f"""<!doctype html><html lang='ru'><head><meta charset='utf-8'>
<title>CHECK_WIN отчёт</title><style>
body{{background:#16181f;color:#e8eaf0;font-family:Segoe UI,Arial,sans-serif;margin:24px}}
h1{{color:#4f8cff}} h2{{margin-top:28px}} table{{border-collapse:collapse;width:100%;margin:12px 0}}
td,th{{border:1px solid #2d3345;padding:6px 10px;text-align:left;font-size:14px}}
th{{background:#262a36}} .sum span{{margin-right:18px}}
</style></head><body>
<h1>CHECK_WIN v{APP_VERSION} — отчёт {datetime.now():%Y-%m-%d %H:%M}</h1>
<p class='sum'><span>OK: {counts['ok']}</span><span style='color:#e8a13c'>Внимание: {counts['warn']}</span>
<span style='color:#e5534b'>Ошибки: {counts['error']}</span><span>?: {counts['unknown']}</span></p>
<h2>Диагностика</h2><table><tr><th>Проверка</th><th>Статус</th><th>Результат</th></tr>{''.join(rows)}</table>
<h2>Твики ускорения</h2><table><tr><th>Параметр</th><th>Состояние</th></tr>{twrows}</table>
{perfhtml}
<h2>Подвисания (stalls.csv)</h2><table><tr><th>Время</th><th>Длительность, с</th><th>ЦП, %</th>
<th>ОЗУ, %</th><th>Диск, %</th><th>Топ-процессы</th></tr>{strows}</table>
</body></html>"""
    path = path or os.path.join(LOG_DIR, "report-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path

# --- 6) Трей-монитор (pystray + Pillow — опциональные зависимости) ---
def run_tray(minutes=60.0, threshold=0.5):
    mon = StallMonitor(threshold=threshold, log=lambda m: logger.info(m))
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError:
        print("pystray/Pillow не установлены — консольный режим (pip install pystray pillow).")
        return run_cli(minutes, threshold)
    img = Image.new("RGB", (64, 64), "#16181f")
    d = ImageDraw.Draw(img)
    d.ellipse((8, 8, 56, 56), fill="#4f8cff")
    d.text((22, 22), "CW", fill="#ffffff")
    mon.start()
    stop_ev = threading.Event()
    last_notified = [0]

    def _watch_notify(icon):
        while not stop_ev.is_set():
            if mon.stats["stalls"] > last_notified[0]:
                last_notified[0] = mon.stats["stalls"]
                try:
                    icon.notify(f"Подвисание #{mon.stats['stalls']} (макс {mon.stats['max']:.1f} с)", "CHECK_WIN")
                except Exception:
                    pass
            stop_ev.wait(2)

    def _quit(icon, item):
        stop_ev.set()
        mon.stop()
        icon.stop()

    def _logs(icon, item):
        try:
            os.startfile(LOG_DIR)
        except Exception:
            pass

    def _stats(icon, item):
        try:
            icon.notify(f"Подвисаний: {mon.stats['stalls']}, макс {mon.stats['max']:.2f} с", "CHECK_WIN")
        except Exception:
            pass

    icon = pystray.Icon("CHECK_WIN", img, "CHECK_WIN монитор",
                        menu=pystray.Menu(pystray.MenuItem("Статистика", _stats),
                                          pystray.MenuItem("Открыть логи", _logs),
                                          pystray.MenuItem("Выход", _quit)))
    threading.Thread(target=_watch_notify, args=(icon,), daemon=True).start()
    if minutes > 0:
        threading.Timer(minutes * 60, lambda: _quit(icon, None)).start()
    icon.run()
    mon.stop()
    return mon.stats["stalls"]

# ---------- РЕЕСТР ПРОВЕРОК ----------

CHECKS = [
    ("disk",        "Свободное место на диске C:",        check_disk_space,   None),
    ("memory",      "ОЗУ, коммит, файл подкачки",         check_memory,       fix_memory),
    ("cpu",         "Загрузка ЦП и топ-процессы",         check_cpu_load,     None),
    ("diskhealth",  "Здоровье дисков (SMART)",            check_disk_health,  None),
    ("disklatency", "Латентность диска (фризы)",          check_disk_latency, None),
    ("trim",        "TRIM для SSD",                       check_trim,         fix_trim),
    ("filesystem",  "Файловая система / chkdsk",          check_filesystem,   fix_filesystem),
    ("events",      "Журнал событий: маркеры подвисаний", check_event_log,    None),
    ("devices",     "Устройства и драйверы",              check_devices,      None),
    ("drivers_update", "Драйверы: обновления Windows Update", check_drivers_update, fix_drivers_update),
    ("gpu",         "Планирование GPU (HAGS)",            check_gpu,          fix_gpu),
    ("sysmain",     "SysMain / Superfetch (HDD)",         check_sysmain,      fix_sysmain),
    ("startup",     "Автозагрузка",                       check_startup,      None),
    ("installed",   "Установленные программы",            check_installed,    None),
    ("winget",      "Обновления программ (winget)",       check_winget,       fix_winget),
    ("registry",    "Реестр: малварь и блокировки",       check_registry,     fix_registry),
    ("hosts",       "Файл hosts",                         check_hosts,        fix_hosts),
    ("tasks",       "Задачи планировщика",                check_tasks,        None),
    ("virus",       "Вирусы: Defender и угрозы",          check_virus,        fix_virus),
    ("dpc",         "DPC/ISR: нагрузка драйверов",        check_dpc,          fix_dpc),
    ("power",       "Питание: быстрый запуск, USB, PCIe", check_power,        fix_power),
    ("boot",        "Время загрузки Windows",             check_boot,         None),
    ("wu",          "Служба Windows Update",              check_windows_update, fix_windows_update),
    ("defender",    "Защита Microsoft Defender",          check_defender,     fix_defender),
    ("network",     "Сеть и интернет",                    check_network,      fix_network),
    ("temp",        "Временные файлы",                    check_temp_files,   fix_temp_files),
    ("restore",     "Точки восстановления",               check_restore,      fix_restore),
    ("sysfiles",    "Целостность системных файлов",       check_system_files, fix_system_files),
]

STATUS_LABELS = {
    "ok":      ("OK",       "#2e7d32"),
    "warn":    ("ВНИМАНИЕ", "#ef6c00"),
    "error":   ("ОШИБКА",   "#c62828"),
    "unknown": ("?",        "#616161"),
}

# ---------- CLI ----------

def _make_cli_progress():
    state = {"bucket": -1}
    def cb(pct, note=""):
        b = int(pct) // 10
        if b > state["bucket"] or pct >= 100:
            state["bucket"] = b
            print(f"    {pct:5.1f}% {note}".rstrip(), flush=True)
    return cb

def run_cli(monitor_minutes=0.0, threshold=0.5):
    if monitor_minutes > 0:
        mon = StallMonitor(threshold=threshold, log=lambda m: print(m, flush=True))
        mon.start()
        try:
            time.sleep(monitor_minutes * 60)
        except KeyboardInterrupt:
            pass
        mon.stop()
        return mon.stats["stalls"]
    print(f"CHECK_WIN v{APP_VERSION} — CLI-диагностика ({datetime.now():%Y-%m-%d %H:%M})")
    print(f"Администратор: {'да' if is_admin() else 'НЕТ (часть проверок недоступна)'}")
    problems = 0
    for key, title, fn, _fix in CHECKS:
        print(f"• {title}", flush=True)
        try:
            status, text = fn(progress=_make_cli_progress())
        except Exception as e:
            status, text = "unknown", f"Ошибка: {e}"
        label = STATUS_LABELS.get(status, ("?",))[0]
        print(f"[{label:8}] {title}: {text}", flush=True)
        logger.info("cli %s: %s %s", key, status, text)
        if status in ("warn", "error"):
            problems += 1
    print(f"\nИтого проблем: {problems}. Лог: {os.path.join(LOG_DIR, 'check_win.log')}")
    return problems

# ---------- GUI ----------

# ---------- GUI v1.4: тёмная тема, вкладки «Диагностика / Ускорение / Монитор / Журнал» ----------

# ---------- GUI v1.5: темы dark/light (+sv-ttk), авто-точка восстановления, HTML-отчёт, настройки ----------

def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox, scrolledtext

    PAL = {
        "dark":  {"BG": "#16181f", "CARD": "#1f222c", "CARD2": "#262a36", "FG": "#e8eaf0", "MUT": "#8b90a0",
                  "ACC": "#4f8cff", "OK": "#3fb96f", "WARN": "#e8a13c", "ERR": "#e5534b", "SEL": "#2d3345", "ODD": "#222531"},
        "light": {"BG": "#f3f4f8", "CARD": "#ffffff", "CARD2": "#e8eaf1", "FG": "#1c1e26", "MUT": "#6b7080",
                  "ACC": "#2f6fe4", "OK": "#1f8a4c", "WARN": "#b26a00", "ERR": "#c23b32", "SEL": "#d6e2ff", "ODD": "#f7f8fc"},
    }

    def pbar(pct):
        n = int(round(pct / 20))
        return "▰" * n + "▱" * (5 - n) + f" {pct:.0f}%"

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.settings = load_settings()
            self.title(f"CHECK_WIN v{APP_VERSION}")
            self.geometry("1200x860")
            self.minsize(1060, 720)
            self.ui_queue = queue.Queue()
            self.cancel_event = threading.Event()
            self.monitor = None
            self.last_results = {}
            self.tweak_state = {}
            self._init_style()
            self._build_ui()
            self._apply_saved_selections()
            self.after(100, self._poll)
            self.protocol("WM_DELETE_WINDOW", self._on_close)
            threading.Thread(target=self._refresh_tweaks_worker, daemon=True).start()
            if not is_admin():
                self._log("[!] Нет прав администратора — часть проверок и твиков недоступна.")
                if messagebox.askyesno("Нужны права администратора", "Перезапустить программу от имени администратора?"):
                    if relaunch_as_admin():
                        self._save_and_close()
                        return

        # ---------- стиль / темы ----------
        def _init_style(self):
            theme = self.settings.get("theme", "dark")
            self.P = PAL.get(theme, PAL["dark"])
            P = self.P
            self.configure(bg=P["BG"])
            st = ttk.Style(self)
            try:
                import sv_ttk
                sv_ttk.set_theme(theme)
            except Exception:
                st.theme_use("clam")
            st.configure(".", background=P["BG"], foreground=P["FG"], font=("Segoe UI", 10),
                         borderwidth=0, focusthickness=0)
            st.configure("TFrame", background=P["BG"])
            st.configure("Card.TFrame", background=P["CARD"])
            st.configure("TLabel", background=P["BG"], foreground=P["FG"])
            st.configure("Mut.TLabel", background=P["BG"], foreground=P["MUT"])
            st.configure("H1.TLabel", background=P["BG"], foreground=P["FG"], font=("Segoe UI Semibold", 16))
            st.configure("Stat.TLabel", background=P["BG"], foreground=P["ACC"], font=("Segoe UI Semibold", 26))
            st.configure("TButton", background=P["CARD2"], foreground=P["FG"], padding=(14, 8), relief="flat")
            st.map("TButton", background=[("active", P["SEL"]), ("disabled", P["CARD"])],
                   foreground=[("disabled", P["MUT"])])
            st.configure("Accent.TButton", background=P["ACC"], foreground="#ffffff")
            st.map("Accent.TButton", background=[("active", P["SEL"]), ("disabled", P["CARD"])],
                   foreground=[("disabled", P["MUT"])])
            st.configure("TNotebook", background=P["BG"], borderwidth=0, tabmargins=(8, 6, 8, 0))
            st.configure("TNotebook.Tab", background=P["CARD"], foreground=P["MUT"], padding=(20, 10),
                         font=("Segoe UI Semibold", 10))
            st.map("TNotebook.Tab", background=[("selected", P["CARD2"])], foreground=[("selected", P["FG"])])
            st.configure("Treeview", background=P["CARD"], fieldbackground=P["CARD"], foreground=P["FG"],
                         rowheight=28, borderwidth=0, font=("Segoe UI", 10))
            st.configure("Treeview.Heading", background=P["CARD2"], foreground=P["MUT"],
                         font=("Segoe UI Semibold", 9), relief="flat", padding=(6, 6))
            st.map("Treeview", background=[("selected", P["SEL"])], foreground=[("selected", P["FG"])])
            st.configure("Horizontal.TProgressbar", troughcolor=P["CARD2"], background=P["ACC"],
                         borderwidth=0, thickness=8)
            st.configure("Vertical.TScrollbar", troughcolor=P["BG"], background=P["CARD2"],
                         arrowcolor=P["MUT"], borderwidth=0)
            st.configure("TSpinbox", fieldbackground=P["CARD2"], foreground=P["FG"], insertcolor=P["FG"],
                         arrowcolor=P["MUT"], borderwidth=0)

        def _toggle_theme(self):
            self.settings["theme"] = "light" if self.settings.get("theme", "dark") == "dark" else "dark"
            snap_tv = {i: (list(self.tv.item(i, "values")), self.tv.item(i, "tags")) for i in self.tv.get_children()}
            snap_tw = {i: (list(self.tw.item(i, "values")), self.tw.item(i, "tags")) for i in self.tw.get_children()}
            th = self.thresh_var.get()
            mon_running = self.monitor is not None
            for w in self.winfo_children():
                w.destroy()
            self._init_style()
            self._build_ui()
            for i, (v, tg) in snap_tv.items():
                self.tv.item(i, values=v, tags=tg)
            for i, (v, tg) in snap_tw.items():
                self.tw.item(i, values=v, tags=tg)
            self.thresh_var.set(th)
            if mon_running:
                self.btn_mon.configure(text="⏹  Остановить монитор")
            save_settings(self.settings)
            self._log("Тема: " + self.settings["theme"])

        # ---------- поток-безопасный вывод ----------
        def _log(self, msg):
            logger.info(msg)
            self.ui_queue.put(("log", msg))

        def _ui(self, kind, *args):
            self.ui_queue.put((kind, *args))

        def _poll(self):
            try:
                while True:
                    it = self.ui_queue.get_nowait()
                    k = it[0]
                    if k == "log":
                        ts = datetime.now().strftime("%H:%M:%S")
                        self.log_widget.configure(state="normal")
                        self.log_widget.insert("end", f"[{ts}] {it[1]}\n")
                        self.log_widget.see("end")
                        self.log_widget.configure(state="disabled")
                    elif k == "status":
                        _, key, status, text = it
                        if self.tv.exists(key):
                            label = STATUS_LABELS.get(status, ("?",))[0]
                            v = list(self.tv.item(key, "values"))
                            v[3], v[5] = label, text
                            v[4] = pbar(100) if status != "unknown" else "?"
                            self.tv.item(key, values=v, tags=(status, self._stripe(key)))
                    elif k == "progress":
                        _, key, pct, note = it
                        if self.tv.exists(key):
                            v = list(self.tv.item(key, "values"))
                            v[4] = pbar(pct)
                            v[5] = f"{pct:.0f}% — {note}" if note else f"{pct:.0f}%"
                            self.tv.item(key, values=v)
                    elif k == "tweak":
                        _, key, on = it
                        self.tweak_state[key] = on
                        if self.tw.exists(key):
                            v = list(self.tw.item(key, "values"))
                            v[2] = "включено" if on else ("выключено" if on is False else "?")
                            self.tw.item(key, values=v, tags=("on" if on else "off",))
                    elif k == "overall":
                        self.overall.configure(value=it[1])
                    elif k == "bar":
                        self.status_var.set(it[1])
                    elif k == "busy":
                        state = "disabled" if it[1] else "normal"
                        for b in (self.btn_check, self.btn_fix, self.btn_apply, self.btn_revert):
                            b.configure(state=state)
                        self.btn_cancel.configure(state="normal" if it[1] else "disabled")
            except queue.Empty:
                pass
            if self.monitor:
                s = self.monitor.stats
                self.m_count.configure(text=str(s["stalls"]))
                self.m_max.configure(text=f"{s['max']:.2f} с")
                self.m_total.configure(text=f"{s['total']:.1f} с")
            self.after(100, self._poll)

        def _stripe(self, key):
            keys = [c[0] for c in CHECKS]
            return "odd" if keys.index(key) % 2 else "even"

        # ---------- построение интерфейса ----------
        def _build_ui(self):
            P = self.P
            head = ttk.Frame(self, padding=(16, 12))
            head.pack(fill="x")
            ttk.Label(head, text="CHECK_WIN", style="H1.TLabel").pack(side="left")
            ttk.Label(head, text=f"  v{APP_VERSION} · диагностика, лечение и ускорение Windows 11",
                      style="Mut.TLabel").pack(side="left", padx=8)
            adm = is_admin()
            ttk.Label(head, text="● Администратор" if adm else "● Без прав администратора",
                      foreground=P["OK"] if adm else P["WARN"], background=P["BG"]).pack(side="right", padx=(0, 12))
            ttk.Button(head, text="🌓 Тема", command=self._toggle_theme).pack(side="right")

            self.nb = ttk.Notebook(self)
            self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 8))
            self._build_diag_tab()
            self._build_tweaks_tab()
            self._build_monitor_tab()
            self._build_log_tab()

            bar = ttk.Frame(self, style="Card.TFrame", padding=(12, 6))
            bar.pack(fill="x", side="bottom")
            self.status_var = tk.StringVar(value="Готово к работе.")
            ttk.Label(bar, textvariable=self.status_var, background=P["CARD"], foreground=P["MUT"]).pack(side="left")

        def _build_diag_tab(self):
            P = self.P
            tab = ttk.Frame(self.nb, padding=12)
            self.nb.add(tab, text="  🔍 Диагностика  ")
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=(0, 8))
            self.btn_check = ttk.Button(row, text="Проверить выбранные", style="Accent.TButton", command=self.run_all_checks)
            self.btn_check.pack(side="left", padx=(0, 6))
            self.btn_fix = ttk.Button(row, text="Исправить выбранное", command=self.run_fixes)
            self.btn_fix.pack(side="left", padx=6)
            self.btn_cancel = ttk.Button(row, text="Отмена", command=self.cancel_event.set, state="disabled")
            self.btn_cancel.pack(side="left", padx=6)
            ttk.Button(row, text="Выбрать все", command=lambda: self._sel_all(self.tv, True)).pack(side="left", padx=(16, 2))
            ttk.Button(row, text="Снять все", command=lambda: self._sel_all(self.tv, False)).pack(side="left", padx=2)

            wrap = ttk.Frame(tab, style="Card.TFrame")
            wrap.pack(fill="both", expand=True)
            cols = ("sel", "name", "fix", "status", "progress", "result")
            self.tv = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
            for c, t, w, a in (("sel", "✓", 40, "center"), ("name", "Проверка", 330, "w"),
                               ("fix", "Испр.", 56, "center"), ("status", "Статус", 96, "w"),
                               ("progress", "Прогресс", 130, "w"), ("result", "Результат", 480, "w")):
                self.tv.heading(c, text=t)
                self.tv.column(c, width=w, anchor=a, stretch=(c == "result"))
            vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tv.yview)
            self.tv.configure(yscrollcommand=vsb.set)
            vsb.pack(side="right", fill="y")
            self.tv.pack(fill="both", expand=True)
            for i, (key, title, _c, fix) in enumerate(CHECKS):
                self.tv.insert("", "end", iid=key,
                               values=("☑", title, "да" if fix else "—", "—", "", "не проверялось"),
                               tags=("unknown", "odd" if i % 2 else "even"))
            for s, c in (("ok", P["OK"]), ("warn", P["WARN"]), ("error", P["ERR"]), ("unknown", P["MUT"])):
                self.tv.tag_configure(s, foreground=c)
            self.tv.tag_configure("odd", background=P["CARD"])
            self.tv.tag_configure("even", background=P["ODD"])
            self.tv.bind("<Button-1>", self._toggle_click)
            self.overall = ttk.Progressbar(tab, maximum=100)
            self.overall.pack(fill="x", pady=(8, 0))

        def _build_tweaks_tab(self):
            P = self.P
            tab = ttk.Frame(self.nb, padding=12)
            self.nb.add(tab, text="  ⚡ Ускорение  ")
            ttk.Label(tab, text="Обратимые твики. «Применить» включает выбранные (с замером до/после), "
                                "«Вернуть» возвращает как было.", style="Mut.TLabel").pack(anchor="w", pady=(0, 8))
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=(0, 8))
            ttk.Button(row, text="Обновить состояния",
                       command=lambda: threading.Thread(target=self._refresh_tweaks_worker, daemon=True).start()
                       ).pack(side="left", padx=(0, 6))
            self.btn_apply = ttk.Button(row, text="Применить выбранные", style="Accent.TButton",
                                        command=lambda: self._run_tweaks(False))
            self.btn_apply.pack(side="left", padx=6)
            self.btn_revert = ttk.Button(row, text="Вернуть выбранные", command=lambda: self._run_tweaks(True))
            self.btn_revert.pack(side="left", padx=6)
            ttk.Button(row, text="Выбрать все", command=lambda: self._sel_all(self.tw, True)).pack(side="left", padx=(16, 2))
            ttk.Button(row, text="Снять все", command=lambda: self._sel_all(self.tw, False)).pack(side="left", padx=2)

            wrap = ttk.Frame(tab, style="Card.TFrame")
            wrap.pack(fill="both", expand=True)
            cols = ("sel", "name", "state", "note")
            self.tw = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="browse")
            for c, t, w, a in (("sel", "✓", 40, "center"), ("name", "Параметр", 560, "w"),
                               ("state", "Состояние", 130, "w"), ("note", "Примечание", 160, "w")):
                self.tw.heading(c, text=t)
                self.tw.column(c, width=w, anchor=a, stretch=(c == "name"))
            vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tw.yview)
            self.tw.configure(yscrollcommand=vsb.set)
            vsb.pack(side="right", fill="y")
            self.tw.pack(fill="both", expand=True)
            for t in TWEAKS:
                note = "нужен админ" if t["key"] in ("widgets", "deliveryopt") else ""
                self.tw.insert("", "end", iid=t["key"], values=("☑", t["title"], "?", note), tags=("off",))
            self.tw.tag_configure("on", foreground=P["OK"])
            self.tw.tag_configure("off", foreground=P["MUT"])
            self.tw.bind("<Button-1>", self._toggle_click)
            self.tw.bind("<<TreeviewSelect>>", self._tweak_desc)
            self.desc = tk.Text(tab, height=4, bg=P["CARD"], fg=P["MUT"], insertbackground=P["FG"],
                                relief="flat", font=("Segoe UI", 10), wrap="word", padx=12, pady=10)
            self.desc.pack(fill="x", pady=(8, 0))
            self.desc.insert("end", "Выберите параметр, чтобы увидеть описание и способ отката.")
            self.desc.configure(state="disabled")

        def _build_monitor_tab(self):
            tab = ttk.Frame(self.nb, padding=12)
            self.nb.add(tab, text="  📈 Монитор фризов  ")
            ttk.Label(tab, text="Ловит подвисания и пишет CSV (ЦП, ОЗУ, диск, активное окно, топ-процессы). "
                                "Фоновый режим без окна: Win11Fix.exe --tray 60",
                      style="Mut.TLabel").pack(anchor="w", pady=(0, 12))
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=(0, 16))
            self.btn_mon = ttk.Button(row, text="▶  Запустить монитор", style="Accent.TButton", command=self.toggle_monitor)
            self.btn_mon.pack(side="left")
            ttk.Label(row, text="Порог, с:", style="Mut.TLabel").pack(side="left", padx=(16, 6))
            self.thresh_var = tk.StringVar(value=str(self.settings.get("threshold", 0.5)))
            ttk.Spinbox(row, from_=0.2, to=5.0, increment=0.1, width=6, textvariable=self.thresh_var).pack(side="left")
            stats = ttk.Frame(tab)
            stats.pack(fill="x", pady=8)
            for i, (cap, attr) in enumerate((("Подвисаний", "m_count"), ("Максимум", "m_max"), ("Суммарно", "m_total"))):
                f = ttk.Frame(stats)
                f.grid(row=0, column=i, padx=(0, 48), sticky="w")
                ttk.Label(f, text=cap, style="Mut.TLabel").pack(anchor="w")
                lbl = ttk.Label(f, text="0", style="Stat.TLabel")
                lbl.pack(anchor="w")
                setattr(self, attr, lbl)
            self.m_max.configure(text="0.00 с")
            self.m_total.configure(text="0.0 с")
            ttk.Label(tab, text="Оставьте монитор работать до следующего подвисания, затем сверьте отметки "
                                "stalls.csv с журналом событий. CSV/лог/отчёт — вкладка «Журнал».",
                      style="Mut.TLabel", justify="left").pack(anchor="w", pady=(12, 0))

        def _build_log_tab(self):
            P = self.P
            tab = ttk.Frame(self.nb, padding=12)
            self.nb.add(tab, text="  📜 Журнал  ")
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=(0, 8))
            ttk.Button(row, text="Открыть папку логов", command=self._open_logs).pack(side="left")
            ttk.Button(row, text="Экспорт HTML-отчёта", style="Accent.TButton", command=self._export_report).pack(side="left", padx=6)
            ttk.Button(row, text="Очистить окно", command=self._clear_log).pack(side="left", padx=6)
            self.log_widget = scrolledtext.ScrolledText(tab, bg=P["CARD"], fg=P["FG"], insertbackground=P["FG"],
                                                        relief="flat", font=("Consolas", 9),
                                                        wrap="word", state="disabled", padx=10, pady=8)
            self.log_widget.pack(fill="both", expand=True)

        # ---------- общее ----------
        def _toggle_click(self, event):
            tv = event.widget
            if tv.identify_region(event.x, event.y) != "cell" or tv.identify_column(event.x) != "#1":
                return
            iid = tv.identify_row(event.y)
            if iid:
                v = list(tv.item(iid, "values"))
                v[0] = "☐" if v[0] == "☑" else "☑"
                tv.item(iid, values=v)

        def _sel_all(self, tv, on):
            for iid in tv.get_children():
                v = list(tv.item(iid, "values"))
                v[0] = "☑" if on else "☐"
                tv.item(iid, values=v)

        def _selected(self, tv):
            return [i for i in tv.get_children() if tv.item(i, "values")[0] == "☑"]

        def _apply_saved_selections(self):
            for tv, key in ((self.tv, "checks"), (self.tw, "tweaks")):
                saved = self.settings.get(key)
                if isinstance(saved, list):
                    for iid in tv.get_children():
                        v = list(tv.item(iid, "values"))
                        v[0] = "☑" if iid in saved else "☐"
                        tv.item(iid, values=v)

        def _tweak_desc(self, _e=None):
            sel = self.tw.selection()
            if not sel:
                return
            t = next((x for x in TWEAKS if x["key"] == sel[0]), None)
            if t:
                self.desc.configure(state="normal")
                self.desc.delete("1.0", "end")
                self.desc.insert("end", t["title"] + "\n" + t["desc"])
                self.desc.configure(state="disabled")

        def _open_logs(self):
            try:
                os.startfile(LOG_DIR)
            except Exception:
                messagebox.showinfo("Логи", LOG_DIR)

        def _clear_log(self):
            self.log_widget.configure(state="normal")
            self.log_widget.delete("1.0", "end")
            self.log_widget.configure(state="disabled")

        def _export_report(self):
            results = []
            for k, t, _c, _f in CHECKS:
                s, txt = self.last_results.get(k, ("unknown", "не проверялось"))
                results.append((k, t, s, txt))
            tw = [(t["key"], t["title"], self.tweak_state.get(t["key"])) for t in TWEAKS]
            perf = {"before": self.settings.get("perf_before"), "after": self.settings.get("perf_after")}
            try:
                path = export_html_report(results, tw, read_stalls_csv(), perf=perf)
                self._log("HTML-отчёт: " + path)
                try:
                    os.startfile(path)
                except Exception:
                    pass
            except Exception as e:
                self._log(f"Ошибка отчёта: {e}")

        def toggle_monitor(self):
            if self.monitor is None:
                try:
                    th = float(self.thresh_var.get())
                except ValueError:
                    th = 0.5
                self.settings["threshold"] = th
                self.monitor = StallMonitor(threshold=th, log=self._log)
                self.monitor.start()
                self.btn_mon.configure(text="⏹  Остановить монитор")
            else:
                self.monitor.stop()
                self.monitor = None
                self.btn_mon.configure(text="▶  Запустить монитор")

        # ---------- проверки ----------
        def _progress_cb(self, key, idx, n):
            def cb(pct, note=""):
                self._ui("progress", key, pct, note)
                self._ui("overall", (idx - 1) * 100.0 / n + pct / n)
            return cb

        def run_all_checks(self):
            keys = self._selected(self.tv)
            selected = [c for c in CHECKS if c[0] in keys]
            if not selected:
                messagebox.showinfo("Нечего проверять", "Отметьте галочками хотя бы один пункт.")
                return
            self.cancel_event.clear()
            self._ui("busy", True)
            self._ui("overall", 0)
            self._ui("bar", "Выполняется проверка...")
            threading.Thread(target=self._checks_worker, args=(selected,), daemon=True).start()

        def _checks_worker(self, selected):
            problems = 0
            n = len(selected)
            try:
                for i, (key, title, fn, _fix) in enumerate(selected, start=1):
                    if self.cancel_event.is_set():
                        self._log("Проверка отменена пользователем.")
                        break
                    self._ui("bar", f"[{i}/{n}] {title}")
                    self._ui("progress", key, 0, "проверяется...")
                    self._log(f"Проверка: {title}...")
                    try:
                        status, text = fn(progress=self._progress_cb(key, i, n), cancel=self.cancel_event)
                    except Exception as e:
                        status, text = "unknown", f"Ошибка: {e}"
                    self.last_results[key] = (status, text)
                    self._ui("status", key, status, text)
                    self._log(f"  → {STATUS_LABELS.get(status, ('?',))[0]}: {text}")
                    if status in ("warn", "error"):
                        problems += 1
            finally:
                self._ui("overall", 100)
                self._ui("busy", False)
                self._ui("bar", f"Проверка завершена. Найдено проблем: {problems}.")

        # ---------- исправления + авто-точка восстановления ----------
        def _confirm_fixes(self, selected):
            P = self.P
            dlg = tk.Toplevel(self)
            dlg.title("Подтверждение")
            dlg.configure(bg=P["BG"])
            dlg.transient(self)
            dlg.grab_set()
            dlg.resizable(False, False)
            ttk.Label(dlg, text="Будут выполнены:").pack(anchor="w", padx=16, pady=(14, 4))
            txt = tk.Text(dlg, height=min(10, len(selected) + 1), width=72, bg=P["CARD"], fg=P["FG"],
                          relief="flat", font=("Segoe UI", 10), padx=8, pady=6)
            txt.pack(padx=16)
            txt.insert("end", "\n".join("• " + t for _, t, _ in selected))
            txt.configure(state="disabled")
            ttk.Label(dlg, text="Сеть/питание/HAGS требуют перезагрузки; DISM+SFC и скан Defender — долго.",
                      style="Mut.TLabel").pack(anchor="w", padx=16, pady=6)
            rp = tk.BooleanVar(value=bool(self.settings.get("auto_restore", True)))
            tk.Checkbutton(dlg, text="Создать точку восстановления перед исправлениями", variable=rp,
                           bg=P["BG"], fg=P["FG"], selectcolor=P["CARD2"],
                           activebackground=P["BG"], activeforeground=P["FG"],
                           font=("Segoe UI", 10)).pack(anchor="w", padx=16, pady=(0, 8))
            result = {"ok": False, "rp": False}

            def _ok():
                result["ok"] = True
                result["rp"] = rp.get()
                dlg.destroy()

            def _cancel():
                dlg.destroy()

            bf = ttk.Frame(dlg)
            bf.pack(fill="x", padx=16, pady=(0, 14))
            ttk.Button(bf, text="Продолжить", style="Accent.TButton", command=_ok).pack(side="right", padx=(6, 0))
            ttk.Button(bf, text="Отмена", command=_cancel).pack(side="right")
            dlg.protocol("WM_DELETE_WINDOW", _cancel)
            dlg.update_idletasks()
            x = self.winfo_x() + (self.winfo_width() - dlg.winfo_width()) // 2
            y = self.winfo_y() + (self.winfo_height() - dlg.winfo_height()) // 2
            dlg.geometry(f"+{max(0, x)}+{max(0, y)}")
            self.wait_window(dlg)
            self.settings["auto_restore"] = result["rp"]
            return result["ok"], result["rp"]

        def run_fixes(self):
            keys = self._selected(self.tv)
            selected = [(k, t, f) for k, t, _c, f in CHECKS if k in keys and f]
            if not selected:
                messagebox.showinfo("Нечего исправлять", "У отмеченных пунктов нет автоисправления.")
                return
            ok, make_rp = self._confirm_fixes(selected)
            if not ok:
                return
            self.cancel_event.clear()
            self._ui("busy", True)
            self._ui("overall", 0)
            threading.Thread(target=self._fix_worker, args=(selected, make_rp), daemon=True).start()

        def _fix_worker(self, selected, make_rp):
            n = len(selected) + (1 if make_rp else 0)
            idx = 0
            try:
                if make_rp:
                    idx = 1
                    self._ui("bar", "Создание точки восстановления...")
                    self._log("Создание точки восстановления перед исправлениями...")

                    def rp_cb(p, note=""):
                        self._ui("overall", p / n)
                        self._ui("bar", f"Точка восстановления: {p:.0f}%")

                    try:
                        msg = fix_restore(progress=rp_cb, cancel=self.cancel_event)
                    except Exception as e:
                        msg = f"Ошибка: {e}"
                    self._log("  → " + msg)
                for i, (key, title, fn) in enumerate(selected, start=idx + 1):
                    if self.cancel_event.is_set():
                        self._log("Исправления отменены.")
                        break
                    self._ui("bar", f"[{i}/{n}] Исправление: {title}")
                    self._ui("progress", key, 0, "исправление...")
                    self._log(f"Исправление: {title}...")
                    try:
                        result = fn(progress=self._progress_cb(key, i, n), cancel=self.cancel_event)
                    except Exception as e:
                        result = f"Ошибка: {e}"
                    self._ui("progress", key, 100, "")
                    self._log(f"  → {result}")
            finally:
                self._ui("overall", 100)
                self._ui("busy", False)
                self._ui("bar", "Исправления выполнены. Некоторые требуют перезагрузки.")

        # ---------- твики + замер до/после ----------
        def _refresh_tweaks_worker(self):
            self._log("Обновление состояний твиков...")
            try:
                for key, on in tweaks_status():
                    self._ui("tweak", key, on)
            except Exception as e:
                self._log(f"Ошибка чтения твиков: {e}")

        def _run_tweaks(self, revert):
            keys = self._selected(self.tw)
            if not keys:
                messagebox.showinfo("Нечего применять", "Отметьте параметры галочками.")
                return
            titles = [t["title"] for t in TWEAKS if t["key"] in keys]
            verb = "Вернуть к значениям по умолчанию" if revert else "Применить"
            if not messagebox.askyesno("Подтверждение", f"{verb}:\n\n" + "\n".join("• " + t for t in titles) +
                                       "\n\nБудет выполнен замер «до/после». Продолжить?"):
                return
            self.cancel_event.clear()
            self._ui("busy", True)
            threading.Thread(target=self._tweaks_worker, args=(keys, revert), daemon=True).start()

        def _tweaks_worker(self, keys, revert):
            try:
                self._log("Замер «до»: загрузка и DPC...")
                before = perf_snapshot()
                self.settings["perf_before"] = before
                save_settings(self.settings)

                def cb(pct, note=""):
                    self._ui("overall", pct)
                    self._ui("bar", note)

                res = apply_tweaks(keys, revert=revert, progress=cb, cancel=self.cancel_event)
                for key, ok in res:
                    t = next(x for x in TWEAKS if x["key"] == key)
                    self._log(f"Твик «{t['title']}»: {'OK' if ok else 'не удалось'}")
                self._refresh_tweaks_worker()
                self._log("Замер «после» (время загрузки обновится после следующей перезагрузки)...")
                after = perf_snapshot()
                self.settings["perf_after"] = after
                save_settings(self.settings)
                b, a = before.get("dpc_pct"), after.get("dpc_pct")
                if b is not None and a is not None:
                    self._log(f"DPC до/после: {b}% → {a}%")
            finally:
                self._ui("busy", False)
                self._ui("bar", "Твики обработаны. Эффект — в HTML-отчёте (вкладка «Журнал»).")

        # ---------- закрытие с сохранением настроек ----------
        def _save_and_close(self):
            self.settings["checks"] = self._selected(self.tv)
            self.settings["tweaks"] = self._selected(self.tw)
            try:
                self.settings["threshold"] = float(self.thresh_var.get())
            except (ValueError, AttributeError):
                pass
            save_settings(self.settings)
            if self.monitor:
                self.monitor.stop()
            self.destroy()

        def _on_close(self):
            self._save_and_close()

    App().mainloop()


# ---------- ТОЧКА ВХОДА v1.5 ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CHECK_WIN — диагностика Windows 11 и поиск причин подвисаний")
    parser.add_argument("--cli", action="store_true", help="Проверки в консоли (код возврата = число проблем)")
    parser.add_argument("--monitor", type=float, default=0, metavar="МИНУТ", help="Монитор подвисаний N минут (консоль)")
    parser.add_argument("--threshold", type=float, default=0.5, help="Порог подвисания, с")
    parser.add_argument("--tray", type=float, default=None, metavar="МИНУТ",
                        help="Монитор в трее N минут (0 = бессрочно; нужны pystray+Pillow, иначе консоль)")
    parser.add_argument("--report", action="store_true", help="Прогнать проверки и собрать HTML-отчёт")
    parser.add_argument("--version", action="version", version=APP_VERSION)
    args = parser.parse_args(argv)
    if args.tray is not None:
        return run_tray(args.tray, args.threshold)
    if args.report:
        results = []
        for key, title, fn, _fix in CHECKS:
            try:
                s, t = fn()
            except Exception as e:
                s, t = "unknown", f"Ошибка: {e}"
            results.append((key, title, s, t))
            print(f"[{s:7}] {title}: {t}", flush=True)
        tw = []
        try:
            states = dict(tweaks_status())
            tw = [(t["key"], t["title"], states.get(t["key"])) for t in TWEAKS]
        except Exception:
            pass
        st = load_settings()
        path = export_html_report(results, tw, read_stalls_csv(),
                                  perf={"before": st.get("perf_before"), "after": st.get("perf_after")})
        print("HTML-отчёт:", path)
        return sum(1 for _, _, s, _ in results if s in ("warn", "error"))
    if args.cli or args.monitor > 0:
        return run_cli(args.monitor, args.threshold)
    if not IS_WIN:
        print("GUI доступен только на Windows; запускаю CLI-режим.")
        return run_cli()
    try:
        run_gui()
    except ImportError as e:
        print(f"tkinter недоступен ({e}); запускаю CLI-режим.")
        return run_cli()
    return 0

if __name__ == "__main__":
    sys.exit(main())