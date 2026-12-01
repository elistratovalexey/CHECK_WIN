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

APP_VERSION = "1.7.0"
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
    "$run += [pscustomobject]@{Key=$k; Name=$_.Name; Cmd=[string]$_.Value} } } }; "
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

def _find_orphan_run(run_list):
    """Битые записи Run: путь извлекается, файл отсутствует. Подозрительные не трогаем."""
    out = []
    for r in as_list(run_list):
        if not isinstance(r, dict):
            continue
        cmd = str(r.get("Cmd") or "")
        if _SUSP_RUN_RE.search(cmd):
            continue
        path = _run_cmd_path(cmd)
        if not path:
            continue
        expanded = os.path.expandvars(path)
        is_win_abs = bool(re.match(r"^[A-Za-z]:[\\/]", expanded)) or expanded.startswith("\\\\")
        if is_win_abs and not os.path.exists(expanded):
            key, name = str(r.get("Key") or ""), str(r.get("Name") or "")
            if key and name:
                out.append({"Key": key, "Name": name, "Cmd": cmd})
    return out

def _reg_hive(ps_path):
    up = ps_path.upper()
    if up.startswith("HKCU:"):
        return "HKEY_CURRENT_USER" + ps_path[5:]
    if up.startswith("HKLM:"):
        return "HKEY_LOCAL_MACHINE" + ps_path[5:]
    return ps_path

def _reg_escape(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"')

def _backup_run_entries(entries):
    """Резервная копия удаляемых записей в .reg (UTF-16, импорт двойным кликом)."""
    if not entries:
        return None
    by_key = {}
    for e in entries:
        by_key.setdefault(_reg_hive(e["Key"]), []).append(e)
    lines = ["Windows Registry Editor Version 5.00", ""]
    for key, items in by_key.items():
        lines.append("[" + key + "]")
        for e in items:
            lines.append('"' + _reg_escape(e["Name"]) + '"="' + _reg_escape(e["Cmd"]) + '"')
        lines.append("")
    path = os.path.join(LOG_DIR, "run-backup-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".reg")
    try:
        with open(path, "w", encoding="utf-16") as f:
            f.write("\r\n".join(lines))
        return path
    except OSError:
        return None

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
    """Политики-блокировки + Winlogon + автоочистка битых записей Run (с .reg-бэкапом).
    Подозрительные существующие записи/IFEO/AppInit — только отчёт."""
    msgs = []
    _report(progress, 10, "снятие блокировок и Winlogon")
    done = ps_json(_FIX_REG_PS, timeout=120)
    for a in [str(x) for x in as_list(done)]:
        if a.startswith("policy:"):
            msgs.append("снята блокировка " + a.split(":", 1)[1])
        elif a == "shell":
            msgs.append("Winlogon Shell возвращён explorer.exe")
        elif a == "userinit":
            msgs.append("Userinit восстановлен")
    _report(progress, 40, "поиск битых записей автозагрузки")
    data = ps_json(_REG_PS, timeout=180)
    if not isinstance(data, dict):
        msgs.append("не удалось прочитать Run-ключи")
        orphans = []
    else:
        orphans = _find_orphan_run(data.get("Run"))
    if orphans:
        bak = _backup_run_entries(orphans)
        _report(progress, 60, f"удаление битых записей: {len(orphans)}")
        removed = 0
        for i, e in enumerate(orphans):
            if cancel is not None and cancel.is_set():
                break
            key = e["Key"].replace("'", "''")
            name = e["Name"].replace("'", "''")
            out = run_ps("try { Remove-ItemProperty -Path '" + key + "' -Name '" + name +
                         "' -ErrorAction Stop; 'REMOVED' } catch { 'ERR' }", timeout=30)
            if "REMOVED" in out:
                removed += 1
                logger.info("registry fix: удалена битая запись %s\\%s -> %s", e["Key"], e["Name"], e["Cmd"])
            _report(progress, 60 + 35 * (i + 1) / len(orphans))
        if removed:
            m = f"Удалено битых записей автозагрузки: {removed}"
            if bak:
                m += f" (резервная копия: {os.path.basename(bak)})"
            msgs.append(m)
        else:
            msgs.append("битые записи найдены, но удалить не удалось (нужны права администратора)")
    _report(progress, 100)
    if not msgs:
        return "Исправимых нарушений не найдено (подозрительный Run/IFEO/AppInit — см. лог, чистите вручную)."
    return "Выполнено: " + "; ".join(msgs) + ". Рекомендуется перезагрузка и повторная проверка."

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
    if DRY_RUN:
        return _dry("реестр", f"{path}\\{name} = {value}")
    val = ("'" + str(value) + "'") if kind == "String" else str(int(value))
    cmd = (f"if (-not (Test-Path '{path}')) {{ New-Item -Path '{path}' -Force | Out-Null }}; "
           f"New-ItemProperty -Path '{path}' -Name '{name}' -Value {val} -PropertyType {kind} -Force | Out-Null; 'OK'")
    return "OK" in run_ps(cmd, timeout=30)

def _reg_del(path, name):
    if DRY_RUN:
        return _dry("реестр", f"{path}\\{name} (удаление)")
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
def _set_busy(self, busy):
            state = "disabled" if busy else "normal"
            for b in getattr(self, "_busy_buttons", []):
                try:
                    b.configure(state=state)
                except Exception:
                    pass
            self.btn_cancel.configure(state="normal" if busy else "disabled")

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

# =====================================================================
# НОВОЕ В 1.6.0: вкладка «Деинсталляция» — выборочное удаление программ
# =====================================================================

_APPS_UNINSTALL_PS = (
    "$keys='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
    "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
    "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'; "
    "$apps=@(Get-ItemProperty $keys -EA SilentlyContinue | Where-Object { "
    "$_.DisplayName -and (-not $_.SystemComponent) -and (-not $_.NoRemove) -and (-not $_.ParentKeyName) "
    "-and ($_.UninstallString -or $_.QuietUninstallString) } | "
    "Select-Object DisplayName,DisplayVersion,Publisher,InstallDate,EstimatedSize,WindowsInstaller,"
    "@{n='Key';e={$_.PSChildName}},UninstallString,QuietUninstallString); "
    "ConvertTo-Json -InputObject $apps -Compress -Depth 3")

_GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")

def _parse_uninstall_string(s):
    """'\"C:\\path with spaces\\uninst.exe\" /args' -> (exe, args). Понимает и путь без кавычек."""
    s = str(s or "").strip()
    if not s:
        return None
    if s.startswith('"'):
        end = s.find('"', 1)
        return (s[1:end], s[end + 1:].strip()) if end > 1 else None
    m = re.match(r"^(.*?\.exe)\b(.*)$", s, re.IGNORECASE)
    if m:
        return m.group(1).strip(), m.group(2).strip()
    parts = s.split(None, 1)
    return (parts[0], parts[1] if len(parts) > 1 else "") if parts else None

def _uninstall_command(app):
    """Возвращает (команда, тип). MSI -> msiexec /x /passive; EXE -> штатная команда (интерактив)."""
    key = str(app.get("Key") or "")
    if str(app.get("WindowsInstaller") or "") in ("1", "True") and _GUID_RE.match(key):
        return ["msiexec.exe", "/x", key, "/passive", "/norestart"], "MSI (тихо)"
    quiet = str(app.get("QuietUninstallString") or "").strip()
    raw = quiet or str(app.get("UninstallString") or "").strip()
    if not raw:
        return None, "нет данных"
    parsed = _parse_uninstall_string(raw)
    if not parsed:
        return None, "не разобрана команда"
    exe, args = parsed
    if "msiexec" in exe.lower():
        m = re.search(r"\{[0-9A-Fa-f\-]{36}\}", args)
        if m:
            return ["msiexec.exe", "/x", m.group(0), "/passive", "/norestart"], "MSI (тихо)"
        return None, "MSI без GUID"
    cmd = '"' + exe + '"' + ((" " + args) if args else "")
    return cmd, ("тихая" if quiet else "интерактивная")

def list_uninstallable(progress=None):
    """Список удаляемых программ (без системных компонентов), с готовой командой удаления."""
    _report(progress, 20, "чтение списка программ")
    data = ps_json(_APPS_UNINSTALL_PS, timeout=180)
    _report(progress, 80, "обработка")
    seen, out = set(), []
    for a in as_list(data):
        if not isinstance(a, dict):
            continue
        name = str(a.get("DisplayName") or "").strip()
        if not name:
            continue
        k = (name.lower(), str(a.get("DisplayVersion") or ""))
        if k in seen:
            continue
        seen.add(k)
        item = dict(a)
        item["name"] = name
        item["version"] = str(a.get("DisplayVersion") or "")
        item["publisher"] = str(a.get("Publisher") or "")
        item["cmd"], item["kind"] = _uninstall_command(a)
        size = a.get("EstimatedSize")
        item["size_mb"] = round(size / 1024.0, 1) if isinstance(size, (int, float)) and size > 0 else None
        out.append(item)
    out.sort(key=lambda x: x["name"].lower())
    _report(progress, 100)
    return out

def _run_uninstaller(cmd, timeout=900):
    """Запускает деинсталлятор и ждёт. По таймауту НЕ убивает процесс (можно повредить установку)."""
    try:
        p = subprocess.Popen(cmd, creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
    except Exception as e:
        logger.info("uninstall spawn error: %s", e)
        return -1
    t0 = time.monotonic()
    while p.poll() is None:
        if time.monotonic() - t0 > timeout:
            return -2
        time.sleep(1)
    return p.returncode

def uninstall_apps(apps, progress=None, cancel=None, make_rp=False):
    """Последовательное удаление. Отмена останавливает очередь; текущий деинсталлятор дорабатывает сам."""
    results = []
    n = len(apps) + (1 if make_rp else 0)
    idx = 0
    if make_rp:
        idx = 1
        _report(progress, 0, "точка восстановления")
        try:
            fix_restore(progress=lambda p, note="": _report(progress, p / max(1, n), "точка восстановления"))
        except Exception as e:
            logger.info("uninstall: restore point failed: %s", e)
    for i, app in enumerate(apps, start=idx + 1):
        name = app.get("name") or app.get("DisplayName") or "?"
        if cancel is not None and cancel.is_set():
            results.append((name, False, "отменено (очередь остановлена)"))
            break
        cmd, kind = app.get("cmd"), app.get("kind") or ""
        if cmd is None:
            cmd, kind = _uninstall_command(app)
        if cmd is None:
            results.append((name, False, "нет команды деинсталляции"))
            continue
        _report(progress, (i - 1) * 100.0 / max(1, n), f"деинсталляция ({kind}): {name}")
        rc = _run_uninstaller(cmd)
        if rc == 0:
            results.append((name, True, "OK"))
        elif rc == 3010:
            results.append((name, True, "OK, требуется перезагрузка"))
        elif rc == -2:
            results.append((name, False, "таймаут — завершите деинсталлятор вручную"))
        else:
            results.append((name, False, f"код возврата {rc}"))
        logger.info("uninstall %s rc=%s", name, rc)
    _report(progress, 100)
    return results
# =====================================================================
# v1.7.0: dry-run, службы, автозагрузка+влияние, профили, тренды,
#         очистка диска, хранилище драйверов
# =====================================================================

DRY_RUN = False

def set_dry_run(on):
    global DRY_RUN
    DRY_RUN = bool(on)
    logger.info("dry-run: %s", DRY_RUN)
    return DRY_RUN

def _dry(action, detail=""):
    logger.info("[ПРОБНЫЙ ПРОГОН] %s: %s", action, detail)
    return True

def _q(s):
    return str(s).replace("'", "''")

# --- 1) Аудит сторонних служб ---
_SERVICES_PS = (
    "$out=@(); foreach ($s in @(Get-CimInstance Win32_Service -EA SilentlyContinue | Where-Object { $_.PathName })) { "
    "$p=[string]$s.PathName; $exe=$null; "
    "if ($p -match '^\\s*\"([^\"]+)\"') { $exe=$Matches[1] } elseif ($p -match '^\\s*(.+?\\.exe)') { $exe=$Matches[1] }; "
    "$co=''; if ($exe -and (Test-Path $exe)) { $co=[string](Get-Item $exe -EA SilentlyContinue).VersionInfo.CompanyName }; "
    "$out += [pscustomobject]@{Name=$s.Name; Display=[string]$s.DisplayName; State=[string]$s.State; "
    "Start=[string]$s.StartMode; Exe=[string]$exe; Company=$co; PID=[int]$s.ProcessId} }; "
    "ConvertTo-Json -InputObject $out -Compress -Depth 3")

def list_services(progress=None):
    _report(progress, 15, "службы")
    data = ps_json(_SERVICES_PS, timeout=300)
    sr = os.environ.get("SystemRoot", r"C:\Windows").lower()
    items = []
    for s in as_list(data):
        if not isinstance(s, dict):
            continue
        comp, exe = str(s.get("Company") or ""), str(s.get("Exe") or "")
        if "microsoft" in comp.lower():
            continue
        if not comp and exe.lower().startswith(sr):
            continue
        it = dict(s)
        it.update(name=str(s.get("Name") or ""), display=str(s.get("Display") or ""),
                  state=str(s.get("State") or ""), start=str(s.get("Start") or ""),
                  company=comp, exe=exe, pid=int(s.get("PID") or 0), cpu=None, ram_mb=None)
        items.append(it)
    _report(progress, 60, "ЦП/ОЗУ служб")
    if psutil is not None:
        procs = {}
        for it in items:
            if it["pid"] > 0:
                try:
                    p = psutil.Process(it["pid"]); p.cpu_percent(None); procs[it["pid"]] = p
                except Exception:
                    pass
        time.sleep(1.0)
        n = psutil.cpu_count() or 1
        for it in items:
            p = procs.get(it["pid"])
            if p is None:
                continue
            try:
                it["cpu"] = round(p.cpu_percent(None) / n, 1)
                it["ram_mb"] = round(p.memory_info().rss / 2**20, 1)
            except Exception:
                pass
    items.sort(key=lambda x: (-(x["cpu"] or 0), -(x["ram_mb"] or 0), x["name"].lower()))
    _report(progress, 100)
    return items

def _services_backup(entries):
    path = os.path.join(LOG_DIR, "services-backup-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".json")
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(entries, f, ensure_ascii=False, indent=1)
        return path
    except OSError:
        return None

def set_service_start(name, mode, progress=None):
    cur = ps_json("Get-Service -Name '" + _q(name) + "' -EA SilentlyContinue | Select-Object "
                  "@{n='Start';e={$_.StartType.ToString()}},@{n='State';e={$_.Status.ToString()}} "
                  "| ConvertTo-Json -Compress")
    if isinstance(cur, dict):
        _services_backup([{"name": name, "start": cur.get("Start"), "state": cur.get("State")}])
    if DRY_RUN:
        return _dry("служба", f"{name} → {mode}")
    cmd = "Set-Service -Name '" + _q(name) + "' -StartupType " + mode + " -EA Stop"
    if mode == "Disabled":
        cmd = "Stop-Service -Name '" + _q(name) + "' -Force -EA SilentlyContinue; " + cmd
    out = run_ps("try { " + cmd + "; 'OK' } catch { 'ERR' }", timeout=120)
    logger.info("service %s -> %s : %s", name, mode, out.strip()[:80])
    return "OK" in out

def restore_services_backup(path, progress=None):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return 0
    ok = 0
    for e in as_list(data):
        if isinstance(e, dict) and e.get("name") and e.get("start"):
            if set_service_start(e["name"], e["start"]):
                ok += 1
    return ok

# --- 2) Автозагрузка + влияние ---
_STARTUP_PS = (
    "$run=@(); foreach ($k in 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',"
    "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run') { "
    "$p=Get-ItemProperty $k -EA SilentlyContinue; if ($p) { $p.PSObject.Properties | "
    "Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { "
    "$run += [pscustomobject]@{Key=$k;Name=$_.Name;Cmd=[string]$_.Value;Kind='Run'} } } }; "
    "$fold=@(); foreach ($f in \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\","
    "\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\") { "
    "if (Test-Path $f) { Get-ChildItem $f -File -EA SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | "
    "ForEach-Object { $fold += [pscustomobject]@{Key=$f;Name=$_.Name;Cmd=$_.FullName;Kind='Folder'} } } }; "
    "$ap=@(); foreach ($k in 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run',"
    "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run',"
    "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32',"
    "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder',"
    "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder') { "
    "$p=Get-ItemProperty $k -EA SilentlyContinue; if ($p) { $p.PSObject.Properties | "
    "Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { "
    "$ap += [pscustomobject]@{Key=$k;Name=$_.Name;Bytes=@($_.Value)} } } }; "
    "[pscustomobject]@{Run=$run;Folder=$fold;Approved=$ap} | ConvertTo-Json -Compress -Depth 4")

_IMPACT_PS = (
    "$ev=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';"
    "Id=101,102,103} -MaxEvents 300 -EA SilentlyContinue); "
    "$out=foreach ($e in $ev) { [xml]$x=$e.ToXml(); "
    "$d=@($x.Event.EventData.Data | ForEach-Object { [pscustomobject]@{N=[string]$_.Name; V=[string]$_.'#text'} }); "
    "[pscustomobject]@{Id=[int]$e.Id; D=$d} }; ConvertTo-Json -InputObject $out -Compress -Depth 4")

_AP_BASE = r"\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"

def _approved_key(key, kind):
    if kind == "Folder":
        hive = "HKLM:" if "programdata" in str(key).lower() else "HKCU:"
        return hive + _AP_BASE + r"\StartupFolder"
    if key.upper().startswith("HKCU:"):
        return "HKCU:" + _AP_BASE + r"\Run"
    if "wow6432node" in key.lower():
        return "HKLM:" + _AP_BASE + r"\Run32"
    return "HKLM:" + _AP_BASE + r"\Run"

def _impact_level(total, deg):
    if deg >= 1000 or total >= 3000:
        return "Высокое"
    if deg >= 300 or total >= 1000:
        return "Среднее"
    return "Низкое"

def startup_impact(progress=None):
    """Агрегирует события 101/102/103 → {basename: {total, deg, level, count}}."""
    data = ps_json(_IMPACT_PS, timeout=180)
    agg = {}
    for e in as_list(data):
        if not isinstance(e, dict):
            continue
        d = {}
        for pair in as_list(e.get("D")):
            if isinstance(pair, dict):
                d[str(pair.get("N") or "").replace(" ", "").lower()] = str(pair.get("V") or "")
        name = (d.get("name") or d.get("friendlyname") or "").strip()
        if not name:
            continue
        base = os.path.basename(name.replace("/", "\\")).lower()
        try:
            total = int(float(d.get("totaltime") or 0))
            deg = int(float(d.get("degradationtime") or 0))
        except ValueError:
            continue
        a = agg.setdefault(base, {"total": 0, "deg": 0, "count": 0})
        a["total"] += total; a["deg"] += deg; a["count"] += 1
    for base, a in agg.items():
        a["total"] = a["total"] // max(1, a["count"])
        a["deg"] = a["deg"] // max(1, a["count"])
        a["level"] = _impact_level(a["total"], a["deg"])
    return agg

def list_startup(progress=None):
    _report(progress, 20, "записи автозагрузки")
    data = ps_json(_STARTUP_PS, timeout=180)
    _report(progress, 60, "влияние на загрузку")
    impact = startup_impact()
    approved = {}
    for a in as_list((data or {}).get("Approved") if isinstance(data, dict) else None):
        if isinstance(a, dict):
            approved[(str(a.get("Key") or ""), str(a.get("Name") or ""))] = as_list(a.get("Bytes"))
    items = []
    src = (as_list((data or {}).get("Run")) + as_list((data or {}).get("Folder"))) if isinstance(data, dict) else []
    for r in src:
        if not isinstance(r, dict):
            continue
        key, name, kind = str(r.get("Key") or ""), str(r.get("Name") or ""), str(r.get("Kind") or "Run")
        cmd = str(r.get("Cmd") or "")
        apk = _approved_key(key, kind)
        b = approved.get((apk, name))
        enabled = True if not b else (int(b[0]) in (2, 6))
        path = _run_cmd_path(cmd) if kind == "Run" else cmd
        base = os.path.basename(str(path or cmd).replace("/", "\\")).lower()
        imp = impact.get(base) or {}
        items.append({"key": key, "name": name, "cmd": cmd, "kind": kind, "ap_key": apk,
                      "enabled": enabled, "impact": imp.get("level", "—"),
                      "imp_ms": imp.get("total", 0), "deg_ms": imp.get("deg", 0)})
    order = {"Высокое": 0, "Среднее": 1, "Низкое": 2, "—": 3}
    items.sort(key=lambda x: (order.get(x["impact"], 3), -x["imp_ms"], x["name"].lower()))
    _report(progress, 100)
    return items

def set_startup_enabled(entry, enabled, progress=None):
    key, name = entry.get("ap_key"), entry.get("name")
    if not key or not name:
        return False
    if DRY_RUN:
        return _dry("автозагрузка", f"{name} → {'вкл' if enabled else 'выкл'}")
    b = "2" if enabled else "3"
    cmd = ("if (-not (Test-Path '" + _q(key) + "')) { New-Item -Path '" + _q(key) + "' -Force | Out-Null }; "
           "Set-ItemProperty -Path '" + _q(key) + "' -Name '" + _q(name) + "' "
           "-Value ([byte[]](" + b + ",0,0,0,0,0,0,0,0,0,0,0)) -Type Binary; 'OK'")
    ok = "OK" in run_ps(cmd, timeout=60)
    logger.info("startup %s enabled=%s -> %s", name, enabled, ok)
    return ok

# --- 3) Профили твиков ---
PROFILES = {
    "games":  {"title": "🎮 Игры", "on": ["gamedvr", "visualfx", "transparency", "animations", "menudelay",
                                          "backgroundapps", "widgets", "deliveryopt", "powerplan"], "off": []},
    "office": {"title": "💼 Офис", "on": ["menudelay", "backgroundapps", "deliveryopt", "widgets"],
               "off": ["visualfx", "transparency", "animations", "powerplan", "gamedvr"]},
    "laptop": {"title": "🔋 Ноутбук", "on": ["backgroundapps", "widgets", "deliveryopt", "gamedvr"],
               "off": ["powerplan", "visualfx", "transparency", "animations", "menudelay"]},
}

def apply_profile(key, progress=None, cancel=None):
    prof = PROFILES.get(key)
    if not prof:
        return []
    st = load_settings()
    prev = st.get("profile_prev")
    known = {t["key"] for t in TWEAKS}
    if isinstance(prev, dict):
        _report(progress, 3, "откат предыдущего профиля")
        for k, on in prev.items():
            if k in known:
                apply_tweaks([k], revert=not bool(on))
    st["profile_prev"] = dict(tweaks_status())
    st["profile_active"] = key
    save_settings(st)
    res = []
    if prof["on"]:
        res += apply_tweaks(prof["on"], revert=False,
                            progress=lambda p, n="": _report(progress, 10 + p * 0.5, n), cancel=cancel)
    if prof["off"]:
        res += apply_tweaks(prof["off"], revert=True,
                            progress=lambda p, n="": _report(progress, 60 + p * 0.4, n), cancel=cancel)
    _report(progress, 100)
    return res

def rollback_profile(progress=None, cancel=None):
    st = load_settings()
    prev = st.get("profile_prev")
    if not isinstance(prev, dict):
        return []
    res = []
    for k, on in prev.items():
        res += apply_tweaks([k], revert=not bool(on))
    st["profile_prev"] = None
    st["profile_active"] = None
    save_settings(st)
    _report(progress, 100)
    return res

# --- 4) Тренды ---
HISTORY_PATH = os.path.join(LOG_DIR, "history.json")

def load_history():
    try:
        with open(HISTORY_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []

def record_history(rec, limit=200):
    hist = load_history()
    hist.append(rec)
    hist = hist[-limit:]
    try:
        with open(HISTORY_PATH, "w", encoding="utf-8") as f:
            json.dump(hist, f, ensure_ascii=False, indent=1)
    except OSError:
        pass
    return hist

def spark_chars(values):
    vals = [v for v in values if isinstance(v, (int, float))]
    if not vals:
        return ""
    bars = "▁▂▃▄▅▆▇█"
    mn, mx = min(vals), max(vals)
    rng = (mx - mn) or 1
    return "".join(bars[min(7, int((v - mn) / rng * 7))] for v in vals)

# --- 5) Глубокая очистка диска ---
def _dir_size(path):
    total = 0
    if not path or not os.path.isdir(path):
        return 0
    for root, _d, files in _walk_safe(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total

def _purge_paths(paths, ff=False, older_days=0):
    cutoff = time.time() - older_days * 86400
    removed = freed = 0
    for base in paths:
        if not base or not os.path.isdir(base) or is_reparse(base):
            continue
        roots = []
        if ff:
            try:
                roots = [os.path.join(base, d, "cache2") for d in os.listdir(base)]
            except OSError:
                roots = []
        else:
            roots = [base]
        for root_dir in roots:
            if not os.path.isdir(root_dir) or is_reparse(root_dir):
                continue
            for root, _d, files in _walk_safe(root_dir):
                for f in files:
                    p = os.path.join(root, f)
                    try:
                        if is_reparse(p):
                            continue
                        st = os.stat(p)
                        if st.st_mtime <= cutoff:
                            size = st.st_size
                            os.remove(p)
                            removed += 1
                            freed += size
                    except OSError:
                        pass
    return removed, freed

def cleanup_targets(progress=None):
    sr = os.environ.get("SystemRoot", r"C:\Windows")
    la = os.environ.get("LOCALAPPDATA", "")
    drive = os.environ.get("SystemDrive", "C:") + "\\"
    targets = [
        {"key": "wu", "title": "Кэш обновлений Windows", "method": "wu",
         "paths": [os.path.join(sr, "SoftwareDistribution", "Download")]},
        {"key": "do", "title": "Кэш оптимизации доставки", "method": "do",
         "paths": [os.path.join(sr, "ServiceProfiles", "NetworkService", "AppData", "Local",
                                "Microsoft", "Windows", "DeliveryOptimization", "Cache")]},
        {"key": "temp", "title": "Временные файлы", "method": "files", "paths": temp_dir_candidates()},
        {"key": "recycle", "title": "Корзина", "method": "recycle", "paths": []},
        {"key": "chrome", "title": "Кэш Chrome", "method": "files",
         "paths": [os.path.join(la, "Google", "Chrome", "User Data", "Default", "Cache")]},
        {"key": "edge", "title": "Кэш Edge", "method": "files",
         "paths": [os.path.join(la, "Microsoft", "Edge", "User Data", "Default", "Cache")]},
        {"key": "firefox", "title": "Кэш Firefox", "method": "ff",
         "paths": [os.path.join(la, "Mozilla", "Firefox", "Profiles")]},
        {"key": "winsxs", "title": "Хранилище компонентов (WinSxS)", "method": "dism", "paths": []},
        {"key": "oldwin", "title": "Windows.old — удалит откат системы!", "method": "files",
         "paths": [os.path.join(drive, "Windows.old")], "warn": True},
    ]
    rb = ps_json("$s=(Get-ChildItem '" + drive + "$Recycle.Bin' -Recurse -Force -EA SilentlyContinue | "
                 "Measure-Object Length -Sum).Sum; if (-not $s) { $s=0 }; "
                 "[pscustomobject]@{Bytes=[double]$s} | ConvertTo-Json -Compress")
    rb_bytes = (rb or {}).get("Bytes") or 0 if isinstance(rb, dict) else 0
    for i, t in enumerate(targets):
        _report(progress, 10 + 80 * i / len(targets), t["title"])
        if t["key"] == "recycle":
            size = rb_bytes
        elif t["key"] == "winsxs":
            size = 0
        else:
            size = sum(_dir_size(p) for p in t["paths"])
        t["size_mb"] = round(size / 2**20, 1)
    _report(progress, 100)
    return targets

def run_cleanup(keys, progress=None, cancel=None):
    targets = {t["key"]: t for t in cleanup_targets()}
    sel = [targets[k] for k in keys if k in targets]
    res = []
    n = max(1, len(sel))
    for i, t in enumerate(sel):
        if cancel is not None and cancel.is_set():
            break
        _report(progress, 100 * i / n, t["title"])
        before = t.get("size_mb") or 0
        if DRY_RUN:
            _dry("очистка", t["title"])
            res.append((t["title"], 0.0, f"[проба] будет очищено ~{before:.0f} МБ"))
            continue
        freed, note = None, ""
        m = t["method"]
        if m == "wu":
            run_ps("Stop-Service wuauserv,bits -Force -EA SilentlyContinue", timeout=180)
            r, f = _purge_paths(t["paths"])
            run_ps("Start-Service wuauserv,bits -EA SilentlyContinue", timeout=180)
            freed, note = f / 2**20, f"удалено файлов: {r}"
        elif m == "do":
            run_ps("Delete-DeliveryOptimizationCache -Force -EA SilentlyContinue", timeout=300)
            r, f = _purge_paths(t["paths"])
            freed, note = f / 2**20, f"удалено файлов: {r}"
        elif m == "recycle":
            run_ps("Clear-RecycleBin -Force -EA SilentlyContinue", timeout=600)
            freed, note = before, "корзина очищена"
        elif m == "dism":
            rc, _txt = run_stream(["dism", "/Online", "/Cleanup-Image", "/StartComponentCleanup", "/English"],
                                  timeout=3600, cancel=cancel,
                                  progress=lambda p, nt="": _report(progress, 100 * i / n + p / n, "WinSxS"))
            note = "DISM завершён" if rc == 0 else f"DISM код {rc}"
        else:
            r, f = _purge_paths(t["paths"], ff=(m == "ff"))
            freed, note = f / 2**20, f"удалено файлов: {r}"
        res.append((t["title"], freed, note))
        logger.info("cleanup %s freed=%s %s", t["key"], freed, note)
    _report(progress, 100)
    return res

# --- 6) Хранилище драйверов ---
_DRIVERS_PS = (
    "@(Get-WindowsDriver -Online -EA SilentlyContinue | Select-Object Driver,OriginalFileName,ProviderName,"
    "ClassName,@{n='Date';e={if($_.Date){$_.Date.ToString('yyyy-MM-dd')}}},Version,BootCritical) "
    "| ConvertTo-Json -Compress -Depth 3")

def _ver_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:4]) or (0,)

def list_driver_packages(progress=None):
    _report(progress, 30, "пакеты драйверов")
    data = ps_json(_DRIVERS_PS, timeout=300)
    items = [d for d in as_list(data) if isinstance(d, dict) and d.get("Driver")]
    groups = {}
    for d in items:
        base = os.path.basename(str(d.get("OriginalFileName") or "").replace("/", "\\")).lower()
        k = (str(d.get("ProviderName") or "").lower(), str(d.get("ClassName") or "").lower(), base)
        groups.setdefault(k, []).append(d)
    for _k, group in groups.items():
        group.sort(key=lambda d: (str(d.get("Date") or ""), _ver_tuple(d.get("Version"))), reverse=True)
        for i, d in enumerate(group):
            d["old"] = bool(i > 0 and len(group) > 1 and not d.get("BootCritical"))
            d["name"] = str(d.get("Driver"))
            d["provider"] = str(d.get("ProviderName") or "")
            d["cls"] = str(d.get("ClassName") or "")
            d["date"] = str(d.get("Date") or "")
            d["version"] = str(d.get("Version") or "")
            d["critical"] = bool(d.get("BootCritical"))
    items.sort(key=lambda d: (not d.get("old"), d["provider"].lower(), d["name"]))
    _report(progress, 100)
    return items

def remove_driver_packages(names, progress=None, cancel=None):
    backup = os.path.join(LOG_DIR, "driver-backup-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
    res = []
    n = max(1, len(names))
    for i, name in enumerate(names):
        if cancel is not None and cancel.is_set():
            break
        _report(progress, 100 * i / n, f"драйвер {name}")
        if DRY_RUN:
            _dry("драйвер", f"удаление {name}")
            res.append((name, True, "[проба] будет удалён"))
            continue
        try:
            os.makedirs(backup, exist_ok=True)
            run_native(["pnputil", "/export-driver", name, backup], timeout=300)
        except OSError:
            pass
        out, rc = run_native(["pnputil", "/delete-driver", name], timeout=300)
        ok = rc in (0, 3010)
        note = "удалён" if rc == 0 else ("удалён, нужна перезагрузка" if rc == 3010 else "используется/отказано")
        res.append((name, ok, note))
        logger.info("driver %s rc=%s %s", name, rc, out.strip()[:120])
    _report(progress, 100)
    return res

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
            APP_ICON_B64 = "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"

            # в App.__init__ после super().__init__():
            try:
                self.iconphoto(True, tk.PhotoImage(data=APP_ICON_B64))
            except Exception:
                pass

            self.settings = load_settings()
            self.title(f"CHECK_WIN v{APP_VERSION}")
            self.geometry("1200x860")
            self.minsize(1060, 720)
            self.ui_queue = queue.Queue()
            self.cancel_event = threading.Event()
            self.monitor = None
            self.last_results = {}
            self.tweak_state = {}
            self._busy_buttons = []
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
            st.configure("Danger.TButton", background=P["ERR"], foreground="#ffffff")
            st.map("Danger.TButton", background=[("active", P["SEL"]), ("disabled", P["CARD"])],
                   foreground=[("disabled", P["MUT"])])
            st.configure("TEntry", fieldbackground=P["CARD2"], foreground=P["FG"],
                         insertcolor=P["FG"], borderwidth=0)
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
                    elif k == "apps":
                        self._rebuild_app_rows()
                    elif k == "overall":
                        self.overall.configure(value=it[1])
                    elif k == "bar":
                        self.status_var.set(it[1])
                    elif k == "busy":
                        for b in (self.btn_check, self.btn_fix, self.btn_apply, self.btn_revert,
                                  self.btn_uninstall, self.btn_apps_refresh):
                            b.configure(state=state)
                        self.btn_cancel.configure(state="normal" if it[1] else "disabled")
                                        elif k == "services":
                        self._rebuild_services()
                    elif k == "startup":
                        self._rebuild_startup()
                    elif k == "cleanup":
                        self._rebuild_cleanup()
                    elif k == "drivers":
                        self._rebuild_drivers()
                    elif k == "history":
                        self._draw_trends()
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
            self.dry_var = tk.BooleanVar(value=False)
            tk.Checkbutton(head, text="🧪 Пробный прогон", variable=self.dry_var, command=self._toggle_dry,
                           bg=P["BG"], fg=P["WARN"], selectcolor=P["CARD2"],
                           activebackground=P["BG"], activeforeground=P["FG"],
                           font=("Segoe UI", 10)).pack(side="right", padx=(0, 10))

            self.nb = ttk.Notebook(self)
            self.nb.pack(fill="both", expand=True, padx=12, pady=(0, 8))
            self._build_diag_tab()
            self._build_tweaks_tab()
            self._build_uninstall_tab()
            self._build_services_tab()
            self._build_startup_tab()
            self._build_cleanup_tab()
            self._build_trends_tab()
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

        # ---------- вкладка «Деинсталляция» ----------
        def _build_uninstall_tab(self):
            P = self.P
            self.apps_cache = []
            self._app_sort = ("name", False)
            tab = ttk.Frame(self.nb, padding=12)
            self.nb.add(tab, text="  🗑 Деинсталляция  ")
            top = ttk.Frame(tab)
            top.pack(fill="x", pady=(0, 8))
            self.btn_apps_refresh = ttk.Button(top, text="Обновить список",
                                               command=lambda: threading.Thread(target=self._refresh_apps_worker, daemon=True).start())
            self.btn_apps_refresh.pack(side="left")
            self.btn_uninstall = ttk.Button(top, text="Деинсталлировать выбранные", style="Danger.TButton",
                                            command=self.run_uninstall)
            self.btn_uninstall.pack(side="left", padx=6)
            ttk.Button(top, text="Выбрать все", command=lambda: self._sel_all(self.uv, True)).pack(side="left", padx=(16, 2))
            ttk.Button(top, text="Снять все", command=lambda: self._sel_all(self.uv, False)).pack(side="left", padx=2)
            ttk.Label(top, text="Поиск:", style="Mut.TLabel").pack(side="left", padx=(16, 6))
            self.app_search = tk.StringVar()
            ttk.Entry(top, textvariable=self.app_search, width=24).pack(side="left")
            self.app_search.trace_add("write", self._apply_app_filter)
            self.apps_count = ttk.Label(top, text="0 программ", style="Mut.TLabel")
            self.apps_count.pack(side="right")

            wrap = ttk.Frame(tab, style="Card.TFrame")
            wrap.pack(fill="both", expand=True)
            cols = ("sel", "name", "version", "publisher", "size", "kind")
            self.uv = ttk.Treeview(wrap, columns=cols, show="headings", selectmode="extended")
            for c, t, w, a in (("sel", "✓", 40, "center"), ("name", "Программа", 340, "w"),
                               ("version", "Версия", 110, "w"), ("publisher", "Издатель", 200, "w"),
                               ("size", "Размер", 90, "e"), ("kind", "Тип", 130, "w")):
                self.uv.heading(c, text=t, command=lambda cc=c: self._sort_apps(cc))
                self.uv.column(c, width=w, anchor=a, stretch=(c == "name"))
            vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.uv.yview)
            self.uv.configure(yscrollcommand=vsb.set)
            vsb.pack(side="right", fill="y")
            self.uv.pack(fill="both", expand=True)
            self.uv.bind("<Button-1>", self._toggle_click)
            self.uv.tag_configure("odd", background=P["CARD"])
            self.uv.tag_configure("even", background=P["ODD"])
            self.uv.tag_configure("nopub", foreground=P["WARN"])
            ttk.Label(tab, text="MSI удаляются в тихом режиме с индикатором; для EXE откроется штатный деинсталлятор — "
                                "завершите его вручную. Не удаляйте библиотеки VC++ и драйверы, если не уверены. "
                                "Перед удалением создаётся точка восстановления. Отмена останавливает очередь.",
                      style="Mut.TLabel", wraplength=980, justify="left").pack(anchor="w", pady=(8, 0))
            threading.Thread(target=self._refresh_apps_worker, daemon=True).start()

        def _refresh_apps_worker(self):
            self._log("Чтение списка установленных программ...")
            try:
                apps = list_uninstallable()
                for i, a in enumerate(apps):
                    a["_iid"] = "app%d" % i
                self.apps_cache = apps
                self._ui("apps", None)
                self._log(f"Найдено удаляемых программ: {len(apps)}")
            except Exception as e:
                self._log(f"Ошибка списка программ: {e}")

        def _rebuild_app_rows(self):
            checked = {i for i in self.uv.get_children() if self.uv.item(i, "values")[0] == "☑"}
            self.uv.delete(*self.uv.get_children())
            for i, a in enumerate(self.apps_cache):
                iid = a["_iid"]
                vals = ("☑" if iid in checked else "☐", a["name"], a.get("version", ""),
                        a.get("publisher") or "—",
                        (f"{a['size_mb']:.0f} МБ" if a.get("size_mb") else "—"), a.get("kind", ""))
                tags = ("nopub",) if not a.get("publisher") else ("odd" if i % 2 else "even",)
                self.uv.insert("", "end", iid=iid, values=vals, tags=tags)
            self._apply_app_filter()

        def _apply_app_filter(self, *_):
            q = self.app_search.get().strip().lower()
            visible = 0
            for a in self.apps_cache:
                iid = a["_iid"]
                hit = (not q) or q in a["name"].lower() or q in (a.get("publisher") or "").lower()
                if hit:
                    self.uv.reattach(iid, "", "end")
                    visible += 1
                else:
                    self.uv.detach(iid)
            self.apps_count.configure(text=f"{visible}/{len(self.apps_cache)} программ")

        def _sort_apps(self, col):
            key, rev = self._app_sort
            rev = not rev if key == col else False
            self._app_sort = (col, rev)
            fields = {"name": "name", "version": "version", "publisher": "publisher",
                      "size": "size_mb", "kind": "kind"}
            f = fields.get(col, "name")
            self.apps_cache.sort(key=lambda a: (a.get(f) is None, a.get(f) or ""), reverse=rev)
            self._rebuild_app_rows()

        def _confirm_uninstall(self, selected):
            P = self.P
            dlg = tk.Toplevel(self)
            dlg.title("Подтверждение удаления")
            dlg.configure(bg=P["BG"])
            dlg.transient(self); dlg.grab_set(); dlg.resizable(False, False)
            ttk.Label(dlg, text="Будут УДАЛЕНЫ программы:").pack(anchor="w", padx=16, pady=(14, 4))
            txt = tk.Text(dlg, height=min(12, len(selected) + 1), width=76, bg=P["CARD"], fg=P["FG"],
                          relief="flat", font=("Segoe UI", 10), padx=8, pady=6)
            txt.pack(padx=16)
            txt.insert("end", "\n".join(f"• {a['name']} {a.get('version', '')}" for a in selected))
            txt.configure(state="disabled")
            ttk.Label(dlg, text="Удаление необратимо. Не удаляйте библиотеки VC++/драйверы, если не уверены.\n"
                                "Для EXE-программ откроется штатный деинсталлятор — завершите его вручную.",
                      style="Mut.TLabel", justify="left").pack(anchor="w", padx=16, pady=6)
            rp = tk.BooleanVar(value=True)
            tk.Checkbutton(dlg, text="Создать точку восстановления перед удалением", variable=rp,
                           bg=P["BG"], fg=P["FG"], selectcolor=P["CARD2"],
                           activebackground=P["BG"], activeforeground=P["FG"],
                           font=("Segoe UI", 10)).pack(anchor="w", padx=16, pady=(0, 8))
            result = {"ok": False, "rp": True}

            def _ok():
                result["ok"] = True; result["rp"] = rp.get(); dlg.destroy()

            def _cancel():
                dlg.destroy()

            bf = ttk.Frame(dlg)
            bf.pack(fill="x", padx=16, pady=(0, 14))
            ttk.Button(bf, text="Удалить", style="Danger.TButton", command=_ok).pack(side="right", padx=(6, 0))
            ttk.Button(bf, text="Отмена", command=_cancel).pack(side="right")
            dlg.protocol("WM_DELETE_WINDOW", _cancel)
            dlg.update_idletasks()
            x = self.winfo_x() + (self.winfo_width() - dlg.winfo_width()) // 2
            y = self.winfo_y() + (self.winfo_height() - dlg.winfo_height()) // 2
            dlg.geometry(f"+{max(0, x)}+{max(0, y)}")
            self.wait_window(dlg)
            return result["ok"], result["rp"]

        def run_uninstall(self):
            ids = self._selected(self.uv)
            selected = [a for a in self.apps_cache if a["_iid"] in ids]
            if not selected:
                messagebox.showinfo("Нечего удалять", "Отметьте программы галочками.")
                return
            ok, make_rp = self._confirm_uninstall(selected)
            if not ok:
                return
            self.cancel_event.clear()
            self._ui("busy", True)
            self._ui("overall", 0)
            threading.Thread(target=self._uninstall_worker, args=(selected, make_rp), daemon=True).start()

        def _uninstall_worker(self, selected, make_rp):
            try:
                def cb(pct, note=""):
                    self._ui("overall", pct)
                    self._ui("bar", note)
                res = uninstall_apps(selected, progress=cb, cancel=self.cancel_event, make_rp=make_rp)
                for name, ok, note in res:
                    self._log(f"Деинсталляция «{name}»: {note}")
            finally:
                self._ui("busy", False)
                self._ui("bar", "Деинсталляция завершена. Список обновляется...")
                self._refresh_apps_worker()      
      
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
            self._record_run(problems)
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