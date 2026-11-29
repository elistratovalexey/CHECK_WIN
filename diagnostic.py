#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# CHECK_WIN — Диагностика и исправление Windows 11 + поиск причин периодических подвисаний
# v1.1.0
#
# Что нового относительно 1.0.0:
#   * Исправлены баги: путь "C:WindowsTemp", кодировка/локализация DISM (теперь Repair-WindowsImage
#     и JSON — не зависит от языка ОС), ложная ошибка "wuauserv не запущена", disk_usage("C:") и др.
#   * Новые проверки причин подвисаний: ОЗУ/коммит/файл подкачки, загрузка ЦП и топ-процессы,
#     SMART/здоровье дисков, латентность диска (сырые счётчики, не зависит от локали),
#     анализ журналов событий (Kernel-Power 41, storahci 129, TDR 4101, WHEA, Application Hang...),
#     проблемные устройства/старые драйверы, быстрый запуск/аптайм/ожидание перезагрузки/питание.
#   * Монитор подвисаний: фоновый поток ловит "замирания" планировщика и пишет CSV со снимком системы.
#   * Лог-файл с ротацией, CLI-режим (--cli, --monitor), защита от повторного запуска проверок,
#     кнопка "Отмена", все обновления GUI — через очередь (thread-safe).
#   * SFC после DISM, безопасная очистка temp (не ходит по junction/symlink), отчёт SFC по CBS.log.

import argparse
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

APP_VERSION = "1.1.0"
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
    """Перезапуск с UAC-повышением. Возвращает True, если запрос отправлен."""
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
    """PowerShell-команда. Вывод принудительно в UTF-8 (cmdlet'ы), stderr — только при ошибке.
    Решение о статусе принимается по JSON/кодам, а не по локализованному тексту."""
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
    """Выполняет PS-команду, возвращающую ConvertTo-Json, и парсит результат (dict/list/None)."""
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

def run_native(args, timeout: int = 600):
    """Нативная утилита (powercfg, netsh, ipconfig...). Декодирование в OEM-кодировке консоли."""
    enc = "utf-8"
    if IS_WIN:
        try:
            enc = "cp%d" % ctypes.windll.kernel32.GetOEMCP()
        except Exception:
            enc = "cp866"
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout,
                           encoding=enc, errors="replace",
                           creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        return (r.stdout or "") + (r.stderr or ""), r.returncode
    except subprocess.TimeoutExpired:
        return "[!] Таймаут команды.", -1
    except Exception as e:
        return f"[!] Ошибка: {e}", -1

def is_reparse(path) -> bool:
    """Junction/symlink — не заходим внутрь при обходе/очистке (защита от удаления чужих файлов)."""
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
    """os.walk, не заходящий в junction/symlink каталоги."""
    for root, dirs, files in os.walk(top, topdown=True, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not is_reparse(os.path.join(root, d))]
        yield root, dirs, files

# ---------- ПРОВЕРКИ ----------
# Каждая функция возвращает (статус: "ok"/"warn"/"error"/"unknown", текст)

def check_disk_space():
    if psutil is None:
        return "unknown", "psutil не установлен"
    drive = os.environ.get("SystemDrive", "C:") + "\\" if IS_WIN else "/"
    try:
        u = psutil.disk_usage(drive)
    except OSError as e:
        return "unknown", f"Нет данных по диску {drive}: {e}"
    free_gb, total_gb = u.free / 2**30, u.total / 2**30
    text = f"{free_gb:.1f} ГБ свободно из {total_gb:.1f} ГБ"
    if free_gb < 10:
        return "error", text + " (мало места: подвисания из-за подкачки/обновлений)"
    if free_gb < 20:
        return "warn", text
    return "ok", text

def check_memory():
    """ОЗУ + коммит + файл подкачки. Нехватка памяти — классическая причина фризов."""
    if psutil is None:
        return "unknown", "psutil не установлен"
    vm = psutil.virtual_memory()
    ram_pct, avail_gb = vm.percent, vm.available / 2**30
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
    text = f"ОЗУ {ram_pct:.0f}% (свободно {avail_gb:.1f} ГБ){c}, подкачка: {pf_desc}"
    return status, text

def check_cpu_load():
    """Загрузка ЦП + топ процессов (ЦП/ОЗУ/дескрипторы). Утечки handles тоже вешают систему."""
    if psutil is None:
        return "unknown", "psutil не установлен"
    cpu = psutil.cpu_percent(interval=2)
    procs = list(psutil.process_iter(["pid", "name"]))
    for p in procs:
        try:
            p.cpu_percent(None)
        except Exception:
            pass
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
    return status, f"ЦП {cpu:.0f}% (топ: {lead})"

def check_disk_health():
    """SMART/Health дисков. Умирающий HDD/SSD — причина №1 периодических подвисаний."""
    data = ps_json(
        "$out=@(); foreach ($d in @(Get-PhysicalDisk -EA SilentlyContinue)) { "
        "$r = $d | Get-StorageReliabilityCounter -EA SilentlyContinue; "
        "$out += [pscustomobject]@{Name=[string]$d.FriendlyName; Bus=[string]$d.BusType; "
        "Media=[string]$d.MediaType; Health=[string]$d.HealthStatus; Temp=$r.Temperature; "
        "Wear=$r.Wear; ReadErr=$r.ReadErrorsTotal; WriteErr=$r.WriteErrorsTotal} }; "
        "$fp=@(Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_FailurePredictStatus "
        "-EA SilentlyContinue | Where-Object PredictFailure | Select-Object -ExpandProperty InstanceName); "
        "[pscustomobject]@{Disks=$out; PredictFail=$fp} | ConvertTo-Json -Compress -Depth 4", timeout=180)
    disks = as_list((data or {}).get("Disks"))
    predict = as_list((data or {}).get("PredictFail"))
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
    text = "; ".join(notes) if notes else f"{len(disks)} диск(а): Healthy"
    return status, text

def compute_disk_latency(a: dict, b: dict):
    """Латентность из сырых счётчиков PERF_AVERAGE_TIMER: (dN/F)/dD, F=1e7 (100нс).
    Не зависит от локали ОС. Возвращает (latency_s, iops, queue) или None, если IO не было."""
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

def check_disk_latency():
    """Среднее время одной дисковой операции за 3 с. >50 мс — заметно, >200 мс — фризы."""
    snap = ("Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter \"Name='_Total'\" | "
            "Select-Object AvgDisksecPerTransfer,AvgDisksecPerTransfer_Base,DiskTransfersPersec,"
            "CurrentDiskQueueLength,Timestamp_Sys100NS")
    data = ps_json(f"$a={snap}; Start-Sleep -Seconds 3; $b={snap}; "
                   "[pscustomobject]@{A=$a;B=$b} | ConvertTo-Json -Compress -Depth 3", timeout=60)
    if not isinstance(data, dict) or not data.get("A") or not data.get("B"):
        return "unknown", "Не удалось прочитать счётчики диска"
    res = compute_disk_latency(data["A"], data["B"])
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
_EVT_NOISE = {("Microsoft-Windows-DistributedCOM", 10016), ("Microsoft-Windows-DistributedCOM", 10028)}
_CAT_NAMES = {"power": "питание/BSOD", "storage": "диск/контроллер", "gpu": "видеодрайвер",
              "whea": "WHEA (железо)", "hangs": "зависания приложений"}

def classify_events(events):
    """Чистая функция: список событий -> (status, text, categories, other_top). Тестируется офлайн."""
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
    hangs, oth = cats["hangs"]["count"], sum(other.values())
    if hard > 0:
        status = "error"
    elif hangs >= 3 or oth >= 30 or hangs > 0:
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

def check_event_log(days=7):
    """Журналы System/Application за N дней: маркеры фризов, BSOD, сбросов диска, TDR, WHEA."""
    cmd = (
        f"$since=(Get-Date).AddDays(-{int(days)}); "
        "$sys=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=$since} -MaxEvents 1500 -EA SilentlyContinue); "
        "$ids=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=41,6008,1001,4101,129,153,51,55,137,161,17,18,19;StartTime=$since} -MaxEvents 1500 -EA SilentlyContinue); "
        "$app=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application Hang';Id=1002;StartTime=$since} -MaxEvents 500 -EA SilentlyContinue); "
        "$all=@($sys+$ids+$app) | Sort-Object LogName,RecordId -Unique; "
        "$sel=@(foreach ($e in $all) { [pscustomobject]@{T=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); "
        "P=[string]$e.ProviderName; I=[int]$e.Id; L=[int]$e.Level; "
        "M= if ($e.Message) { ($e.Message -split \"`r?`n\")[0] } else { '' }} }); "
        "if ($sel.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $sel -Compress -Depth 3 }")
    events = ps_json(cmd, timeout=300)
    if events is None:
        return "unknown", "Не удалось прочитать журнал событий"
    events = as_list(events)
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
    return status, f"за {days} дн.: " + text

def check_devices():
    """Проблемные устройства (код != 0 в диспетчере) и подозрительно старые драйверы."""
    data = ps_json(
        "$bad=@(Get-CimInstance Win32_PnPEntity -EA SilentlyContinue | "
        "Where-Object { $_.ConfigManagerErrorCode -ne 0 } | Select-Object Name,ConfigManagerErrorCode); "
        "$drv=@(Get-CimInstance Win32_PnPSignedDriver -EA SilentlyContinue | "
        "Where-Object { $_.DeviceClass -in 'DISPLAY','NET','HDC','SCSIADAPTER','DISKDRIVE','MEDIA' } | "
        "Select-Object DeviceName,DeviceClass,DriverVersion,DriverDate,DriverProviderName); "
        "[pscustomobject]@{Bad=$bad; Drivers=$drv} | ConvertTo-Json -Compress -Depth 4", timeout=180)
    if not isinstance(data, dict):
        return "unknown", "Нет данных об устройствах"
    bad = as_list(data.get("Bad"))
    real = [d for d in bad if int(d.get("ConfigManagerErrorCode") or 0) != 22]
    disabled = [d for d in bad if int(d.get("ConfigManagerErrorCode") or 0) == 22]
    for d in real:
        logger.info("device problem: %s код %s", d.get("Name"), d.get("ConfigManagerErrorCode"))
    old = []
    for d in as_list(data.get("Drivers")):
        date = str(d.get("DriverDate") or "")[:8]
        prov = str(d.get("DriverProviderName") or "")
        if len(date) == 8 and date.isdigit() and "Microsoft" not in prov:
            year = int(date[:4])
            if year and datetime.now().year - year >= 6:
                old.append(f"{d.get('DeviceName')} ({date[:4]})")
    if old:
        logger.info("старые драйверы (>=6 лет): %s", "; ".join(old[:10]))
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

_POWER_PLANS = {
    "381b4222-f694-41f0-9685-ff5bb260df2e": "Сбалансированная",
    "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c": "Высокая производительность",
    "a1841308-3541-4fab-bc81-f71556f20b4a": "Экономия энергии",
    "e9a42b02-d5df-448d-aa66-ad3f9c1c9c4b": "Максимальная производительность",
}

def check_power():
    """Быстрый запуск, аптайм, ожидание перезагрузки, схема питания, температура ACPI."""
    notes, status = [], "ok"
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
    out, _ = run_native(["powercfg", "/getactivescheme"], timeout=30)
    m = re.search(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", out)
    if m:
        guid = m.group(1).lower()
        plan = _POWER_PLANS.get(guid, guid)
        logger.info("power scheme: %s", plan)
        if guid == "a1841308-3541-4fab-bc81-f71556f20b4a":
            status = "warn"
            notes.append("схема «Экономия энергии» (троттлинг)")
    return status, "; ".join(notes) if notes else "Настройки питания в порядке"

def check_windows_update():
    """wuauserv на Win11 — trigger-start: остановленная служба с типом Manual — это НОРМА."""
    info = ps_json("Get-Service wuauserv | Select-Object "
                   "@{n='Status';e={$_.Status.ToString()}},@{n='StartType';e={$_.StartType.ToString()}} "
                   "| ConvertTo-Json -Compress")
    if not isinstance(info, dict):
        return "unknown", "Не удалось получить статус службы"
    st, start = info.get("Status"), info.get("StartType")
    if start == "Disabled":
        return "error", "Служба ОТКЛЮЧЕНА (обновления не работают)"
    if st == "Running":
        return "ok", "Служба запущена"
    return "ok", f"Остановлена, тип запуска {start} — нормально (запуск по требованию)"

def check_defender():
    out = run_ps("try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { 'NA' }", timeout=120)
    if "True" in out:
        return "ok", "Защита в реальном времени включена"
    if "False" in out:
        return "error", "Защита в реальном времени отключена"
    return "unknown", "Не удалось определить (сторонний антивирус?)"

def check_network():
    data = ps_json(
        "$up=@(Get-NetAdapter -EA SilentlyContinue | Where-Object Status -eq 'Up'); $ping=$false; "
        "if ($up.Count -gt 0) { foreach ($t in '77.88.8.8','8.8.8.8','1.1.1.1') { "
        "if (Test-Connection $t -Count 1 -Quiet -EA SilentlyContinue) { $ping=$true; break } } }; "
        "[pscustomobject]@{Adapters=$up.Count; Internet=$ping} | ConvertTo-Json -Compress", timeout=120)
    if not isinstance(data, dict):
        return "unknown", "Не удалось проверить сеть"
    if not data.get("Adapters"):
        return "error", "Нет активных сетевых адаптеров"
    if data.get("Internet"):
        return "ok", "Есть подключение к интернету"
    return "error", "Адаптер активен, но интернет недоступен (пинги не проходят)"

def check_system_files():
    """Repair-WindowsImage вместо dism.exe: результат — enum, не зависит от языка ОС."""
    out = run_ps("try { (Repair-WindowsImage -Online -ScanHealth).ImageHealthState.ToString() } "
                 "catch { 'ERR: ' + $_.Exception.Message }", timeout=1500)
    val = out.strip().splitlines()[-1].strip() if out.strip() else ""
    if val == "Healthy":
        return "ok", "Повреждений хранилища компонентов не обнаружено"
    if val == "Repairable":
        return "error", "Обнаружены исправимые повреждения (запустите исправление)"
    if val == "NonRepairable":
        return "error", "Хранилище повреждено неисправимо (нужен источник восстановления)"
    return "unknown", "Результат неопределён (см. лог; нужны права администратора)"

def check_temp_files():
    total = 0
    for d in temp_dir_candidates():
        if os.path.isdir(d):
            for root, _dirs, files in _walk_safe(d):
                for f in files:
                    try:
                        total += os.path.getsize(os.path.join(root, f))
                    except OSError:
                        pass
    mb = total / 2**20
    text = f"~{mb:.0f} МБ временных файлов"
    return ("warn", text) if mb > 2048 else ("ok", text)

# ---------- ИСПРАВЛЕНИЯ ----------

def fix_windows_update():
    info = ps_json("Get-Service wuauserv | Select-Object "
                   "@{n='StartType';e={$_.StartType.ToString()}} | ConvertTo-Json -Compress")
    if isinstance(info, dict) and info.get("StartType") != "Disabled":
        return "Служба не отключена — вмешательство не требуется (запустится по требованию)."
    for c in ["Set-Service wuauserv -StartupType Manual",
              "Start-Service wuauserv -EA SilentlyContinue",
              "Set-Service bits -StartupType Manual -EA SilentlyContinue",
              "Start-Service bits -EA SilentlyContinue",
              "Start-Service cryptsvc -EA SilentlyContinue"]:
        run_ps(c, timeout=120)
    return "Тип запуска wuauserv восстановлен (Manual), службы запущены."

def fix_defender():
    run_ps("Set-MpPreference -DisableRealtimeMonitoring $false -EA SilentlyContinue", timeout=120)
    if "True" in run_ps("try { (Get-MpComputerStatus).RealTimeProtectionEnabled } catch { 'NA' }", timeout=120):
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

def fix_system_files():
    out = run_ps("try { (Repair-WindowsImage -Online -RestoreHealth).ImageHealthState.ToString() } "
                 "catch { 'ERR: ' + $_.Exception.Message }", timeout=2400)
    ok = out.strip().splitlines()[-1].strip() == "Healthy" if out.strip() else False
    msg = "DISM: восстановление завершено успешно. " if ok else "DISM: завершилось с замечаниями (см. лог). "
    logger.info("RestoreHealth output: %s", out.strip()[:500])
    # SFC: результат — по CBS.log (он всегда на английском, не зависит от локали)
    try:
        r = subprocess.run(["sfc", "/scannow"], capture_output=True, timeout=2400,
                           creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        raw = r.stdout or b""
        text = raw.decode("utf-16-le", errors="replace") if b"\x00" in raw[:200] else raw.decode("utf-8", errors="replace")
        logger.info("SFC output: %s", text.strip()[:500])
    except Exception as e:
        msg += f"SFC: ошибка запуска ({e})."
        return msg
    bad = _scan_cbs_log()
    if bad is None:
        msg += "SFC выполнен; подробности в %WinDir%\\Logs\\CBS\\CBS.log."
    elif bad == 0:
        msg += "SFC: неисправимых файлов не найдено (по CBS.log)."
    else:
        msg += f"SFC: {bad} записей «Cannot repair» в CBS.log — возможен repair install (обновление поверх)."
    return msg

def fix_network():
    run_native(["ipconfig", "/flushdns"], timeout=60)
    run_native(["netsh", "winsock", "reset"], timeout=120)
    run_native(["netsh", "int", "ip", "reset"], timeout=120)
    return "Сброс сетевых настроек выполнен. ТРЕБУЕТСЯ перезагрузка."

def fix_memory():
    out = run_ps("$cs=Get-CimInstance Win32_ComputerSystem; "
                 "if (-not $cs.AutomaticManagedPagefile) { "
                 "Set-CimInstance -InputObject $cs -Property @{AutomaticManagedPagefile=$true}; 'ENABLED' } "
                 "else { 'ALREADY' }", timeout=120)
    if "ENABLED" in out:
        return "Автоматическое управление файлом подкачки включено. Перезагрузите ПК."
    if "ALREADY" in out:
        return "Файл подкачки уже управляется системой — изменений не требуется."
    return "Не удалось изменить настройки подкачки (см. лог)."

def fix_power():
    out = run_ps("$k='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power'; "
                 "$v=(Get-ItemProperty $k -Name HiberbootEnabled -EA SilentlyContinue).HiberbootEnabled; "
                 "if ($v -eq 1) { Set-ItemProperty $k -Name HiberbootEnabled -Value 0; 'DISABLED' } "
                 "else { 'ALREADY' }", timeout=60)
    if "DISABLED" in out:
        return "Быстрый запуск отключён (обратимо: галочка в панели управления или powercfg /h on)."
    return "Быстрый запуск уже отключён или недоступен."

def clean_temp_files(max_age_days=1):
    """Безопасная очистка: только файлы старше N дней, без входа в junction/symlink.
    Возвращает (удалено_файлов, освобождено_байт, ошибок)."""
    cutoff = time.time() - max_age_days * 86400
    removed = freed = errors = 0
    for d in temp_dir_candidates():
        if not os.path.isdir(d) or is_reparse(d):
            continue
        for root, _dirs, files in _walk_safe(d):
            for f in files:
                p = os.path.join(root, f)
                try:
                    if is_reparse(p):
                        continue
                    st = os.stat(p)
                    if st.st_mtime < cutoff:
                        size = st.st_size
                        os.remove(p)
                        removed += 1
                        freed += size
                except OSError:
                    errors += 1
        for root, dirs, files in os.walk(d, topdown=False, onerror=lambda e: None):
            if root == d:
                continue
            try:
                if not is_reparse(root) and not os.listdir(root):
                    os.rmdir(root)
            except OSError:
                pass
    return removed, freed, errors

def fix_temp_files():
    removed, freed, errors = clean_temp_files(1)
    return f"Удалено {removed} файлов (~{freed / 2**20:.0f} МБ), пропущено (заняты/нет доступа): {errors}."

# ---------- МОНИТОР ПОДВИСАНИЙ ----------

class StallMonitor:
    """Ловит «замирания» системы: если sleep(0.1) фактически длился >= threshold —
    планировщик/ядро были заняты (DPC/ISR, диск, память). Пишет CSV со снимком виновников."""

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
        snap = {"cpu": -1, "ram": -1, "top": ""}
        if psutil is None:
            return snap
        try:
            snap["cpu"] = psutil.cpu_percent(None)
            snap["ram"] = psutil.virtual_memory().percent
            procs = list(psutil.process_iter(["name"]))
            for p in procs:
                try:
                    p.cpu_percent(None)
                except Exception:
                    pass
            time.sleep(0.3)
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
                    w.writerow(["time", "stall_s", "cpu_pct", "ram_pct", "top_processes"])
                w.writerow([ts, f"{stall:.2f}", snap.get("cpu", -1), snap.get("ram", -1), snap.get("top", "")])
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
                         f"ЦП {snap.get('cpu', -1):.0f}%, ОЗУ {snap.get('ram', -1):.0f}% | {snap.get('top', '')}")

# ---------- РЕЕСТР ПРОВЕРОК ----------

CHECKS = [
    ("disk",        "Свободное место на диске C:",        check_disk_space,   None),
    ("memory",      "ОЗУ, коммит, файл подкачки",         check_memory,       fix_memory),
    ("cpu",         "Загрузка ЦП и топ-процессы",         check_cpu_load,     None),
    ("diskhealth",  "Здоровье дисков (SMART)",            check_disk_health,  None),
    ("disklatency", "Латентность диска (фризы)",          check_disk_latency, None),
    ("events",      "Журнал событий: маркеры подвисаний", check_event_log,    None),
    ("devices",     "Устройства и драйверы",              check_devices,      None),
    ("power",       "Питание, быстрый запуск, аптайм",    check_power,        fix_power),
    ("wu",          "Служба Windows Update",              check_windows_update, fix_windows_update),
    ("defender",    "Защита Microsoft Defender",          check_defender,     fix_defender),
    ("network",     "Сеть и интернет",                    check_network,      fix_network),
    ("temp",        "Временные файлы",                    check_temp_files,   fix_temp_files),
    ("sysfiles",    "Целостность системных файлов",       check_system_files, fix_system_files),
]

STATUS_LABELS = {
    "ok":      ("OK",       "#2e7d32"),
    "warn":    ("ВНИМАНИЕ", "#ef6c00"),
    "error":   ("ОШИБКА",   "#c62828"),
    "unknown": ("?",        "#616161"),
}

# ---------- CLI ----------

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
        try:
            status, text = fn()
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

def run_gui():
    import tkinter as tk
    from tkinter import ttk, messagebox, scrolledtext

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title(f"CHECK_WIN — Диагностика Windows 11 и поиск причин подвисаний (v{APP_VERSION})")
            self.geometry("980x820")
            self.minsize(900, 700)
            self.ui_queue = queue.Queue()
            self.cancel_event = threading.Event()
            self.monitor = None
            self.check_vars, self.status_labels, self.result_labels = {}, {}, {}
            self._build_ui()
            self.after(100, self._poll)
            self.protocol("WM_DELETE_WINDOW", self._on_close)
            if not is_admin():
                self._log("[!] Нет прав администратора — часть проверок будет недоступна.")
                if messagebox.askyesno("Нужны права администратора",
                                       "Перезапустить программу от имени администратора?\n"
                                       "(без этого SMART, журнал событий и исправления недоступны)"):
                    if relaunch_as_admin():
                        self.destroy()
                        return
                    messagebox.showwarning("UAC", "Не удалось повысить права. Запустите вручную.")

        # --- поток-безопасный вывод: воркеры шлют только в очередь ---
        def _log(self, msg):
            logger.info(msg)
            self.ui_queue.put(("log", msg))

        def _ui(self, kind, *args):
            self.ui_queue.put((kind, *args))

        def _poll(self):
            try:
                while True:
                    item = self.ui_queue.get_nowait()
                    kind = item[0]
                    if kind == "log":
                        ts = datetime.now().strftime("%H:%M:%S")
                        self.log_widget.configure(state="normal")
                        self.log_widget.insert("end", f"[{ts}] {item[1]}\n")
                        self.log_widget.see("end")
                        self.log_widget.configure(state="disabled")
                    elif kind == "status":
                        _, key, status, text = item
                        label, color = STATUS_LABELS.get(status, ("?", "#000"))
                        self.status_labels[key].configure(text=label, foreground=color)
                        self.result_labels[key].configure(text=text)
                    elif kind == "bar":
                        self.status_var.set(item[1])
                    elif kind == "busy":
                        self._set_busy(item[1])
            except queue.Empty:
                pass
            self.after(100, self._poll)

        def _set_busy(self, busy):
            state = "disabled" if busy else "normal"
            self.btn_check.configure(state=state)
            self.btn_fix.configure(state=state)
            self.btn_cancel.configure(state="normal" if busy else "disabled")

        def _build_ui(self):
            top = ttk.Frame(self, padding=8)
            top.pack(fill="x")
            self.btn_check = ttk.Button(top, text="Проверить всё", command=self.run_all_checks)
            self.btn_check.pack(side="left", padx=(0, 6))
            self.btn_fix = ttk.Button(top, text="Исправить выбранное", command=self.run_fixes)
            self.btn_fix.pack(side="left", padx=6)
            self.btn_cancel = ttk.Button(top, text="Отмена", command=self.cancel_event.set, state="disabled")
            self.btn_cancel.pack(side="left", padx=6)
            ttk.Button(top, text="Открыть логи", command=self._open_logs).pack(side="left", padx=6)
            ttk.Button(top, text="Выход", command=self._on_close).pack(side="right")

            mon = ttk.LabelFrame(self, text="Монитор подвисаний (ловит фризы в реальном времени и пишет CSV)", padding=6)
            mon.pack(fill="x", padx=8, pady=(0, 4))
            self.btn_mon = ttk.Button(mon, text="Запустить монитор", command=self.toggle_monitor)
            self.btn_mon.pack(side="left")
            ttk.Label(mon, text="Порог, с:").pack(side="left", padx=(12, 4))
            self.thresh_var = tk.StringVar(value="0.5")
            ttk.Spinbox(mon, from_=0.2, to=5.0, increment=0.1, width=5,
                        textvariable=self.thresh_var).pack(side="left")
            ttk.Label(mon, text="Оставьте работать до следующего подвисания; затем «Проверить всё» "
                                "и сверьте отметки со журналом событий.", foreground="#616161").pack(side="left", padx=12)

            table = ttk.Frame(self, padding=(8, 0))
            table.pack(fill="x")
            table.columnconfigure(1, weight=1)
            hf = ("Segoe UI", 9, "bold")
            ttk.Label(table, text="Испр.", font=hf).grid(row=0, column=0, sticky="w", padx=(0, 6))
            ttk.Label(table, text="Проверка", font=hf).grid(row=0, column=1, sticky="w")
            ttk.Label(table, text="Статус", font=hf).grid(row=0, column=2, sticky="w", padx=6)
            ttk.Label(table, text="Результат", font=hf).grid(row=0, column=3, sticky="w")
            for i, (key, title, _c, fix) in enumerate(CHECKS, start=1):
                var = tk.BooleanVar(value=fix is not None)
                self.check_vars[key] = var
                cb = ttk.Checkbutton(table, variable=var)
                cb.grid(row=i, column=0, sticky="w", padx=(0, 6))
                if fix is None:
                    cb.configure(state="disabled")
                ttk.Label(table, text=title).grid(row=i, column=1, sticky="w")
                st = ttk.Label(table, text="—", foreground="#616161")
                st.grid(row=i, column=2, sticky="w", padx=6)
                res = ttk.Label(table, text="не проверялось", foreground="#616161", wraplength=520, justify="left")
                res.grid(row=i, column=3, sticky="w")
                self.status_labels[key], self.result_labels[key] = st, res

            lf = ttk.LabelFrame(self, text="Лог", padding=6)
            lf.pack(fill="both", expand=True, padx=8, pady=8)
            self.log_widget = scrolledtext.ScrolledText(lf, height=10, state="disabled",
                                                        font=("Consolas", 9), wrap="word")
            self.log_widget.pack(fill="both", expand=True)
            self.status_var = tk.StringVar(value="Готово к работе.")
            ttk.Label(self, textvariable=self.status_var, relief="sunken", anchor="w",
                      padding=4).pack(fill="x", side="bottom")

        def _open_logs(self):
            try:
                os.startfile(LOG_DIR)
            except Exception:
                messagebox.showinfo("Логи", LOG_DIR)

        def toggle_monitor(self):
            if self.monitor is None:
                try:
                    th = float(self.thresh_var.get())
                except ValueError:
                    th = 0.5
                self.monitor = StallMonitor(threshold=th, log=self._log)
                self.monitor.start()
                self.btn_mon.configure(text="Остановить монитор")
            else:
                self.monitor.stop()
                self.monitor = None
                self.btn_mon.configure(text="Запустить монитор")

        def run_all_checks(self):
            self.cancel_event.clear()
            self._ui("busy", True)
            self._ui("bar", "Выполняется проверка... (DISM может занять несколько минут)")
            for key, *_ in CHECKS:
                self._ui("status", key, "unknown", "в очереди...")
            threading.Thread(target=self._checks_worker, daemon=True).start()

        def _checks_worker(self):
            problems = 0
            try:
                for key, title, fn, _fix in CHECKS:
                    if self.cancel_event.is_set():
                        self._log("Проверка отменена (текущая команда может доработать в фоне).")
                        break
                    self._ui("status", key, "unknown", "проверяется...")
                    self._log(f"Проверка: {title}...")
                    try:
                        status, text = fn()
                    except Exception as e:
                        status, text = "unknown", f"Ошибка: {e}"
                    self._ui("status", key, status, text)
                    self._log(f"  → {STATUS_LABELS.get(status, ('?',))[0]}: {text}")
                    if status in ("warn", "error"):
                        problems += 1
            finally:
                self._ui("busy", False)
                self._ui("bar", f"Проверка завершена. Найдено проблем: {problems}.")

        def run_fixes(self):
            selected = [(k, t, f) for k, t, _c, f in CHECKS if self.check_vars[k].get() and f]
            if not selected:
                messagebox.showinfo("Нечего исправлять", "Не выбрано ни одной проверки с исправлением.")
                return
            warn = ("\n\nВНИМАНИЕ: «Сеть» сбрасывает Winsock/IP (нужна перезагрузка), "
                    "«Системные файлы» запускает DISM+SFC (долго).")
            if not messagebox.askyesno("Подтверждение", "Будут выполнены:\n\n" +
                                       "\n".join(f"• {t}" for _, t, _ in selected) + warn + "\n\nПродолжить?"):
                return
            self.cancel_event.clear()
            self._ui("busy", True)
            self._ui("bar", "Выполняется исправление...")
            threading.Thread(target=self._fix_worker, args=(selected,), daemon=True).start()

        def _fix_worker(self, selected):
            try:
                for key, title, fn in selected:
                    if self.cancel_event.is_set():
                        self._log("Исправления отменены (текущая команда может доработать в фоне).")
                        break
                    self._log(f"Исправление: {title}...")
                    try:
                        result = fn()
                    except Exception as e:
                        result = f"Ошибка: {e}"
                    self._log(f"  → {result}")
            finally:
                self._ui("busy", False)
                self._ui("bar", "Исправления выполнены. Некоторые требуют перезагрузки.")

        def _on_close(self):
            if self.monitor:
                self.monitor.stop()
            self.destroy()

    App().mainloop()

# ---------- ТОЧКА ВХОДА ----------

def main(argv=None):
    parser = argparse.ArgumentParser(description="CHECK_WIN — диагностика Windows 11 и поиск причин подвисаний")
    parser.add_argument("--cli", action="store_true", help="Проверки в консоли, без GUI (код возврата = число проблем)")
    parser.add_argument("--monitor", type=float, default=0, metavar="МИНУТ",
                        help="Монитор подвисаний N минут (без GUI), CSV в каталоге логов")
    parser.add_argument("--threshold", type=float, default=0.5, help="Порог подвисания, с (по умолчанию 0.5)")
    parser.add_argument("--version", action="version", version=APP_VERSION)
    args = parser.parse_args(argv)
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