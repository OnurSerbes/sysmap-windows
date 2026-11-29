"""Tüm toplayıcıları çalıştırıp tek bir snapshot sözlüğü üretir."""
import ctypes
import getpass
import os
import platform
import sys
import time
import traceback
from datetime import datetime, timezone

from . import __version__
from .i18n import msg
from .collectors import autoruns, fileinfo, pe, processes, program_files, programs, runtimes, services, tasks, usage

SCHEMA = 2


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _launch_paths(launch):
    if not launch:
        return []
    out = [launch.get("path")]
    out += [p.get("path") for p in launch.get("payloads") or [] if p.get("path")]
    return out


def referenced_paths(snap: dict) -> list:
    paths = []
    for s in snap["services"]:
        paths += _launch_paths(s["launch"])
        paths.append(s.get("service_dll"))
    for d in snap["drivers"]:
        paths += _launch_paths(d["launch"])
    for t in snap["tasks"]:
        for a in t["actions"]:
            paths += _launch_paths(a.get("launch"))
            if a.get("com"):
                paths.append(a["com"].get("path"))
    for a in snap["autoruns"]:
        paths += _launch_paths(a.get("launch"))
    for p in snap["processes"]:
        paths.append(p.get("path"))
    for p in snap.get("programs", []):
        paths += p.get("exe_files") or []
    usage = snap.get("usage") or {}
    for u in usage.get("userassist", []):
        if u.get("path") and os.path.isfile(u["path"]):
            paths.append(u["path"])
    for b in (usage.get("bam") or {}).get("entries", []):
        if b.get("path"):
            paths.append(b["path"])
    return [p for p in paths if p]


def build_snapshot(do_hash=True, do_sig=True, log=print) -> dict:
    snap = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "machine": {
            "computer_name": os.environ.get("COMPUTERNAME"),
            "user": getpass.getuser(),
            "os": platform.platform(),
            "is_admin": is_admin(),
        },
        "errors": [],
        "timings": {},
    }

    def step(key, fn, *args):
        log(msg("cli.scanning", key=key))
        t0 = time.perf_counter()
        try:
            snap[key] = fn(*args)
        except Exception as e:
            snap[key] = [] if key != "files" else {}
            snap["errors"].append({"collector": key, "error": repr(e), "trace": traceback.format_exc()})
            log(msg("cli.collector_error", key=key, err=repr(e)))
        snap["timings"][key] = round(time.perf_counter() - t0, 2)
        log(msg("cli.records", n=len(snap[key]), t=snap["timings"][key]))

    step("programs", programs.collect_programs)
    log(msg("cli.program_dirs"))
    try:
        n = len(program_files.annotate_programs(snap["programs"]))
        log(msg("cli.exe_count", n=n))
    except Exception as e:
        snap["errors"].append({"collector": "program_files", "error": repr(e), "trace": traceback.format_exc()})
    step("appx", programs.collect_appx)
    step("services", services.collect_services)
    step("drivers", services.collect_drivers)
    step("tasks", tasks.collect_tasks)
    step("autoruns", autoruns.collect_autoruns)
    step("processes", processes.collect_processes)
    step("network", processes.collect_network)
    step("runtimes", runtimes.collect_runtimes, snap["programs"], snap["appx"])
    step("usage", usage.collect_usage)
    step("files", fileinfo.collect_fileinfo, referenced_paths(snap), do_hash, do_sig)
    log(msg("cli.pe"))
    t0 = time.perf_counter()
    try:
        pe.annotate_files(snap["files"])
    except Exception as e:
        snap["errors"].append({"collector": "pe", "error": repr(e), "trace": traceback.format_exc()})
    snap["timings"]["pe"] = round(time.perf_counter() - t0, 2)
    return snap


def summarize(snap: dict) -> str:
    files = snap.get("files", {}).values()
    sig = {}
    for f in files:
        st = (f.get("signature") or {}).get("status") or ("missing" if not f["exists"] else "unknown")
        sig[st] = sig.get(st, 0) + 1
    loc = {}
    for f in files:
        loc[f["location"]] = loc.get(f["location"], 0) + 1
    missing_launch = sum(
        1 for s in snap.get("services", []) if s["launch"]["path"] and not s["launch"]["exists"]
    ) + sum(
        1 for t in snap.get("tasks", []) for a in t["actions"]
        if a.get("launch") and not a["launch"]["exists"]
    ) + sum(1 for a in snap.get("autoruns", []) if a.get("launch") and not a["launch"]["exists"])
    flagged = [
        (a.get("kind"), a.get("name"), a["launch"]["flags"])
        for a in snap.get("autoruns", []) if a.get("launch") and
        set(a["launch"]["flags"]) - {"missing_target"}
    ]
    lines = [
        msg("sum.admin", v=msg("sum.admin_yes") if snap["machine"]["is_admin"] else msg("sum.admin_no")),
        msg("sum.line1", p=len(snap.get("programs", [])), a=len(snap.get("appx", [])),
            s=len(snap.get("services", [])), d=len(snap.get("drivers", []))),
        msg("sum.line2", t=len(snap.get("tasks", [])), au=len(snap.get("autoruns", [])),
            pr=len(snap.get("processes", [])), r=len(snap.get("runtimes", []))),
        msg("sum.files", n=len(snap.get("files", {}))),
        msg("sum.sig", v=", ".join(f"{k}={v}" for k, v in sorted(sig.items(), key=lambda x: -x[1]))),
        msg("sum.loc", v=", ".join(f"{k}={v}" for k, v in sorted(loc.items(), key=lambda x: -x[1]))),
        msg("sum.missing", n=missing_launch),
    ]
    if flagged:
        lines.append(msg("sum.flagged"))
        lines += [f"  - [{k}] {n}: {', '.join(f)}" for k, n, f in flagged]
    if snap.get("errors"):
        lines.append(msg("sum.errors", n=len(snap["errors"]), v=", ".join(e["collector"] for e in snap["errors"])))
    return "\n".join(lines)
