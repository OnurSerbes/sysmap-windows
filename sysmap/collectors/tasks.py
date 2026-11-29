"""Zamanlanmış görevler (eylemler, tetikleyiciler, son çalışma, COM handler çözümleme)."""
import os

from ..execs import run_ps_json
from ..paths import normalize_raw, parse_command, resolve_file
from ..reg import VIEW32, VIEW64, read_value

TASKS_PS = r"""
$r = Get-ScheduledTask | ForEach-Object {
  $t = $_
  $i = $t | Get-ScheduledTaskInfo
  [pscustomobject]@{
    TaskPath=$t.TaskPath; TaskName=$t.TaskName; State=[string]$t.State; Author=$t.Author;
    Description=$t.Description; Principal=$t.Principal.UserId; RunLevel=[string]$t.Principal.RunLevel;
    Hidden=$t.Settings.Hidden;
    LastRunTime = if ($i -and $i.LastRunTime) { $i.LastRunTime.ToString('o') } else { $null };
    NextRunTime = if ($i -and $i.NextRunTime) { $i.NextRunTime.ToString('o') } else { $null };
    LastTaskResult = if ($i) { $i.LastTaskResult } else { $null };
    Actions=@($t.Actions | ForEach-Object { [pscustomobject]@{ Execute=$_.Execute; Arguments=$_.Arguments; WorkingDirectory=$_.WorkingDirectory; ClassId=$_.ClassId; Data=$_.Data } });
    Triggers=@($t.Triggers | ForEach-Object { (($_.CimClass.CimClassName) -replace '^MSFT_Task','') -replace 'Trigger$','' })
  }
}
ConvertTo-Json -InputObject @($r) -Depth 5 -Compress
"""


def _resolve_clsid(clsid: str):
    for view in (VIEW64, VIEW32):
        for sub in ("InprocServer32", "LocalServer32"):
            v = read_value("HKCR", f"CLSID\\{clsid}\\{sub}", "", view)
            if v:
                n = normalize_raw(v.strip('"'))
                return {"clsid": clsid, "server": sub, "raw": v, "path": resolve_file(n, True) or n,
                        "resolved": True}
    # Bazı yerleşik Windows görevleri sunucusunu kayıtta göstermez -> "bilinmiyor" (eksik değil)
    return {"clsid": clsid, "server": None, "raw": None, "path": None, "resolved": False}


def collect_tasks() -> list:
    out = []
    for t in run_ps_json(TASKS_PS):
        actions = []
        for a in t.get("Actions") or []:
            if a.get("Execute"):
                cmd = a["Execute"]
                if not cmd.startswith('"') and " " in cmd.strip():
                    cmd = f'"{cmd}"'
                launch = parse_command(f"{cmd} {a.get('Arguments') or ''}".strip())
                wd = a.get("WorkingDirectory")
                if not launch["exists"] and wd:
                    # Göreli Execute değerini çalışma klasörüne göre çöz
                    alt = resolve_file(os.path.join(normalize_raw(wd.strip('"')), a["Execute"].strip('"')))
                    if alt:
                        launch["path"], launch["exists"] = alt, True
                        launch["flags"] = [f for f in launch["flags"] if f != "missing_target"]
                actions.append({"type": "exec", "launch": launch, "working_dir": a.get("WorkingDirectory")})
            elif a.get("ClassId"):
                actions.append({"type": "com", "com": _resolve_clsid(a["ClassId"]), "data": a.get("Data")})
        path = (t.get("TaskPath") or "\\") + (t.get("TaskName") or "")
        out.append({
            "id": f"task:{path}",
            "path": path,
            "name": t.get("TaskName"),
            "folder": t.get("TaskPath"),
            "state": t.get("State"),
            "author": t.get("Author"),
            "description": t.get("Description"),
            "principal": t.get("Principal"),
            "run_level": t.get("RunLevel"),
            "hidden": bool(t.get("Hidden")),
            "last_run": t.get("LastRunTime"),
            "next_run": t.get("NextRunTime"),
            "last_result": t.get("LastTaskResult"),
            "triggers": [x for x in (t.get("Triggers") or []) if x],
            "actions": actions,
        })
    return out
