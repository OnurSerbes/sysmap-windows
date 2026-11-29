"""Servisler ve sürücüler (WMI + registry'den bağımlılıklar ve ServiceDll)."""
import os

from ..execs import run_ps_json
from ..paths import normalize_raw, parse_command, resolve_file, tokenize
from ..reg import read_value, read_values

SERVICES_PS = r"""
$r = Get-CimInstance Win32_Service | ForEach-Object {
  [pscustomobject]@{ Name=$_.Name; DisplayName=$_.DisplayName; PathName=$_.PathName; StartMode=$_.StartMode;
    State=$_.State; StartName=$_.StartName; ServiceType=$_.ServiceType; Description=$_.Description;
    ProcessId=$_.ProcessId; DelayedAutoStart=$_.DelayedAutoStart }
}
ConvertTo-Json -InputObject @($r) -Depth 3 -Compress
"""

DRIVERS_PS = r"""
$r = Get-CimInstance Win32_SystemDriver | ForEach-Object {
  [pscustomobject]@{ Name=$_.Name; DisplayName=$_.DisplayName; PathName=$_.PathName; StartMode=$_.StartMode;
    State=$_.State; ServiceType=$_.ServiceType; Description=$_.Description }
}
ConvertTo-Json -InputObject @($r) -Depth 3 -Compress
"""

SVC_KEY = r"SYSTEM\CurrentControlSet\Services"


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, list):
        return [x for x in v if x]
    return [v] if v else []


def _registry_extras(name: str) -> dict:
    base = SVC_KEY + "\\" + name
    v = read_values("HKLM", base) or {}
    dll = read_value("HKLM", base + "\\Parameters", "ServiceDll") or v.get("ServiceDll")
    dll_path = None
    if dll:
        n = normalize_raw(dll)
        dll_path = resolve_file(n, search=True) or n
    return {
        "depends_on": _as_list(v.get("DependOnService")),
        "depends_on_group": _as_list(v.get("DependOnGroup")),
        "group": v.get("Group"),
        "service_dll": dll_path,
        "service_dll_exists": bool(dll_path and os.path.isfile(dll_path)),
        "registry_key": "HKLM\\" + base,
        "image_path": v.get("ImagePath"),
    }


def collect_services() -> list:
    out = []
    for s in run_ps_json(SERVICES_PS):
        name = s.get("Name")
        extras = _registry_extras(name)
        # Admin olmadan WMI bazı servislerin yolunu boş döndürür -> registry ImagePath'e düş
        launch = parse_command(s.get("PathName") or extras.get("image_path") or "")
        svchost_group = None
        if os.path.basename(launch["path"] or "").lower() == "svchost.exe":
            toks = tokenize(launch["args"])
            for i, t in enumerate(toks):
                if t.lower() == "-k" and i + 1 < len(toks):
                    svchost_group = toks[i + 1]
        rec = {
            "id": f"svc:{name}",
            "name": name,
            "display_name": s.get("DisplayName"),
            "description": s.get("Description"),
            "start_mode": s.get("StartMode"),
            "delayed_auto_start": s.get("DelayedAutoStart"),
            "state": s.get("State"),
            "account": s.get("StartName"),
            "service_type": s.get("ServiceType"),
            "pid": s.get("ProcessId") or None,
            "launch": launch,
            "svchost_group": svchost_group,
        }
        rec.update(extras)
        out.append(rec)
    return out


def collect_drivers() -> list:
    out = []
    for d in run_ps_json(DRIVERS_PS):
        name = d.get("Name")
        launch = parse_command(d.get("PathName") or "")
        extras = _registry_extras(name)
        out.append({
            "id": f"drv:{name}",
            "name": name,
            "display_name": d.get("DisplayName"),
            "description": d.get("Description"),
            "start_mode": d.get("StartMode"),
            "state": d.get("State"),
            "service_type": d.get("ServiceType"),
            "launch": launch,
            "depends_on": extras["depends_on"],
            "group": extras["group"],
            "registry_key": extras["registry_key"],
        })
    return out
