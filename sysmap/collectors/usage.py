"""Kullanım kanıtı: UserAssist (admin gerekmez), Prefetch ve BAM (admin gerekir). Hepsi salt okunur."""
import codecs
import os
import string
import struct
from datetime import datetime, timedelta, timezone

from ..paths import normalize_raw
from ..reg import read_values, subkeys
from .autoruns import resolve_shortcuts

UA = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"

_E = os.environ.get
KNOWN_FOLDERS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": os.path.join(_E("SystemRoot", r"C:\Windows"), "System32"),
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": os.path.join(_E("SystemRoot", r"C:\Windows"), "SysWOW64"),
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": _E("SystemRoot", r"C:\Windows"),
    "{6D809377-6AF0-444B-8957-A3773F02200E}": _E("ProgramW6432") or _E("ProgramFiles"),
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": _E("ProgramFiles"),
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": _E("ProgramFiles(x86)"),
    "{F7F1ED05-9F6D-47A2-AAAE-29D317C6F066}": _E("CommonProgramFiles"),
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": os.path.join(_E("ProgramData", ""), r"Microsoft\Windows\Start Menu\Programs"),
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": os.path.join(_E("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": os.path.join(_E("APPDATA", ""), r"Microsoft\Internet Explorer\Quick Launch\User Pinned"),
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": os.path.join(_E("USERPROFILE", ""), "Desktop"),
    "{374DE290-123F-4565-9164-39C4925E467B}": os.path.join(_E("USERPROFILE", ""), "Downloads"),
    "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}": _E("LOCALAPPDATA"),
    "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}": _E("APPDATA"),
    "{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}": _E("ProgramData"),
    "{5E6C858F-0E22-4760-9AFE-EA3317B67173}": _E("USERPROFILE"),
}


def _filetime(ft):
    if not ft:
        return None
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)).isoformat()
    except (OverflowError, ValueError):
        return None


def _expand_known(name: str) -> str:
    if name.startswith("{") and "}" in name:
        guid = name[: name.index("}") + 1].upper()
        base = KNOWN_FOLDERS.get(guid)
        if base:
            return base + name[len(guid):]
    return name


def collect_userassist() -> list:
    out = []
    for g in subkeys("HKCU", UA):
        vals = read_values("HKCU", f"{UA}\\{g}\\Count") or {}
        for enc_name, data in vals.items():
            name = codecs.decode(enc_name, "rot13")
            if name.startswith("UEME_"):
                continue
            b = bytes.fromhex(data) if isinstance(data, str) else b""
            if len(b) < 68:
                continue
            count, focus_count, focus_ms = struct.unpack_from("<III", b, 4)
            ft = struct.unpack_from("<Q", b, 60)[0]
            expanded = _expand_known(name)
            is_path = ":\\" in expanded
            out.append({
                "raw": name,
                "path": normalize_raw(expanded) if is_path else None,
                "app_id": None if is_path else name,  # örn. Microsoft.WindowsCalculator_8wekyb3d8bbwe!App
                "run_count": count,
                "focus_count": focus_count,
                "focus_minutes": round(focus_ms / 60000, 1),
                "last_run": _filetime(ft),
            })
    # Başlat menüsü kısayollarını hedef exe'ye çevir
    lnks = [u["path"] for u in out if u["path"] and u["path"].lower().endswith(".lnk") and os.path.isfile(u["path"])]
    targets = resolve_shortcuts(lnks)
    for u in out:
        t = targets.get(u["path"]) if u["path"] else None
        if t and t.get("Target"):
            u["shortcut"] = u["path"]
            u["path"] = t["Target"]
    return out


def collect_prefetch() -> dict:
    """Admin gerektirir. Yalnızca dosya adı ve değiştirilme zamanı okunur."""
    d = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Prefetch")
    try:
        names = os.listdir(d)
    except OSError as e:
        return {"available": False, "reason": str(e), "entries": []}
    entries = []
    for n in names:
        if not n.lower().endswith(".pf") or "-" not in n:
            continue
        exe = n.rsplit("-", 1)[0]
        try:
            st = os.stat(os.path.join(d, n))
        except OSError:
            continue
        entries.append({"exe": exe.lower(), "last_run": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()})
    return {"available": True, "entries": entries}


def _drives():
    return [f"{c}:" for c in string.ascii_uppercase if os.path.exists(f"{c}:\\")]


def collect_bam() -> dict:
    """Background Activity Moderator: exe başına son çalışma zamanı. Admin gerektirir."""
    base = r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
    sids = subkeys("HKLM", base)
    if not sids:
        return {"available": False, "reason": "no access or no entries (requires admin)", "entries": []}
    drives = _drives()
    entries = []
    for sid in sids:
        for name, data in (read_values("HKLM", f"{base}\\{sid}") or {}).items():
            if not name.lower().startswith("\\device\\") or not isinstance(data, str) or len(data) < 16:
                continue
            ft = struct.unpack_from("<Q", bytes.fromhex(data[:16]), 0)[0]
            parts = name.split("\\", 3)  # ['', 'Device', 'HarddiskVolumeN', 'rest']
            rest = parts[3] if len(parts) > 3 else ""
            path = next((f"{d}\\{rest}" for d in drives if os.path.isfile(f"{d}\\{rest}")), None)
            entries.append({"sid": sid, "device_path": name, "path": path, "last_run": _filetime(ft)})
    return {"available": True, "entries": entries}


def collect_usage() -> dict:
    return {
        "userassist": collect_userassist(),
        "prefetch": collect_prefetch(),
        "bam": collect_bam(),
    }
