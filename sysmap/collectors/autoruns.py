"""Açılışta çalışan öğeler: Run anahtarları, Startup klasörleri, Winlogon, IFEO, AppInit, WMI abonelikleri."""
import os

from ..execs import run_ps_json
from ..paths import parse_command
from ..reg import VIEW32, VIEW64, read_value, read_values, subkeys

RUN_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", VIEW64),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", VIEW32),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", VIEW64),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", VIEW32),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", VIEW64),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", VIEW64),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", VIEW64),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", VIEW64),
]

APPROVED = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"


def _approved_state(hive: str, sub: str, name: str, view=VIEW64):
    """Görev Yöneticisi > Başlangıç'taki etkin/devre dışı durumu. None = kayıt yok (etkin)."""
    raw = read_value(hive, f"{APPROVED}\\{sub}", name, view)
    if not raw or not isinstance(raw, str) or len(raw) < 2:
        return None
    return "disabled" if int(raw[:2], 16) & 1 else "enabled"


def _entry(kind, location, name, command, approved=None, extra=None):
    e = {
        "id": f"auto:{kind}:{location}:{name}",
        "kind": kind,
        "location": location,
        "name": name,
        "command": command,
        "launch": parse_command(command) if command else None,
        "startup_approved": approved,
    }
    if extra:
        e.update(extra)
    return e


LNK_PS = r"""
$paths = [Console]::In.ReadToEnd() | ConvertFrom-Json
$sh = New-Object -ComObject WScript.Shell
$r = foreach ($p in $paths) {
  try { $l = $sh.CreateShortcut($p); [pscustomobject]@{ Path=$p; Target=$l.TargetPath; Arguments=$l.Arguments } }
  catch { [pscustomobject]@{ Path=$p; Target=$null; Arguments=$null } }
}
ConvertTo-Json -InputObject @($r) -Depth 3 -Compress
"""


def resolve_shortcuts(paths: list) -> dict:
    """.lnk dosyalarının hedefini okur (CreateShortcut yalnızca okur; Save çağrılmaz)."""
    if not paths:
        return {}
    return {r["Path"]: r for r in run_ps_json(LNK_PS, stdin_obj=paths)}


WMI_PS = r"""
$r = Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer | ForEach-Object {
  [pscustomobject]@{ Name=$_.Name; Class=$_.CimClass.CimClassName; CommandLine=$_.CommandLineTemplate;
    ExecutablePath=$_.ExecutablePath; ScriptEngine=$_.ScriptingEngine; ScriptFile=$_.ScriptFileName;
    HasScriptText=[bool]$_.ScriptText }
}
ConvertTo-Json -InputObject @($r) -Depth 3 -Compress
"""

DEFAULT_WINLOGON = {
    "Shell": {"explorer.exe"},
    "Userinit": {r"c:\windows\system32\userinit.exe,", r"c:\windows\system32\userinit.exe"},
}


def collect_autoruns() -> list:
    out = []
    # Run / RunOnce
    for hive, path, view in RUN_KEYS:
        vals = read_values(hive, path, view) or {}
        loc = f"{hive}\\{path}" + (" (WOW6432Node)" if view == VIEW32 else "")
        sub = "Run32" if view == VIEW32 else "Run"
        for name, cmd in vals.items():
            if not name or not isinstance(cmd, str):
                continue
            out.append(_entry("run_key", loc, name, cmd, _approved_state(hive, sub, name)))

    # Startup klasörleri
    folders = [
        ("user", os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")),
        ("machine", os.path.join(os.environ.get("ProgramData", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp")),
    ]
    files = []
    for scope, folder in folders:
        if os.path.isdir(folder):
            for f in os.listdir(folder):
                if f.lower() == "desktop.ini":
                    continue
                files.append((scope, folder, os.path.join(folder, f)))
    lnks = resolve_shortcuts([p for _, _, p in files if p.lower().endswith(".lnk")])
    for scope, folder, p in files:
        name = os.path.basename(p)
        hive = "HKCU" if scope == "user" else "HKLM"
        approved = _approved_state(hive, "StartupFolder", name)
        if p.lower().endswith(".lnk"):
            l = lnks.get(p) or {}
            tgt = l.get("Target") or ""
            cmd = (f'"{tgt}" {l.get("Arguments") or ""}'.strip()) if tgt else None
            out.append(_entry("startup_folder", folder, name, cmd, approved, {"file": p, "shortcut": True}))
        else:
            out.append(_entry("startup_folder", folder, name, f'"{p}"', approved, {"file": p, "shortcut": False}))

    # Winlogon
    wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    for name in ("Shell", "Userinit"):
        v = read_value("HKLM", wl, name)
        if v:
            nondefault = v.strip().lower() not in DEFAULT_WINLOGON[name]
            for part in [x for x in v.split(",") if x.strip()]:
                out.append(_entry("winlogon", "HKLM\\" + wl, name, part.strip(), None,
                                  {"non_default": nondefault, "full_value": v}))

    # AppInit_DLLs (her süreçte yüklenir - nadiren meşru)
    for view in (VIEW64, VIEW32):
        p = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
        v = read_value("HKLM", p, "AppInit_DLLs", view)
        enabled = read_value("HKLM", p, "LoadAppInit_DLLs", view)
        if v and v.strip():
            for dll in v.replace(",", " ").split():
                out.append(_entry("appinit", "HKLM\\" + p, dll, f'"{dll}"', None, {"load_enabled": enabled == 1}))

    # IFEO Debugger (bir programı başka bir programla "kaçırma")
    ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    for view in (VIEW64, VIEW32):
        for sk in subkeys("HKLM", ifeo, view):
            dbg = read_value("HKLM", f"{ifeo}\\{sk}", "Debugger", view)
            if dbg:
                out.append(_entry("ifeo_debugger", "HKLM\\" + ifeo, sk, dbg, None, {"hijacked_image": sk}))
        spe = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
        for sk in subkeys("HKLM", spe, view):
            mon = read_value("HKLM", f"{spe}\\{sk}", "MonitorProcess", view)
            if mon:
                out.append(_entry("silent_process_exit", "HKLM\\" + spe, sk, mon, None, {"hijacked_image": sk}))

    # WMI kalıcı abonelikleri (genelde admin gerekir)
    try:
        for c in run_ps_json(WMI_PS):
            cmd = c.get("CommandLine") or c.get("ExecutablePath")
            out.append(_entry("wmi_consumer", "root\\subscription", c.get("Name") or "?", cmd, None,
                              {"consumer_class": c.get("Class"), "script_engine": c.get("ScriptEngine"),
                               "script_file": c.get("ScriptFile"), "has_inline_script": c.get("HasScriptText")}))
    except Exception:
        pass
    return out
