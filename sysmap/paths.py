"""Komut satırı / yol çözümleme ve konum sınıflandırma (dosya sistemine yalnızca bakar)."""
import os
import re
import shlex

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")
SYSTEM32 = os.path.join(WINDIR, "System32")


def normalize_raw(p: str) -> str:
    p = (p or "").strip().strip("\x00")
    p = os.path.expandvars(p)
    if p.startswith("\\??\\"):
        p = p[4:]
    low = p.lower()
    if low.startswith("\\systemroot\\"):
        p = WINDIR + p[11:]
    elif low.startswith("systemroot\\"):
        p = WINDIR + "\\" + p[11:]
    elif low.startswith("system32\\") or low.startswith("syswow64\\"):
        p = os.path.join(WINDIR, p)
    return p


def _search_dirs():
    dirs = [SYSTEM32, WINDIR, os.path.join(SYSTEM32, "WindowsPowerShell", "v1.0")]
    dirs += [d for d in os.environ.get("PATH", "").split(";") if d]
    return dirs


def resolve_file(cand: str, search: bool = False):
    c = cand.strip().strip('"').strip()
    if not c:
        return None
    exts = [""] if os.path.splitext(c)[1] else ["", ".exe"]
    if "\\" in c or "/" in c or ":" in c:
        for e in exts:
            p = c + e
            if os.path.isfile(p):
                return os.path.abspath(p)
        return None
    if not search:
        return None
    for d in _search_dirs():
        for e in exts:
            p = os.path.join(d, c + e)
            if os.path.isfile(p):
                return os.path.abspath(p)
    return None


def split_command(cmd: str):
    """Windows'un yaptığı gibi bir komut satırını (exe_yolu, argümanlar) olarak ayırır.

    Dosya bulunamazsa normalize edilmiş ham yol döner (exists=False olarak işaretlenir).
    """
    s = normalize_raw(cmd)
    if not s:
        return None, ""
    if s.startswith('"'):
        end = s.find('"', 1)
        if end == -1:
            raw = s[1:]
            return resolve_file(raw, True) or raw, ""
        raw = s[1:end]
        return resolve_file(raw, True) or raw, s[end + 1:].strip()
    parts = s.split(" ")
    for i in range(1, len(parts) + 1):
        cand = " ".join(parts[:i])
        r = resolve_file(cand, search=(i == 1))
        if r:
            return r, " ".join(parts[i:]).strip()
    # Dosya yok: yolun nerede bittiğini çalıştırılabilir uzantıdan tahmin et
    for i in range(1, len(parts) + 1):
        if _EXEC_EXT.search(parts[i - 1]):
            return " ".join(parts[:i]), " ".join(parts[i:]).strip()
    return parts[0], " ".join(parts[1:]).strip()


_EXEC_EXT = re.compile(r"\.(exe|dll|sys|com|scr|cpl|bat|cmd|ps1|vbs|js|jse|wsf|hta|msc|jar|py|pyw)$", re.I)


def tokenize(s: str) -> list:
    try:
        toks = shlex.split(s, posix=False)
    except ValueError:
        toks = s.split()
    return [t[1:-1] if len(t) >= 2 and t[0] == t[-1] == '"' else t for t in toks]


# Başka kodu çalıştırmak için sıkça kötüye kullanılan Windows programları
HOST_BINARIES = {
    "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "msiexec.exe", "certutil.exe",
    "bitsadmin.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe",
    "forfiles.exe", "conhost.exe", "javaw.exe", "java.exe", "python.exe",
    "pythonw.exe", "node.exe", "wmic.exe", "hh.exe", "schtasks.exe",
}


def _payload(raw: str) -> dict:
    raw = raw.strip().strip('"')
    if re.match(r"^(https?|ftp)://", raw, re.I):
        return {"raw": raw, "path": None, "exists": False, "remote": True}
    norm = normalize_raw(raw)
    path = resolve_file(norm, search=True)
    return {"raw": raw, "path": path or norm, "exists": bool(path), "remote": False}


def parse_command(cmd: str, _depth: int = 0) -> dict:
    """Bir başlatma komutunu analiz eder: ana exe, aracı (host) program, asıl yük, şüpheli bayraklar."""
    res = {"raw": cmd, "path": None, "exists": False, "args": "", "host": None,
           "payloads": [], "flags": []}
    if not cmd or not str(cmd).strip():
        return res
    path, args = split_command(str(cmd))
    res["path"] = path
    res["exists"] = bool(path and os.path.isfile(path))
    res["args"] = args
    if not res["exists"]:
        res["flags"].append("missing_target")
    base = os.path.basename(path or "").lower()
    if base in HOST_BINARIES:
        res["host"] = base
    toks = tokenize(args)
    low = [t.lower() for t in toks]
    payloads, flags = [], res["flags"]

    if base == "rundll32.exe":
        rest = [t for t in toks if not t.startswith(("/", "-"))]
        if rest:
            payloads.append(_payload(rest[0].split(",")[0]))
    elif base == "regsvr32.exe":
        rest = [t for t in toks if not t.startswith(("/", "-"))]
        if rest:
            payloads.append(_payload(rest[-1]))
        if any(t.startswith(("/i:", "-i:")) and "http" in t for t in low):
            flags.append("remote_scriptlet")
    elif base in ("wscript.exe", "cscript.exe", "mshta.exe", "hh.exe"):
        rest = [t for t in toks if not t.startswith(("/", "-"))]
        if rest:
            payloads.append(_payload(rest[0]))
        if base == "mshta.exe" and re.search(r"(javascript|vbscript):", args, re.I):
            flags.append("inline_script")
    elif base in ("powershell.exe", "pwsh.exe"):
        has_file = False
        for i, t in enumerate(low):
            if t in ("-file", "-f") and i + 1 < len(toks):
                payloads.append(_payload(toks[i + 1]))
                has_file = True
            if t == "-ec" or (len(t) >= 2 and "-encodedcommand".startswith(t)):
                flags.append("encoded_command")
            if t in ("-w", "-windowstyle", "-win") and i + 1 < len(low) and low[i + 1] == "hidden":
                flags.append("hidden_window")
            if "downloadstring" in t or "downloadfile" in t or "iwr" == t or "invoke-webrequest" in t:
                flags.append("download")
        if not has_file and toks:
            flags.append("inline_script")
    elif base in ("python.exe", "pythonw.exe", "node.exe"):
        rest = [t for t in toks if not t.startswith("-")]
        if rest:
            payloads.append(_payload(rest[0]))
    elif base in ("java.exe", "javaw.exe"):
        for i, t in enumerate(low):
            if t == "-jar" and i + 1 < len(toks):
                payloads.append(_payload(toks[i + 1]))
    elif base == "cmd.exe" and _depth < 3:
        m = re.search(r"/[ck]\s+(.*)$", args, re.I | re.S)
        if m:
            inner = m.group(1).strip()
            if len(inner) >= 2 and inner[0] == inner[-1] == '"':
                inner = inner[1:-1]
            sub = parse_command(inner, _depth + 1)
            if sub["path"]:
                payloads.append({"raw": sub["raw"], "path": sub["path"],
                                 "exists": sub["exists"], "remote": False})
            payloads += sub["payloads"]
            flags += [f for f in sub["flags"] if f not in flags]

    res["payloads"] = payloads
    if any(not p["exists"] and not p.get("remote") for p in payloads):
        flags.append("missing_payload")
    if any(p.get("remote") for p in payloads):
        flags.append("remote_payload")
    res["flags"] = sorted(set(flags))
    return res


# ---- Konum sınıflandırma -------------------------------------------------

def _envdir(name):
    v = os.environ.get(name)
    return os.path.normcase(os.path.abspath(v)) + "\\" if v else None


_PF = [d for d in (_envdir("ProgramFiles"), _envdir("ProgramFiles(x86)"), _envdir("ProgramW6432")) if d]
_WIN = os.path.normcase(WINDIR) + "\\"
_PD = _envdir("ProgramData")
_TEMPS = [d for d in (_envdir("TEMP"), _envdir("TMP"), _WIN + "temp\\") if d]
_APPDATA = [d for d in (_envdir("LOCALAPPDATA"), _envdir("APPDATA")) if d]
_USERS = os.path.normcase(os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "Users")) + "\\"


def location_class(path: str) -> str:
    """system | windows | appx | program_files | programdata | temp | user_appdata | user_profile | other"""
    if not path:
        return "unknown"
    p = os.path.normcase(os.path.abspath(path))
    if any(p.startswith(d + "windowsapps\\") for d in _PF):
        return "appx"  # MSIX paketi: imza paket düzeyinde, dosya Authenticode'suz olabilir
    if any(p.startswith(t) for t in _TEMPS):
        return "temp"
    if p.startswith(_WIN):
        rest = p[len(_WIN):]
        if rest.startswith(("system32\\", "syswow64\\", "winsxs\\", "sysnative\\")):
            return "system"
        return "windows"
    if any(p.startswith(d) for d in _PF):
        return "program_files"
    if _PD and p.startswith(_PD):
        return "programdata"
    if any(p.startswith(d) for d in _APPDATA) or (p.startswith(_USERS) and "\\appdata\\" in p):
        return "user_appdata"
    if p.startswith(_USERS):
        return "user_profile"
    return "other"


def norm_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))
