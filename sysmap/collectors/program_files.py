"""Her kurulu programın klasörünü belirler ve içindeki exe'leri listeler (yalnızca dizin okuma)."""
import os
from collections import deque

from ..paths import location_class, norm_key, split_command

MAX_DEPTH = 3
MAX_EXES_PER_PROGRAM = 40
MAX_ENTRIES_PER_PROGRAM = 20000
MAX_TOTAL_EXES = 5000

_E = os.environ.get
_GENERIC = set()
for _v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles", "CommonProgramFiles(x86)",
           "CommonProgramW6432", "ProgramData", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "SystemRoot",
           "SystemDrive", "PUBLIC"):
    if _E(_v):
        _GENERIC.add(norm_key(_E(_v) + "\\"))
for _sub in (r"Programs", r"Microsoft", r"Temp"):
    if _E("LOCALAPPDATA"):
        _GENERIC.add(norm_key(os.path.join(_E("LOCALAPPDATA"), _sub)))
_BAD_PARTS = ("\\package cache", "\\installshield installation information", "\\windows\\installer",
              "\\microsoft\\windows\\start menu", "\\downloads")


def _usable_dir(d):
    if not d:
        return False
    k = norm_key(d)
    if k in _GENERIC or len(k) <= 3:
        return False
    if any(b in k + "\\" for b in _BAD_PARTS):
        return False
    if location_class(k) in ("system", "windows", "temp"):
        return False
    return os.path.isdir(d)


def infer_program_dir(p: dict):
    """(klasör, kaynak, install_location_var_ama_yok) döndürür."""
    il = (p.get("install_location") or "").strip().strip('"').rstrip("\\")
    if il:
        il = os.path.expandvars(il)
        if _usable_dir(il):
            return il, "install_location", False
        if not os.path.isdir(il) and len(il) > 3:
            return None, None, True
    for field in ("display_icon", "uninstall_string"):
        v = p.get(field)
        if not v:
            continue
        v = v.split(",")[0] if field == "display_icon" and not v.strip().startswith('"') else v
        path, _ = split_command(v)
        if not path or os.path.basename(path).lower() in ("msiexec.exe", "rundll32.exe", "cmd.exe"):
            continue
        d = os.path.dirname(path)
        if _usable_dir(d):
            return d, field, False
    return None, None, False


def _walk_exes(root):
    # Genişlik öncelikli: sığ klasörlerdeki ana exe'ler önce bulunur
    found, seen = [], 0
    stack = deque([(root, 0)])
    while stack and len(found) < MAX_EXES_PER_PROGRAM and seen < MAX_ENTRIES_PER_PROGRAM:
        d, depth = stack.popleft()
        try:
            with os.scandir(d) as it:
                for e in it:
                    seen += 1
                    try:
                        if e.is_dir(follow_symlinks=False):
                            if depth < MAX_DEPTH:
                                stack.append((e.path, depth + 1))
                        elif e.name.lower().endswith(".exe"):
                            found.append(e.path)
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def annotate_programs(programs: list) -> list:
    """programs listesine dir/dir_source/dir_missing/exe_files ekler; tüm exe yollarını döndürür."""
    all_exes = []
    for p in programs:
        d, src, missing = infer_program_dir(p)
        p["dir"], p["dir_source"], p["install_location_missing"] = d, src, missing
        p["exe_files"] = []
        # Kaldırıcı dosyası var mı?
        us = p.get("uninstall_string")
        if us:
            up, _ = split_command(us)
            base = os.path.basename(up or "").lower()
            p["uninstaller_exists"] = True if base in ("msiexec.exe", "rundll32.exe") else bool(up and os.path.isfile(up))
        else:
            p["uninstaller_exists"] = None
        if d and len(all_exes) < MAX_TOTAL_EXES:
            exes = _walk_exes(d)
            p["exe_files"] = exes
            all_exes += exes
    return all_exes
