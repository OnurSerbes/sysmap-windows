"""Minimal, salt okunur PE (exe/dll/sys) başlık ayrıştırıcı.

İçeri aktarılan DLL'leri (import + delay import), mimariyi ve .NET (CLR) başlığını çıkarır.
Ek olarak .NET apphost için *.runtimeconfig.json ve Electron paketlemesini tespit eder.
"""
import json
import os
import struct

MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C4: "arm"}
SUBSYSTEMS = {1: "native", 2: "gui", 3: "console", 9: "wince", 10: "efi_app", 16: "boot"}


def parse_pe(path: str):
    try:
        with open(path, "rb") as f:
            return _parse(f)
    except (OSError, struct.error, ValueError, IndexError):
        return None


def _parse(f):
    mz = f.read(64)
    if len(mz) < 64 or mz[:2] != b"MZ":
        return None
    lfanew = struct.unpack_from("<I", mz, 0x3C)[0]
    f.seek(lfanew)
    hdr = f.read(24)
    if len(hdr) < 24 or hdr[:4] != b"PE\0\0":
        return None
    machine, nsec, _, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", hdr, 4)
    opt = f.read(opt_size)
    magic = struct.unpack_from("<H", opt, 0)[0]
    is64 = magic == 0x20B
    image_base = struct.unpack_from("<Q", opt, 24)[0] if is64 else struct.unpack_from("<I", opt, 28)[0]
    subsystem = struct.unpack_from("<H", opt, 68)[0]
    nrva_off, dd_off = (108, 112) if is64 else (92, 96)
    nrva = min(struct.unpack_from("<I", opt, nrva_off)[0], 16)
    dirs = [struct.unpack_from("<II", opt, dd_off + 8 * i) for i in range(nrva) if dd_off + 8 * i + 8 <= len(opt)]
    sec = f.read(40 * nsec)
    sections = []
    for i in range(nsec):
        _, vsize, vaddr, rawsize, rawptr = struct.unpack_from("<8sIIII", sec, 40 * i)
        sections.append((vaddr, max(vsize, rawsize), rawptr))

    def rva2off(rva):
        for va, sz, raw in sections:
            if va <= rva < va + sz:
                return raw + (rva - va)
        return None

    def read_str(rva):
        off = rva2off(rva)
        if off is None:
            return None
        f.seek(off)
        s = f.read(260).split(b"\0", 1)[0]
        return s.decode("ascii", "replace") if s else None

    imports, delay = [], []
    if len(dirs) > 1 and dirs[1][0]:
        off = rva2off(dirs[1][0])
        for i in range(1024 if off is not None else 0):
            f.seek(off + 20 * i)
            d = f.read(20)
            if len(d) < 20:
                break
            name_rva = struct.unpack_from("<I", d, 12)[0]
            if not name_rva and not any(d):
                break
            n = read_str(name_rva) if name_rva else None
            if n:
                imports.append(n.lower())
    if len(dirs) > 13 and dirs[13][0]:
        off = rva2off(dirs[13][0])
        for i in range(512 if off is not None else 0):
            f.seek(off + 32 * i)
            d = f.read(32)
            if len(d) < 32:
                break
            attrs, name = struct.unpack_from("<II", d, 0)
            if not name:
                break
            rva = name if attrs & 1 else name - image_base  # eski stil VA kullanır
            n = read_str(rva) if 0 < rva < 0x7FFFFFFF else None
            if n:
                delay.append(n.lower())
    clr = len(dirs) > 14 and dirs[14][0] != 0
    return {
        "machine": MACHINES.get(machine, hex(machine)),
        "is_dll": bool(chars & 0x2000),
        "subsystem": SUBSYSTEMS.get(subsystem, subsystem),
        "imports": sorted(set(imports)),
        "delay_imports": sorted(set(delay) - set(imports)),
        "dotnet_clr": clr,
    }


def app_extras(path: str) -> dict:
    """exe'nin yanındaki ipuçları: .NET runtimeconfig, Electron (app.asar), hangi import DLL'leri uygulama içinde."""
    d = os.path.dirname(path)
    stem = os.path.splitext(path)[0]
    out = {}
    rc = stem + ".runtimeconfig.json"
    if os.path.isfile(rc):
        try:
            with open(rc, encoding="utf-8-sig") as f:
                opts = (json.load(f) or {}).get("runtimeOptions", {})
            fws = opts.get("frameworks") or ([opts["framework"]] if opts.get("framework") else [])
            out["dotnet"] = {
                "frameworks": [{"name": x.get("name"), "version": x.get("version")} for x in fws],
                "self_contained": bool(opts.get("includedFrameworks")),
                "roll_forward": opts.get("rollForward"),
            }
        except (OSError, ValueError):
            out["dotnet"] = {"error": "runtimeconfig could not be read"}
    if os.path.isfile(os.path.join(d, "resources", "app.asar")):
        out["electron"] = True
    return out


def annotate_files(files: dict) -> None:
    """files sözlüğündeki her PE dosyasına 'pe' ve 'app' alanlarını ekler (yerinde).

    Uygulama içi (exe ile aynı klasördeki) DLL'lerin import'ları da bir seviye okunur:
    oyun motorları VC++ / DirectX'i çoğunlukla kendi DLL'leri üzerinden yükler.
    """
    cache = {}

    def cached(path):
        if path not in cache:
            cache[path] = parse_pe(path)
        return cache[path]

    for rec in files.values():
        p = rec["path"]
        if not rec.get("exists") or not p.lower().endswith((".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr")):
            continue
        pe = parse_pe(p)
        if not pe:
            continue
        d = os.path.dirname(p)
        direct = pe["imports"] + pe["delay_imports"]
        pe["local_dlls"] = [n for n in direct if os.path.isfile(os.path.join(d, n))]
        trans = set()
        if p.lower().endswith(".exe"):
            for n in pe["local_dlls"][:40]:
                sub = cached(os.path.join(d, n))
                for x in (sub or {}).get("imports", []) + (sub or {}).get("delay_imports", []):
                    if x not in direct and not os.path.isfile(os.path.join(d, x)):
                        trans.add(x)
        pe["transitive_imports"] = sorted(trans)
        rec["pe"] = pe
        extras = app_extras(p) if p.lower().endswith(".exe") else {}
        if extras:
            rec["app"] = extras
