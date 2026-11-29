"""Runtime grupları: hangi program hangi runtime'ı SAĞLAR, hangi exe hangisine İHTİYAÇ duyar."""
import re

VC_YEAR_CODE = {"2005": 8, "2008": 9, "2010": 10, "2012": 11, "2013": 12}
VC_LABEL = {8: "2005", 9: "2008", 10: "2010", 11: "2012", 12: "2013", 14: "2015-2022"}
_VC_DLL = re.compile(r"^(msvcr|msvcp|mfc|mfcm|vcruntime|concrt|vcomp|vccorlib|vcamp)(\d{2,3})", re.I)
_PY_DLL = re.compile(r"^python(\d)(\d{1,2})\.dll$", re.I)
_DX_DLL = re.compile(r"^(d3dx9_\d+|d3dx10(_\d+)?|d3dx11_\d+|xinput1_[123]|xaudio2_[0-7]|x3daudio1_\d+|"
                     r"d3dcompiler_(3\d|4[0-3])|xactengine\d_\d+|d3dcsx_\d+)\.dll$", re.I)
_PHYSX_DLL = re.compile(r"^(physxloader|physxcore|physx3\w*|physxcooking\w*|nxcooking)\.dll$", re.I)

ARCHES = ("x86", "x64", "arm64")


def vc_code_from_dll(name: str):
    m = _VC_DLL.match(name)
    if not m:
        return None
    num = int(m.group(2))
    return {80: 8, 90: 9, 100: 10, 110: 11, 120: 12, 140: 14}.get(num)


def group_label(gid: str) -> str:
    parts = gid.split(":")
    fam = parts[1]
    if fam == "vcredist":
        return f"VC++ {VC_LABEL.get(int(parts[2]), parts[2])} Runtime ({parts[3]})"
    if fam == "dotnet":
        if parts[2] == "host":
            return f".NET Host / FX Resolver ({parts[3]})"
        return f".NET {parts[3]} - {parts[2].replace('Microsoft.', '')} ({parts[4]})"
    if fam == "python":
        return f"Python {parts[2]}"
    names = {"netfx": ".NET Framework 4.x", "java": "Java Runtime", "webview2": "Edge WebView2 Runtime",
             "directx": "DirectX (legacy redistributable)", "physx": "NVIDIA PhysX", "openal": "OpenAL",
             "vulkan": "Vulkan Runtime", "windows_app_runtime": "Windows App Runtime (WinAppSDK)"}
    return names.get(fam, gid)


# ---- Sağlayıcı (provider) eşleme: program adı -> grup id'leri -----------------

_VC_PROG = re.compile(r"Visual C\+\+ (\d{4})(?:-(\d{4}))?.*?\b(x64|x86|amd64|arm64)\b", re.I)
_DOTNET_PROG = [
    (re.compile(r"Windows Desktop Runtime\s*-?\s*(?P<maj>\d+)\.", re.I), "Microsoft.WindowsDesktop.App"),
    (re.compile(r"ASP\.NET Core\s*(?P<maj>\d+)\.\S*.*(Shared Framework|Runtime|Hosting Bundle)", re.I), "Microsoft.AspNetCore.App"),
    (re.compile(r"\.NET( Core)? Runtime\s*-?\s*(?P<maj>\d+)\.", re.I), "Microsoft.NETCore.App"),
    (re.compile(r"\.NET( Core)? Host(\s*FX Resolver)?\s*-?\s*(?P<maj>\d+)\.", re.I), "host"),
]
_PY_PROG = re.compile(r"^Python (\d+)\.(\d+)", re.I)
_SIMPLE = [
    (re.compile(r"WebView2", re.I), "rtg:webview2"),
    (re.compile(r"PhysX", re.I), "rtg:physx"),
    (re.compile(r"^OpenAL", re.I), "rtg:openal"),
    (re.compile(r"Vulkan Run ?Time", re.I), "rtg:vulkan"),
    (re.compile(r"DirectX", re.I), "rtg:directx"),
    (re.compile(r"Windows App Runtime|WindowsAppRuntime", re.I), "rtg:windows_app_runtime"),
    (re.compile(r"\b(Java\(TM\)|Java \d+|Java SE|JDK|JRE|OpenJDK|Temurin|Corretto|Zulu)\b", re.I), "rtg:java"),
]


def program_provides(name: str) -> list:
    name = name or ""
    out = []
    m = _VC_PROG.search(name)
    if m:
        year = int(m.group(2) or m.group(1))
        code = 14 if year >= 2015 else VC_YEAR_CODE.get(m.group(1))
        arch = "x64" if m.group(3).lower() in ("x64", "amd64") else m.group(3).lower()
        if code:
            out.append(f"rtg:vcredist:{code}:{arch}")
    for rx, fw in _DOTNET_PROG:
        m = rx.search(name)
        if m:
            am = re.search(r"\((x64|x86|arm64)\)", name, re.I)
            arch = am.group(1).lower() if am else "x64"
            out.append(f"rtg:dotnet:host:{arch}" if fw == "host" else f"rtg:dotnet:{fw}:{m.group('maj')}:{arch}")
            break
    m = _PY_PROG.match(name)
    if m and not re.search(r"launcher", name, re.I):
        out.append(f"rtg:python:{m.group(1)}.{m.group(2)}")
    for rx, gid in _SIMPLE:
        if rx.search(name):
            out.append(gid)
            break
    return out


def group_depends(gid: str) -> list:
    """Runtime grupları arasındaki bağımlılıklar (örn. WindowsDesktop 8 -> NETCore 8 -> host)."""
    p = gid.split(":")
    if p[1] == "dotnet" and p[2] in ("Microsoft.WindowsDesktop.App", "Microsoft.AspNetCore.App"):
        return [f"rtg:dotnet:Microsoft.NETCore.App:{p[3]}:{p[4]}"]
    if p[1] == "dotnet" and p[2] == "Microsoft.NETCore.App":
        return [f"rtg:dotnet:host:{p[4]}"]
    return []


def latest_wins(gid: str) -> bool:
    """.NET: aynı ana sürümün yalnızca EN YENİ yaması kullanılır (varsayılan roll-forward)."""
    return gid.startswith("rtg:dotnet:")


def version_key(v: str):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


# ---- İhtiyaç (needs) eşleme: PE dosyası -> grup id'leri ---------------------

def runtime_needs(f: dict) -> list:
    """[(grup_id, kanıt_metni)] döndürür."""
    pe = f.get("pe")
    if not pe:
        return []
    arch = pe["machine"] if pe["machine"] in ARCHES else "x64"
    local = {n.lower() for n in pe.get("local_dlls") or []}
    out = {}
    names = [(n, "") for n in pe["imports"] + pe["delay_imports"]]
    names += [(n, " (indirectly, via an app-local DLL)") for n in pe.get("transitive_imports") or []]
    for n, via in names:
        ev = f"imports {n}{via}"
        code = vc_code_from_dll(n)
        if code and n not in local:
            out.setdefault(f"rtg:vcredist:{code}:{arch}", ev)
            continue
        m = _PY_DLL.match(n)
        if m and n not in local:
            out.setdefault(f"rtg:python:{m.group(1)}.{m.group(2)}", ev)
        elif n == "jvm.dll" and n not in local:
            out.setdefault("rtg:java", ev)
        elif n == "webview2loader.dll" or n == "embeddedbrowserwebview.dll":
            out.setdefault("rtg:webview2", f"uses {n}{via}")
        elif _DX_DLL.match(n) and n not in local:
            out.setdefault("rtg:directx", ev)
        elif _PHYSX_DLL.match(n) and n not in local:
            out.setdefault("rtg:physx", ev)
        elif n == "openal32.dll" and n not in local:
            out.setdefault("rtg:openal", ev)
        elif n == "vulkan-1.dll" and n not in local:
            out.setdefault("rtg:vulkan", ev)
        elif n.startswith("microsoft.windowsappruntime.bootstrap"):
            out.setdefault("rtg:windows_app_runtime", f"uses {n}{via}")
    app = f.get("app") or {}
    dn = app.get("dotnet")
    if dn and not dn.get("self_contained") and not dn.get("error"):
        for fw in dn.get("frameworks") or []:
            name, ver = fw.get("name"), str(fw.get("version") or "")
            if name and ver:
                out.setdefault(f"rtg:dotnet:{name}:{ver.split('.')[0]}:{arch}", f"runtimeconfig.json: {name} {ver}")
    elif pe.get("dotnet_clr") and not dn:
        out.setdefault("rtg:netfx", ".NET (CLR) assembly without runtimeconfig -> .NET Framework")
    return list(out.items())
