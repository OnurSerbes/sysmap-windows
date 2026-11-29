"""Paylaşılan runtime'ların tespiti (VC++, .NET, Java, Python, Node, WebView2, DirectX ...)."""
import os
import re
import shutil

from ..execs import run_readonly
from ..reg import VIEW32, VIEW64, read_value, read_values, subkeys

# (aile, ad kalıbı) - kurulu program adlarına uygulanır
CATALOG = [
    ("vcredist", r"Microsoft Visual C\+\+ .*(Redistributable|Runtime)"),
    ("dotnet", r"Microsoft (\.NET|ASP\.NET Core|Windows Desktop Runtime).*(Runtime|Host|SDK|Targeting|Shared Framework)"),
    ("dotnet", r"Microsoft \.NET( Framework)? \d"),
    ("java", r"\b(Java\(TM\)|Java \d|Java SE|JDK|JRE|OpenJDK|Temurin|Corretto|Zulu)\b"),
    ("python", r"^Python \d+\.\d+"),
    ("python", r"Python Launcher"),
    ("nodejs", r"^Node\.js"),
    ("webview2", r"WebView2"),
    ("directx", r"DirectX"),
    ("vsto", r"Visual Studio( \d+)? Tools for Office Runtime"),
    ("xna", r"XNA Framework"),
    ("physx", r"PhysX"),
    ("openal", r"^OpenAL"),
    ("vulkan", r"Vulkan Run ?Time"),
    ("windows_app_runtime", r"Windows App Runtime|WindowsAppRuntime"),
    ("air", r"Adobe AIR"),
    ("silverlight", r"Silverlight"),
    ("flash", r"Flash Player"),
    ("git", r"^Git( version|$| \d)"),
    ("msodbc", r"ODBC Driver|OLE DB Driver"),
    ("sqlclr", r"SQL Server .*(CLR Types|Native Client|LocalDB)"),
]
_CAT = [(f, re.compile(rx, re.I)) for f, rx in CATALOG]

APPX_FRAMEWORKS = [
    ("vclibs", r"^Microsoft\.VCLibs"),
    ("dotnet_native", r"^Microsoft\.NET\.(Native|CoreRuntime)"),
    ("windows_app_runtime", r"^Microsoft\.WindowsAppRuntime"),
    ("ui_xaml", r"^Microsoft\.UI\.Xaml"),
]
_APPX = [(f, re.compile(rx, re.I)) for f, rx in APPX_FRAMEWORKS]


def runtime_family(program_name: str):
    for fam, rx in _CAT:
        if rx.search(program_name or ""):
            return fam
    return None


def collect_runtimes(programs: list, appx: list) -> list:
    out = []
    for p in programs:
        fam = runtime_family(p["name"])
        if fam:
            out.append({"id": f"rt:{p['id']}", "family": fam, "name": p["name"], "version": p.get("version"),
                        "source": "uninstall_registry", "program_id": p["id"],
                        "location": p.get("install_location")})
    for a in appx:
        if not a.get("is_framework"):
            continue
        fam = next((f for f, rx in _APPX if rx.search(a["name"] or "")), "appx_framework")
        out.append({"id": f"rt:{a['id']}", "family": fam, "name": a["name"], "version": a.get("version"),
                    "source": "appx", "program_id": a["id"], "location": a.get("install_location")})

    # .NET Framework 4.x
    rel = read_value("HKLM", r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Release")
    if rel:
        ver = read_value("HKLM", r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", "Version")
        out.append({"id": "rt:netfx4", "family": "dotnet_framework", "name": ".NET Framework 4.x",
                    "version": ver, "release": rel, "source": "registry", "program_id": None,
                    "location": os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"Microsoft.NET\Framework64")})

    # .NET (Core) - dotnet --list-runtimes
    dn = shutil.which("dotnet")
    if dn:
        try:
            r = run_readonly([dn, "--list-runtimes"], timeout=30)
            for line in r.stdout.decode("utf-8", "replace").splitlines():
                m = re.match(r"(\S+)\s+(\S+)\s+\[(.+)\]", line.strip())
                if m:
                    out.append({"id": f"rt:dotnet:{m.group(1)}:{m.group(2)}", "family": "dotnet",
                                "name": m.group(1), "version": m.group(2), "source": "dotnet_cli",
                                "program_id": None, "location": os.path.join(m.group(3), m.group(2))})
        except Exception:
            pass

    # Python (PEP 514 kayıtları)
    for hive in ("HKLM", "HKCU"):
        for view in (VIEW64, VIEW32):
            for company in subkeys(hive, r"SOFTWARE\Python", view):
                for tag in subkeys(hive, rf"SOFTWARE\Python\{company}", view):
                    ip = read_value(hive, rf"SOFTWARE\Python\{company}\{tag}\InstallPath", "", view)
                    if ip:
                        out.append({"id": f"rt:py:{hive}:{company}:{tag}:{view}", "family": "python",
                                    "name": f"Python {tag} ({company})", "version": tag, "source": "registry",
                                    "program_id": None, "location": ip})

    # Java
    for view in (VIEW64, VIEW32):
        for root in (r"SOFTWARE\JavaSoft\Java Runtime Environment", r"SOFTWARE\JavaSoft\JDK",
                     r"SOFTWARE\JavaSoft\Java Development Kit"):
            for ver in subkeys("HKLM", root, view):
                jh = read_value("HKLM", f"{root}\\{ver}", "JavaHome", view)
                if jh:
                    out.append({"id": f"rt:java:{root}:{ver}:{view}", "family": "java", "name": f"Java {ver}",
                                "version": ver, "source": "registry", "program_id": None, "location": jh})

    # Aynı konumu gösteren kopyaları ayıkla (registry + uninstall)
    seen, uniq = set(), []
    for r in out:
        k = (r["family"], (r.get("location") or "").lower().rstrip("\\"), r["name"].lower())
        if k in seen:
            continue
        seen.add(k)
        uniq.append(r)
    return uniq
