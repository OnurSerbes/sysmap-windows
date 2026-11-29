"""Sınıflandırma motorunun temel kuralları - sentetik snapshot üzerinde."""
import unittest
from datetime import datetime, timedelta, timezone

from sysmap.analysis.graph import analyze
from sysmap.paths import norm_key

NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)


def _file(path, signed=True, signer="Contoso Ltd", loc="program_files", imports=(), machine="x64", os_bin=False):
    return {
        "path": path, "exists": True, "location": loc,
        "signature": {"status": "Valid" if signed else "NotSigned", "signer": signer if signed else None,
                      "is_os_binary": os_bin, "timestamped": signed},
        "version_info": {"company": "Contoso", "product": "X"},
        "pe": {"machine": machine, "imports": list(imports), "delay_imports": [], "local_dlls": [],
               "dotnet_clr": False, "is_dll": False, "subsystem": "gui"},
    }


def _prog(pid, name, d=None, exes=(), version="1.0", system_component=False):
    return {"id": pid, "name": name, "registry_key": f"HKLM\\X\\{pid}", "dir": d, "exe_files": list(exes),
            "version": version, "publisher": "Contoso Ltd", "system_component": system_component,
            "uninstaller_exists": True, "install_location_missing": False}


def _launch(path, exists=True):
    return {"raw": path, "path": path, "exists": exists, "args": "", "host": None, "payloads": [],
            "flags": [] if exists else ["missing_target"]}


def build():
    good = r"C:\Program Files\GoodApp\good.exe"
    py = r"C:\Users\u\AppData\Local\Programs\Python\Python312\python.exe"
    sys_svc = r"C:\Windows\System32\svchost.exe"
    files = {
        norm_key(good): _file(good, imports=["vcruntime140.dll", "python312.dll", "kernel32.dll"]),
        norm_key(py): _file(py, signed=False, loc="user_appdata"),
        norm_key(sys_svc): _file(sys_svc, signer="Microsoft Windows", loc="system", os_bin=True),
    }
    programs = [
        _prog("prog:good", "GoodApp", r"C:\Program Files\GoodApp", [good]),
        _prog("prog:vc14", "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810"),
        _prog("prog:vc12", "Microsoft Visual C++ 2012 Redistributable (x64) - 11.0.61030"),
        _prog("prog:py", "Python 3.12.6 (64-bit)", r"C:\Users\u\AppData\Local\Programs\Python\Python312", [py]),
        _prog("prog:net_old", "Microsoft .NET Runtime - 8.0.11 (x64)"),
        _prog("prog:net_new", "Microsoft .NET Runtime - 8.0.22 (x64)"),
    ]
    services = [
        {"id": "svc:Core", "name": "Core", "display_name": "Core", "state": "Running", "start_mode": "Auto",
         "launch": _launch(sys_svc), "depends_on": [], "depends_on_group": [], "group": None},
        {"id": "svc:Ghost", "name": "Ghost", "display_name": "Ghost Service", "state": "Stopped", "start_mode": "Auto",
         "launch": _launch(r"C:\Program Files\Gone\ghost.exe", exists=False), "depends_on": ["Core"],
         "depends_on_group": [], "group": None},
    ]
    return {
        "schema": 2, "created_at": NOW.isoformat(), "machine": {"is_admin": True},
        "programs": programs, "appx": [], "services": services, "drivers": [], "tasks": [], "autoruns": [],
        "processes": [], "network": [], "runtimes": [], "files": files,
        "usage": {"userassist": [{"path": good, "run_count": 12,
                                  "last_run": (NOW - timedelta(days=3)).isoformat()}],
                  "prefetch": {"entries": []}, "bam": {"entries": []}},
    }


class AnalysisRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = analyze(build())
        cls.n = {x["id"]: x for x in cls.a["nodes"]}

    def test_used_program(self):
        self.assertEqual(self.n["prog:good"]["cls"], "used")

    def test_runtime_required_via_used_program(self):
        self.assertEqual(self.n["rtg:vcredist:14:x64"]["cls"], "required")
        self.assertEqual(self.n["prog:vc14"]["cls"], "required")
        reason = self.n["prog:vc14"]["necessity"]["reason"]
        self.assertIn("GoodApp", reason["en"])
        self.assertIn("GoodApp", reason["tr"])

    def test_unused_runtime(self):
        self.assertEqual(self.n["prog:vc12"]["cls"], "unused")

    def test_dependency_does_not_grant_trust(self):
        """Güvenilir bir uygulama imzasız bir runtime'a bağlı: GEREKLİ ama GÜVENİLİR DEĞİL."""
        py = self.n["prog:py"]
        self.assertEqual(py["necessity"]["level"], "required")
        self.assertNotEqual(py["trust"]["level"], "trusted")
        self.assertEqual(py["cls"], "suspicious")

    def test_superseded_dotnet_patch(self):
        self.assertEqual(self.n["prog:net_old"]["cls"], "unused")
        self.assertIn("8.0.22", self.n["prog:net_old"]["necessity"]["reason"]["en"])
        self.assertNotIn("Older patch", (self.n["prog:net_new"]["necessity"].get("reason") or {}).get("en", ""))

    def test_texts_are_bilingual(self):
        """Every user-facing text in the analysis carries both languages."""
        def check(v, where):
            if v is None:
                return
            self.assertIsInstance(v, dict, where)
            self.assertTrue(v.get("en") and v.get("tr"), where)
        for x in self.a["nodes"]:
            check(x["advice"], x["id"])
            check(x["orphan"], x["id"])
            check(x["necessity"].get("reason"), x["id"])
            for r in x["trust"]["reasons"]:
                check(r["t"], x["id"])
        for c in self.a["classes"]:
            check(c["label"], c["id"])

    def test_report_renders_in_both_languages(self):
        from sysmap.analysis.report import render
        from sysmap.i18n import set_lang
        try:
            set_lang("en")
            self.assertIn("ORPHANS", render(self.a))
            set_lang("tr")
            self.assertIn("YETİM", render(self.a))
        finally:
            set_lang("en")

    def test_orphan_service(self):
        self.assertEqual(self.n["svc:Ghost"]["cls"], "orphan")

    def test_core_service(self):
        self.assertEqual(self.n["svc:Core"]["cls"], "system")


if __name__ == "__main__":
    unittest.main()
