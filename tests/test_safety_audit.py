"""Salt-okunurluk denetimi: kod tabanında sistemi değiştirebilecek çağrı olmadığını doğrular.

Çalıştır:  python -m unittest discover -s tests
"""
import importlib
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1] / "sysmap"

FORBIDDEN_PY = [
    r"winreg\.(SetValue|SetValueEx|DeleteKey|DeleteKeyEx|DeleteValue|CreateKey|CreateKeyEx|SaveKey|LoadKey|ConnectRegistry)",
    r"KEY_(WRITE|ALL_ACCESS|SET_VALUE|CREATE_SUB_KEY)",
    r"\bos\.(remove|unlink|rmdir|removedirs|rename|replace|kill|killpg|chmod|system|startfile|popen|spawn\w*|exec\w*)\b",
    r"\bshutil\.(rmtree|move|copy\w*|chown)\b",
    r"TerminateProcess|OpenProcess|psutil",
    r"\.(write_text|write_bytes|unlink|rmdir|rename|touch)\(",
]


class SafetyAudit(unittest.TestCase):
    def _sources(self):
        return {p: p.read_text(encoding="utf-8") for p in ROOT.rglob("*.py")}

    def test_no_mutating_python_calls(self):
        for path, src in self._sources().items():
            for pat in FORBIDDEN_PY:
                m = re.search(pat, src)
                self.assertIsNone(m, f"{path.name}: yasaklı çağrı {m and m.group(0)!r}")

    def test_subprocess_only_in_execs(self):
        for path, src in self._sources().items():
            if path.name == "execs.py":
                continue
            self.assertNotRegex(src, r"\bsubprocess\b", f"{path.name} subprocess kullanmamalı")
            self.assertNotRegex(src, r"\bctypes\.windll\.(kernel32|advapi32|ntdll)", path.name)

    def test_file_writes_only_in_cli(self):
        for path, src in self._sources().items():
            for m in re.finditer(r"open\([^)]*\)", src):
                call = m.group(0)
                if path.name == "__main__.py":
                    continue
                self.assertNotRegex(call, r"['\"](w|a|x|r\+|wb|ab)['\"]", f"{path.name}: yazma kipi {call}")

    def test_all_powershell_scripts_pass_guard(self):
        from sysmap.safety import check_ps_script
        found = 0
        for path in (ROOT / "collectors").glob("*.py"):
            mod = importlib.import_module(f"sysmap.collectors.{path.stem}")
            for name in dir(mod):
                if name.endswith("_PS"):
                    check_ps_script(getattr(mod, name))
                    found += 1
        self.assertGreater(found, 5)

    def test_guard_blocks_mutations(self):
        from sysmap.safety import SafetyError, check_ps_script
        for bad in ["Stop-Process -Id 4", "Remove-Item C:\\x", "Set-ItemProperty HKLM:\\x -Name a -Value 1",
                    "(Get-WmiObject Win32_Service).StopService()", "taskkill /f /im x.exe",
                    "Stop-Service foo", "$p.Kill()", "Unregister-ScheduledTask x", "sc.exe delete foo",
                    "Invoke-CimMethod -MethodName Terminate", "New-Item x", "$l.Save()"]:
            with self.assertRaises(SafetyError, msg=bad):
                check_ps_script(bad)

    def test_exec_whitelist(self):
        from sysmap.execs import run_readonly
        from sysmap.safety import SafetyError
        for argv in (["cmd.exe", "/c", "echo"], ["taskkill.exe", "/f"], ["dotnet.exe", "new", "x"],
                     ["powershell.exe", "-Command", "Stop-Process 1"]):
            with self.assertRaises(SafetyError):
                run_readonly(argv)


if __name__ == "__main__":
    unittest.main()
