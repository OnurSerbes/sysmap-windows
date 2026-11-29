import os
import unittest

from sysmap.paths import location_class, parse_command, split_command

WIN = os.environ.get("SystemRoot", r"C:\Windows")


class PathTests(unittest.TestCase):
    def test_svchost_unquoted(self):
        p, a = split_command(r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p")
        self.assertTrue(p.lower().endswith("svchost.exe"))
        self.assertEqual(a, "-k netsvcs -p")

    def test_systemroot_driver(self):
        p, _ = split_command(r"\SystemRoot\System32\drivers\tcpip.sys")
        self.assertTrue(os.path.isfile(p), p)

    def test_quoted_with_args(self):
        p, a = split_command(f'"{WIN}\\explorer.exe" /n')
        self.assertTrue(os.path.isfile(p))
        self.assertEqual(a, "/n")

    def test_rundll32_payload(self):
        r = parse_command(r"rundll32.exe C:\Nope\evil.dll,Start")
        self.assertEqual(r["host"], "rundll32.exe")
        self.assertEqual(r["payloads"][0]["raw"], r"C:\Nope\evil.dll")
        self.assertIn("missing_payload", r["flags"])

    def test_rundll32_skips_flags(self):
        r = parse_command("rundll32.exe /d acproxy.dll,PerformAutochkOperations")
        self.assertTrue(r["payloads"][0]["path"].lower().endswith("acproxy.dll"))

    def test_unquoted_missing_path_with_spaces(self):
        p, a = split_command(r"C:\Nope Games\Some Client\Client.exe --bg")
        self.assertEqual(p, r"C:\Nope Games\Some Client\Client.exe")
        self.assertEqual(a, "--bg")

    def test_powershell_encoded_hidden(self):
        r = parse_command("powershell.exe -w hidden -enc AAAA")
        self.assertIn("encoded_command", r["flags"])
        self.assertIn("hidden_window", r["flags"])

    def test_cmd_nested(self):
        r = parse_command(r'cmd.exe /c "C:\Nope\a.exe --x"')
        self.assertTrue(any(p["raw"].lower().startswith(r"c:\nope\a.exe") for p in r["payloads"]))

    def test_location(self):
        self.assertEqual(location_class(os.path.join(WIN, "System32", "x.exe")), "system")
        self.assertEqual(location_class(os.path.join(os.environ["LOCALAPPDATA"], "Temp", "x.exe")), "temp")
        self.assertEqual(location_class(os.path.join(os.environ["APPDATA"], "x.exe")), "user_appdata")


if __name__ == "__main__":
    unittest.main()
