"""Dış süreç çalıştırma için TEK geçit. subprocess yalnızca burada kullanılır."""
import base64
import json
import os
import subprocess

from .safety import SafetyError, check_ps_script

WINDIR = os.environ.get("SystemRoot", r"C:\Windows")
POWERSHELL = os.path.join(WINDIR, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
CREATE_NO_WINDOW = 0x08000000

# Beyaz liste: program adı -> izin verilen argüman doğrulayıcı
_ALLOWED = {
    "powershell.exe": lambda a: len(a) == 4 and a[:3] == ["-NoProfile", "-NonInteractive", "-EncodedCommand"],
    "dotnet.exe": lambda a: a == ["--list-runtimes"],
}

_PS_PRELUDE = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$ProgressPreference='SilentlyContinue';"
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;\n"
)


def run_readonly(argv, stdin: bytes = b"", timeout: int = 900) -> subprocess.CompletedProcess:
    exe = os.path.basename(argv[0]).lower()
    check = _ALLOWED.get(exe)
    if check is None or not check(list(argv[1:])):
        raise SafetyError(f"Blocked a command that is not on the allow-list: {argv[:2]}")
    if exe == "powershell.exe":
        script = base64.b64decode(argv[4]).decode("utf-16-le")
        check_ps_script(script)
    return subprocess.run(
        list(argv),
        input=stdin,
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def run_ps_json(script: str, stdin_obj=None, timeout: int = 900) -> list:
    """Salt-okunur bir PowerShell betiğini çalıştırır, JSON çıktısını liste olarak döndürür.

    Betik çıktısını `ConvertTo-Json -InputObject @($x) -Compress` ile üretmelidir.
    stdin verisi ASCII-güvenli JSON olarak gönderilir (Türkçe karakterli yollar için).
    """
    check_ps_script(script)
    full = _PS_PRELUDE + script
    enc = base64.b64encode(full.encode("utf-16-le")).decode("ascii")
    stdin = json.dumps(stdin_obj, ensure_ascii=True).encode("ascii") if stdin_obj is not None else b""
    r = run_readonly([POWERSHELL, "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], stdin, timeout)
    out = r.stdout.decode("utf-8", "replace").strip().lstrip("\ufeff").strip()
    if not out:
        return []
    data = json.loads(out)
    if data is None:
        return []
    return data if isinstance(data, list) else [data]
