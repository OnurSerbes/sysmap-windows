"""Salt-okunur garantileri.

Bu araç sistemde HİÇBİR şeyi değiştirmez: process kill, dosya silme, registry
yazma, servis/görev kontrolü yoktur. Bu modül çalışma zamanında iki kapı uygular:

1. Çalıştırılacak her PowerShell betiği yasaklı (değiştirici) komutlara karşı
   taranır; eşleşme varsa betik ÇALIŞTIRILMAZ.
2. Dış süreç olarak yalnızca beyaz listedeki programlar, beyaz listedeki
   argümanlarla başlatılabilir (bkz. execs.py).

Ayrıca tests/test_safety_audit.py kod tabanını statik olarak denetler.
"""
import re


class SafetyError(RuntimeError):
    pass


# Değişiklik yapabilecek PowerShell komutları / .NET metotları.
_FORBIDDEN_PS = [
    r"\b(Stop|Remove|Restart|Suspend|Resume|Disable|Enable|Uninstall|Install|Clear|"
    r"Rename|Move|Register|Unregister|Reset|Update|Write|Send|Set|Start|Add|Export|"
    r"Import|Mount|Dismount|Grant|Revoke|Protect|Unprotect|Lock|Unlock)-\w+",
    r"\bNew-(?!Object\s+-ComObject\s+WScript\.Shell\b)\w+",
    r"\bCopy-Item\b",
    r"\bOut-File\b",
    r"\bInvoke-\w+",
    r"\b(taskkill|schtasks|wmic|bcdedit|vssadmin|icacls|takeown|cacls)\b",
    r"\bsc(\.exe)?\s+(stop|start|delete|config|create|failure)\b",
    r"\breg(\.exe)?\s+(add|delete|import|restore|load|unload|copy)\b",
    r"\bnet(\.exe)?\s+(stop|start|user|localgroup)\b",
    r"\.(Kill|Terminate|Delete|StopService|StartService|PauseService|ChangeStartMode|"
    r"Change|Save|SetValue|DeleteSubKey\w*|DeleteValue|CreateSubKey|Create|Put|"
    r"WriteAllText|WriteAllBytes|AppendAllText|Remove|MoveTo|CopyTo|Run)\s*\(",
    r"\[(System\.)?IO\.File\]::(Write|Append|Delete|Move|Copy|Create|Replace)",
    r"\bStart-Process\b|\b&\s*\(|\biex\b",
]
_FORBIDDEN_RE = [re.compile(p, re.IGNORECASE) for p in _FORBIDDEN_PS]


def check_ps_script(script: str) -> None:
    """Betik yasaklı bir kalıp içeriyorsa SafetyError fırlatır."""
    for rx in _FORBIDDEN_RE:
        m = rx.search(script)
        if m:
            raise SafetyError(
                f"PowerShell script contains a forbidden pattern and was not run: {m.group(0)!r}"
            )
