"""Kurulu programlar: Uninstall registry anahtarları + Appx/MSIX paketleri."""
from ..execs import run_ps_json
from ..reg import VIEW32, VIEW64, read_values, subkeys

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


def collect_programs() -> list:
    out = []
    for hive, view, scope in (("HKLM", VIEW64, "machine64"), ("HKLM", VIEW32, "machine32"), ("HKCU", VIEW64, "user")):
        for sk in subkeys(hive, UNINSTALL, view):
            v = read_values(hive, UNINSTALL + "\\" + sk, view) or {}
            name = v.get("DisplayName")
            if not name:
                continue
            out.append({
                "id": f"prog:{scope}:{sk}",
                "registry_key": f"{hive}\\{UNINSTALL}\\{sk}" + (" (WOW6432Node)" if view == VIEW32 else ""),
                "scope": scope,
                "name": name,
                "version": v.get("DisplayVersion"),
                "publisher": v.get("Publisher"),
                "install_location": v.get("InstallLocation") or None,
                "install_source": v.get("InstallSource") or None,
                "install_date": v.get("InstallDate"),
                "uninstall_string": v.get("UninstallString"),
                "quiet_uninstall_string": v.get("QuietUninstallString"),
                "display_icon": v.get("DisplayIcon"),
                "system_component": v.get("SystemComponent") == 1,
                "parent_key": v.get("ParentKeyName"),
                "release_type": v.get("ReleaseType"),
                "size_kb": v.get("EstimatedSize"),
                "msi": v.get("WindowsInstaller") == 1,
                "url": v.get("URLInfoAbout") or v.get("HelpLink"),
            })
    return out


APPX_PS = r"""
$r = Get-AppxPackage | ForEach-Object {
  [pscustomobject]@{
    Name=$_.Name; FullName=$_.PackageFullName; FamilyName=$_.PackageFamilyName;
    Publisher=$_.Publisher; Version=[string]$_.Version; Arch=[string]$_.Architecture;
    InstallLocation=$_.InstallLocation; IsFramework=$_.IsFramework; IsResource=$_.IsResourcePackage;
    IsBundle=$_.IsBundle; NonRemovable=$_.NonRemovable; SignatureKind=[string]$_.SignatureKind;
    Status=[string]$_.Status; Dependencies=@($_.Dependencies | ForEach-Object { $_.PackageFullName })
  }
}
ConvertTo-Json -InputObject @($r) -Depth 4 -Compress
"""


def collect_appx() -> list:
    out = []
    for a in run_ps_json(APPX_PS):
        out.append({
            "id": f"appx:{a.get('FullName')}",
            "name": a.get("Name"),
            "full_name": a.get("FullName"),
            "family_name": a.get("FamilyName"),
            "publisher": a.get("Publisher"),
            "version": a.get("Version"),
            "arch": a.get("Arch"),
            "install_location": a.get("InstallLocation"),
            "is_framework": bool(a.get("IsFramework")),
            "is_resource": bool(a.get("IsResource")),
            "is_bundle": bool(a.get("IsBundle")),
            "non_removable": bool(a.get("NonRemovable")),
            "signature_kind": a.get("SignatureKind"),  # System / Store / Developer / Enterprise / None
            "status": a.get("Status"),
            "dependencies": [d for d in (a.get("Dependencies") or []) if d],
        })
    return out
