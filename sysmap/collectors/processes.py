"""Çalışan süreçler (Görev Yöneticisi verisi) ve ağ bağlantıları. Hiçbir sürece dokunulmaz."""
from ..execs import run_ps_json

PROC_PS = r"""
$r = Get-CimInstance Win32_Process | ForEach-Object {
  [pscustomobject]@{ Pid=$_.ProcessId; ParentPid=$_.ParentProcessId; Name=$_.Name; Path=$_.ExecutablePath;
    CommandLine=$_.CommandLine; SessionId=$_.SessionId; WorkingSet=$_.WorkingSetSize;
    CpuSeconds=[math]::Round(([double]$_.KernelModeTime + [double]$_.UserModeTime) / 1e7, 1);
    Created = if ($_.CreationDate) { $_.CreationDate.ToString('o') } else { $null } }
}
ConvertTo-Json -InputObject @($r) -Depth 3 -Compress
"""

NET_PS = r"""
$tcp = Get-NetTCPConnection | Where-Object { $_.State -eq 'Listen' -or $_.State -eq 'Established' } | ForEach-Object {
  [pscustomobject]@{ Proto='TCP'; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; RemoteAddress=$_.RemoteAddress;
    RemotePort=$_.RemotePort; State=[string]$_.State; Pid=$_.OwningProcess } }
$udp = Get-NetUDPEndpoint | ForEach-Object {
  [pscustomobject]@{ Proto='UDP'; LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; RemoteAddress=$null;
    RemotePort=$null; State='Bound'; Pid=$_.OwningProcess } }
ConvertTo-Json -InputObject @(@($tcp) + @($udp)) -Depth 3 -Compress
"""


def collect_processes() -> list:
    out = []
    for p in run_ps_json(PROC_PS):
        out.append({
            "id": f"proc:{p.get('Pid')}",
            "pid": p.get("Pid"),
            "parent_pid": p.get("ParentPid"),
            "name": p.get("Name"),
            "path": p.get("Path"),
            "command_line": p.get("CommandLine"),
            "session": p.get("SessionId"),
            "memory_mb": round((p.get("WorkingSet") or 0) / 1048576, 1),
            "cpu_seconds": p.get("CpuSeconds"),
            "created": p.get("Created"),
        })
    return out


def collect_network() -> list:
    out = []
    for c in run_ps_json(NET_PS):
        out.append({
            "proto": c.get("Proto"),
            "local": f"{c.get('LocalAddress')}:{c.get('LocalPort')}",
            "remote": f"{c.get('RemoteAddress')}:{c.get('RemotePort')}" if c.get("RemoteAddress") else None,
            "state": c.get("State"),
            "pid": c.get("Pid"),
        })
    return out
