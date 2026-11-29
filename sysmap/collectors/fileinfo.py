"""Referans verilen dosyalar için: imza (Authenticode), sürüm bilgisi, SHA256, konum sınıfı."""
import hashlib
import os
import sys
from datetime import datetime, timezone

from ..execs import run_ps_json
from ..i18n import msg
from ..paths import location_class, norm_key

SIG_PS = r"""
$paths = [Console]::In.ReadToEnd() | ConvertFrom-Json
$r = foreach ($p in $paths) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($p)
    $c = if ($s) { $s.SignerCertificate } else { $null }
    [pscustomobject]@{
      Path=$p;
      Status = if ($s) { [string]$s.Status } else { $null };
      SignatureType = if ($s) { [string]$s.SignatureType } else { $null };
      IsOSBinary = if ($s) { $s.IsOSBinary } else { $null };
      Signer = if ($c) { $c.Subject } else { $null };
      Issuer = if ($c) { $c.Issuer } else { $null };
      Thumbprint = if ($c) { $c.Thumbprint } else { $null };
      CertNotAfter = if ($c) { $c.NotAfter.ToString('o') } else { $null };
      TimeStamped = if ($s) { [bool]$s.TimeStamperCertificate } else { $false };
      Company=$v.CompanyName; Product=$v.ProductName; Description=$v.FileDescription;
      OriginalName=$v.OriginalFilename; FileVersion=$v.FileVersion
    }
  } catch { [pscustomobject]@{ Path=$p; Status='Error'; Error=$_.Exception.Message } }
}
ConvertTo-Json -InputObject @($r) -Depth 3 -Compress
"""

MAX_HASH_BYTES = 300 * 1024 * 1024


def _cn(subject):
    if not subject:
        return None
    for part in subject.split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:].strip('"')
    return subject


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:  # salt okunur
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _iso(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def collect_fileinfo(paths, do_hash=True, do_sig=True, chunk=150, progress=True) -> dict:
    files = {}
    for p in paths:
        if not p:
            continue
        k = norm_key(p)
        if k in files:
            continue
        rec = {"path": p, "exists": os.path.isfile(p), "location": location_class(p)}
        if rec["exists"]:
            try:
                st = os.stat(p)
                rec.update(size=st.st_size, modified=_iso(st.st_mtime), created=_iso(st.st_ctime))
            except OSError as e:
                rec["stat_error"] = str(e)
        files[k] = rec

    existing = [r["path"] for r in files.values() if r["exists"]]

    if do_sig:
        for i in range(0, len(existing), chunk):
            batch = existing[i:i + chunk]
            if progress:
                print(msg("cli.sig_progress", i=min(i + chunk, len(existing)), n=len(existing)), file=sys.stderr)
            try:
                res = run_ps_json(SIG_PS, stdin_obj=batch)
            except Exception as e:
                for p in batch:
                    files[norm_key(p)]["signature"] = {"status": "Error", "error": str(e)}
                continue
            for s in res:
                r = files.get(norm_key(s.get("Path") or ""))
                if r is None:
                    continue
                r["signature"] = {
                    "status": s.get("Status"),  # Valid / NotSigned / HashMismatch / NotTrusted / UnknownError ...
                    "type": s.get("SignatureType"),  # Authenticode / Catalog
                    "is_os_binary": s.get("IsOSBinary"),
                    "signer": _cn(s.get("Signer")),
                    "signer_subject": s.get("Signer"),
                    "issuer": _cn(s.get("Issuer")),
                    "thumbprint": s.get("Thumbprint"),
                    "cert_not_after": s.get("CertNotAfter"),
                    "timestamped": s.get("TimeStamped"),
                    "error": s.get("Error"),
                }
                r["version_info"] = {
                    "company": s.get("Company"), "product": s.get("Product"),
                    "description": s.get("Description"), "original_name": s.get("OriginalName"),
                    "file_version": s.get("FileVersion"),
                }

    if do_hash:
        for n, p in enumerate(existing, 1):
            if progress and n % 200 == 0:
                print(msg("cli.hash_progress", i=n, n=len(existing)), file=sys.stderr)
            r = files[norm_key(p)]
            if (r.get("size") or 0) > MAX_HASH_BYTES:
                r["sha256"] = None
                r["hash_skipped"] = "too_large"
                continue
            try:
                r["sha256"] = _sha256(p)
            except OSError as e:
                r["sha256"] = None
                r["hash_error"] = str(e)
    return files
