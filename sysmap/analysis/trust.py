"""TRUST axis: scores how likely an item is to be malicious from its OWN evidence (0-100).

Dependencies never add trust. Reasons are kept as (delta, localized text) pairs.
"""
import os
import re

from ..i18n import T

OS_SIGNERS = {"microsoft windows", "microsoft windows publisher"}

DEFAULT_KNOWN_VENDORS = [
    "microsoft", "google", "mozilla", "adobe", "nvidia", "advanced micro devices", "amd ", "intel",
    "realtek", "asustek", "logitech", "valve", "oracle", "python software foundation", "openjs foundation",
    "node.js foundation", "docker", "github", "jetbrains", "discord", "spotify", "epic games",
    "electronic arts", "riot games", "zoom", "dropbox", "apple", "samsung", "dell", "hp inc", "lenovo",
    "corsair", "razer", "focusrite", "ableton", "steinberg", "vmware", "citrix", "cisco", "qualcomm",
    "broadcom", "mediatek", "dolby", "waves audio", "the git development community", "johannes schindelin",
    "videolan", "blizzard", "ubisoft", "notepad++", "wizards of obs", "brave software", "opera norway",
    "whatsapp", "meta platforms", "telegram", "slack", "atlassian", "postman", "anthropic", "openai",
    "tailscale", "wireguard", "malwarebytes", "eset", "kaspersky", "bitdefender", "avast", "nordvpn",
    "proton", "1password", "bitwarden", "obsidian", "notion", "figma", "elgato", "steelseries", "hyperx",
    "western digital", "seagate", "sandisk", "kingston", "crucial", "micron", "gigabyte", "micro-star",
    "msi ", "asrock", "battle.net", "rockstar games", "ea ", "gog ", "cd projekt", "bandicam", "7-zip",
    "igor pavlov", "rarlab", "winrar", "teamviewer", "anydesk", "parsec", "zerotier",
]

SYSTEM_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "explorer.exe", "services.exe", "smss.exe",
    "wininit.exe", "rundll32.exe", "dllhost.exe", "conhost.exe", "taskhostw.exe", "spoolsv.exe",
    "lsm.exe", "dwm.exe", "ctfmon.exe", "sihost.exe", "fontdrvhost.exe", "searchindexer.exe",
    "runtimebroker.exe", "taskmgr.exe", "regsvr32.exe", "msiexec.exe", "wuauclt.exe", "audiodg.exe",
}

FLAG_PENALTY = {
    "encoded_command": -25,
    "hidden_window": -10,
    "download": -25,
    "inline_script": -10,
    "remote_payload": -30,
    "remote_scriptlet": -40,
}

RISKY_HOSTS = {"rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
               "powershell.exe", "pwsh.exe", "cmd.exe", "hh.exe", "forfiles.exe", "msbuild.exe",
               "installutil.exe", "regasm.exe", "regsvcs.exe", "certutil.exe", "bitsadmin.exe"}

LOC_DELTA = {"system": 10, "windows": 5, "program_files": 10, "appx": 10, "programdata": -5,
             "user_appdata": -15, "temp": -30, "user_profile": -10, "other": -5}


def level_of(score):
    if score is None:
        return "unknown"
    if score >= 70:
        return "trusted"
    if score >= 35:
        return "neutral"
    return "suspicious"


def _known_vendor(signer: str, extra: list) -> bool:
    s = (signer or "").lower() + " "
    return any(v in s for v in DEFAULT_KNOWN_VENDORS + [x.lower() for x in extra])


def _random_name(name: str) -> bool:
    """Hex strings (a3f9c0e1.exe) or letter/digit soup (x7k2p9qz.exe)."""
    stem = os.path.splitext(name)[0].lower()
    if re.fullmatch(r"[0-9a-f]{8,}", stem) and re.search(r"\d", stem) and re.search(r"[a-f]", stem):
        return True
    if len(stem) >= 8 and re.fullmatch(r"[a-z0-9]+", stem):
        transitions = sum(1 for a, b in zip(stem, stem[1:]) if a.isdigit() != b.isdigit())
        return transitions >= 4
    return False


def is_os_file(f: dict) -> bool:
    if not f or not f.get("exists"):
        return False
    sig = f.get("signature") or {}
    if sig.get("status") != "Valid":
        return False
    if sig.get("is_os_binary"):
        return True
    return (sig.get("signer") or "").lower() in OS_SIGNERS and f.get("location") not in ("temp", "user_appdata", "user_profile")


def score_file(f: dict, cfg: dict, owner_name: str = None):
    """(score, reasons) — reasons: [(delta, {"en":..., "tr":...})]"""
    if not f:
        return None, [(0, T("trust.no_file_info"))]
    if not f.get("exists"):
        return None, [(0, T("trust.file_missing"))]
    r = []
    sig = f.get("signature") or {}
    st = sig.get("status")
    signer = sig.get("signer") or ""
    loc = f.get("location")
    name = os.path.basename(f["path"]).lower()

    if st == "Valid":
        r.append((25, T("trust.valid_sig", signer=signer)))
        if sig.get("is_os_binary") or signer.lower() in OS_SIGNERS:
            r.append((20, T("trust.os_binary")))
        elif _known_vendor(signer, cfg.get("trusted_signers", [])):
            r.append((10, T("trust.known_vendor", signer=signer)))
        if sig.get("timestamped"):
            r.append((5, T("trust.timestamped")))
    elif st == "NotSigned":
        r.append((0, T("trust.msix_unsigned")) if loc == "appx" else (-20, T("trust.unsigned")))
    elif st == "HashMismatch":
        r.append((-45, T("trust.hash_mismatch")))
    elif st == "NotSupportedFileFormat":
        r.append((-5, T("trust.unsupported_format")))
    elif st:
        r.append((-25, T("trust.sig_unverified", status=st)))
    else:
        r.append((0, T("trust.sig_not_collected")))

    if loc in LOC_DELTA:
        r.append((LOC_DELTA[loc], T(f"loc.{loc}")))
    if name in SYSTEM_NAMES and loc not in ("system", "windows"):
        r.append((-40, T("trust.masquerade", name=name)))
    if _random_name(name):
        r.append((-10, T("trust.random_name")))
    vi = f.get("version_info") or {}
    if st != "Valid" and not vi.get("company") and not vi.get("product"):
        r.append((-5, T("trust.no_version_info")))
    if owner_name:
        r.append((10, T("trust.owned", owner=owner_name)))
    s = 50 + sum(d for d, _ in r)
    return max(0, min(100, s)), r


def launch_adjustments(launch: dict, payload_file: dict = None):
    """Extra reasons for suspicious patterns in a launch command."""
    r = []
    if not launch:
        return r
    for fl in launch.get("flags") or []:
        if fl in FLAG_PENALTY:
            r.append((FLAG_PENALTY[fl], T(f"flag.{fl}")))
    host = launch.get("host")
    if host in RISKY_HOSTS and payload_file and payload_file.get("location") in ("user_appdata", "temp", "programdata", "other", "user_profile"):
        r.append((-15, T("trust.host_writable", host=host)))
    return r


def publisher_mismatch(publisher: str, signer: str) -> bool:
    if not publisher or not signer:
        return False
    stop = {"inc", "ltd", "llc", "corp", "corporation", "the", "gmbh", "co", "company", "computer",
            "software", "technologies", "technology"}
    tok = lambda s: {t for t in re.findall(r"[a-z0-9]{3,}", s.lower()) if t not in stop}
    a, b = tok(publisher), tok(signer)
    if not a or not b or a & b:
        return False
    # partial match: one is a prefix of the other (ASUS / ASUSTeK)
    return not any(x.startswith(y) or y.startswith(x) for x in a for y in b)
