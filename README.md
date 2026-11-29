<div align="center">

<img src="docs/assets/logo.svg" alt="sysmap logo" width="96" height="96">

# sysmap

**A read-only Windows analyzer that maps what is installed, what depends on what, and what you can safely remove.**

**English** · [Türkçe](README.tr.md)

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?logo=windows&logoColor=white)](#requirements)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](#requirements)
[![Read-only](https://img.shields.io/badge/system%20access-read--only-success)](#safety-model)
[![Status: beta](https://img.shields.io/badge/status-beta-orange)](#feature-status)
[![License: not yet decided](https://img.shields.io/badge/license-not%20yet%20decided-lightgrey)](#license)

[Why](#why-sysmap) ·
[The idea](#the-core-idea-two-independent-axes) ·
[Features](#feature-status) ·
[How it works](#how-it-works) ·
[Quickstart](#quickstart) ·
[Web UI](#web-ui) ·
[Safety](#safety-model) ·
[Limitations](#limitations) ·
[Development](#development) ·
[Roadmap](#roadmap)

</div>

---

## Why sysmap

A Windows machine that has been in use for a few years collects things: programs nobody opens,
five versions of the same runtime, services left behind by an uninstaller, scheduled tasks that
point at files that no longer exist, and the occasional unsigned executable whose origin nobody
remembers. Some of it is harmless clutter. Some of it is quietly needed by something you use every
day. A small part of it may be something you never wanted.

The tools that ship with Windows show this as **flat lists**: *Installed apps*, *Services*, *Task
Manager > Startup*. A list cannot tell you that the "unused" Visual C++ 2013 runtime is what keeps
Steam running, that a .NET 8.0.11 runtime is dead weight because 8.0.22 is installed next to it,
or that a service is running from a user-writable folder without a signature. Judging that by eye
across hundreds of entries is slow and error-prone. Removing the wrong thing breaks something.
Leaving the wrong thing in place leaves a risk.

sysmap scans the machine **without changing anything**. It builds a dependency graph from what it
finds and classifies every item, with the evidence for each decision:

1. **Collect** programs, Store apps, services, drivers, scheduled tasks, autostart entries, running
   processes, listening ports, shared runtimes, and the signature, version info and import table
   of every referenced executable.
2. **Link** them into a graph. Program → its files. Service, task or autostart → the file it
   launches, and the real payload behind `rundll32`, `cmd /c` or `powershell -File`. Executable →
   the runtimes it imports. Runtime → the program that provides it.
3. **Score** every item on two separate axes: *can it be trusted* and *is it needed*.
4. **Explain** each verdict: the trust signals with their weights, the dependency chain that makes
   something required, the usage evidence, and what would be affected if it were removed.
5. **Browse** the result in a local web UI (graph, focus view, sortable table, CSV export), or read
   the terminal report.

sysmap is **not** an antivirus and **not** a cleaner. It never kills, deletes, uninstalls, disables
or writes to the registry. It gives you a map and the reasons. You make the decision.

## The core idea: two independent axes

The obvious rule, *"if something trusted depends on it, it is trusted too"*, is wrong. It is the
exact path DLL hijacking and living-off-the-land techniques use: a legitimate, signed program loads
a planted DLL, or a Microsoft-signed `rundll32.exe` runs an attacker's file. sysmap therefore keeps
two axes apart:

| Axis | Question | Affected by dependencies? |
|---|---|---|
| **Trust** | Could this be malicious? | **No.** Scored only from the item's own evidence: signature, location, name, launch command, persistence technique. |
| **Necessity** | Would removing it break something I use? | **Yes.** Propagates from anchors (Windows components, programs you actually use) along dependency edges. |

Because the axes are separate, the uncomfortable cases stay visible. An unsigned runtime that a
program you use depends on is reported as **required and suspicious**. It is neither hidden as
"trusted" nor offered up as "safe to remove".

```mermaid
flowchart LR
    U["Program you use<br/><i>anchor: used 3 days ago</i>"] -->|imports vcruntime140.dll| R["VC++ 2015-2022 x64<br/><i>runtime group</i>"]
    R -->|provided by| P["VC++ Redistributable<br/><b>required</b>"]
    U -->|imports python312.dll| PY["Python 3.12<br/><i>runtime group</i>"]
    PY -->|provided by| PP["Python 3.12 install<br/><b>required</b> · unsigned in AppData → <b>suspicious</b>"]
    O["VC++ 2012 Redistributable"] -.->|no path from any anchor| X(("<b>unused</b>"))
```

## Feature status

| Feature | Status | What it does |
|---|---|---|
| Read-only collectors | Stable | Uninstall registry (64/32-bit, per-user), Appx/MSIX, services + `ServiceDll`, drivers, scheduled tasks (incl. COM handlers), Run/RunOnce, Startup folders, Winlogon, IFEO, AppInit, WMI subscriptions, processes, TCP/UDP endpoints |
| Command-line resolution | Stable | Quoted and unquoted paths, `%VAR%`, `\SystemRoot\`, `\??\`, PATH search, and the real payload behind host binaries (`rundll32`, `regsvr32`, `cmd /c`, `powershell -File`, `wscript`, `mshta`, `java -jar`, `python script.py`) |
| Launch-pattern flags | Stable | `-EncodedCommand`, hidden windows, download cradles, inline scripts, remote payloads, `regsvr32 /i:http…` |
| Signature + file facts | Stable | Authenticode status, signer, OS-binary flag, timestamp, version info, SHA256, location class |
| PE import analysis | Stable | Built-in parser (no `pefile`): imports, delay imports, CLR header, architecture; one level into app-local DLLs |
| Runtime mapping | Stable | VC++ 2005–2022 per architecture, .NET (per framework, major version and arch, via `runtimeconfig.json`), .NET Framework, Python, Java, WebView2, DirectX legacy, PhysX, OpenAL, Vulkan, Windows App Runtime |
| .NET patch supersession | Stable | Older patches of the same major version are reported as removable, since apps roll forward to the newest patch |
| Usage evidence | Stable | UserAssist (no admin); Prefetch and BAM (admin); running processes, split into launched by the user and started automatically |
| Two-axis classification | Stable | Trust score 0–100 with weighted reasons; necessity propagated from anchors, with the chain that explains it |
| Leftover detection | Stable | Services, tasks and autostart entries whose target is gone; uninstall entries whose folder or uninstaller is gone |
| Impact analysis | Stable | "If I remove this": what depends on it, and what would become unneeded with it |
| Local web UI | Stable | Graph, focus view, table with CSV export, detail panel. No external resources. |
| English and Turkish | Stable | Report, CLI and UI in both languages. The analysis stores every explanation in both, so the UI switches language instantly |
| Terminal report | Stable | Class matrix, suspicious items with reasons, leftovers, removal candidates, runtime table |
| Snapshot diff (what is new since last scan) | **Planned** | See [Roadmap](#roadmap) |
| Online reputation lookup | **Not built, by design** | sysmap makes no network requests; copy a SHA256 from the UI if you want to check one |

## How it works

```mermaid
flowchart LR
    subgraph C["Collectors (read-only)"]
        REG["Registry<br/>winreg, KEY_READ"]
        PS["PowerShell<br/>Get-* cmdlets only"]
        FS["File system<br/>stat, PE headers, SHA256"]
    end
    C --> SNAP[("snapshot-*.json")]
    SNAP --> AN["Analyzer<br/>graph · trust · necessity"]
    AN --> RES[("analysis-*.json")]
    RES --> REP["Terminal report"]
    RES --> UI["Web UI<br/>127.0.0.1, GET only"]
```

Scanning and analysis are separate steps. A snapshot is plain JSON. You can re-analyze it with
different settings without scanning again, or keep snapshots over time.

### Data sources

| Source | Read from | Admin needed |
|---|---|---|
| Installed programs | `HKLM`/`HKCU` `…\Uninstall` (both registry views), `Get-AppxPackage` | No |
| Program files | Each program's folder, breadth-first, up to 3 levels deep | No |
| Services and drivers | `Win32_Service`, `Win32_SystemDriver`, `DependOnService`, `Parameters\ServiceDll` | No (paths fall back to `ImagePath`) |
| Scheduled tasks | `Get-ScheduledTask`, `Get-ScheduledTaskInfo`, CLSID → `InprocServer32` | Partly |
| Autostart | Run/RunOnce (+ policies, WOW6432Node), Startup folders (`.lnk` targets), `StartupApproved` state, Winlogon, IFEO `Debugger`, `SilentProcessExit`, AppInit_DLLs | No |
| WMI persistence | `root\subscription` event consumers | Usually |
| Processes and network | `Win32_Process`, `Get-NetTCPConnection`, `Get-NetUDPEndpoint` | Other users' process paths only |
| Usage | UserAssist (ROT13, run count, last run) · Prefetch · BAM | Prefetch and BAM only |
| Files | `Get-AuthenticodeSignature`, `FileVersionInfo`, SHA256, PE import table | No |

### Classification

Each item gets exactly one class. The first rule that matches wins:

| Class | Meaning | Typical advice |
|---|---|---|
| **system** | Windows component (OS-signed), or a Microsoft component integrated into Windows (Edge, WebView2) | Leave it alone |
| **orphan** | Its target file, `ServiceDll`, install folder or uninstaller no longer exists | Leftover entry; usually safe to clean up |
| **suspicious** | Trust score below 35, **shown even if it is required** | Read the reasons, check the hash |
| **used** | Launched by you in the last N days (default 90), or running and not autostarted | Keep |
| **required** | Reachable from a Windows component or a used program along dependency edges | Keep; the chain shows why |
| **background** | Runs, autostarts or is scheduled, or is used by such an item, but no direct use was seen | Consider disabling before removing |
| **unused** | No usage evidence and nothing that is used depends on it | Removal candidate |
| **unknown** | Not enough data, e.g. hidden MSI sub-components of a larger bundle | — |

Necessity is propagated in tiers, so the explanation stays honest:

```mermaid
flowchart TB
    A1["Windows components"] --> S{{"strong anchors"}}
    A2["Programs used in the last 90 days"] --> S
    A3["Running hardware drivers"] --> S
    A4["Your keep list"] --> S
    S -->|owns · launches · loads · imports · provided by · depends on| REQ["required"]
    S -->|component of a used program| CMP["required (services, drivers)<br/>background (tasks, autostarts)"]
    B["Running services · enabled tasks · enabled autostarts"] -->|same edges| BG["background"]
    REQ ~~~ NONE["not reached → unused"]
```

### Trust signals

The score starts at 50. Each signal adds or subtracts, and every one is listed in the output.

| Signal | Weight |
|---|---|
| Valid Authenticode signature | +25 |
| Windows OS binary (catalog-signed by Microsoft) | +20 |
| Known publisher (built-in list, extendable) | +10 |
| Timestamped signature | +5 |
| Under `System32`, `Program Files` or an MSIX package | +10 |
| Belongs to a registered installed program | +10 |
| No signature | −20 |
| Signature broken: file changed after signing | −45 |
| In `AppData` / user profile / `Temp` | −15 / −10 / −30 |
| System binary name (`svchost.exe`, `lsass.exe`, …) outside the system folders | −40 |
| Random-looking file name | −10 |
| Unsigned and persistent as a service or driver | −10 |
| Publisher name does not match the signer | −15 |
| `-EncodedCommand` / download cradle / remote payload | −25 / −25 / −30 |
| Host binary (`rundll32`, `mshta`, …) running a file from a writable folder | −15 |
| IFEO debugger / AppInit DLL / non-default Winlogon value / WMI consumer | −30 / −30 / −40 / −30 |

70 and above is *trusted*, 35–69 *neutral*, below 35 *suspicious*. The weights are heuristics, not
proof. They exist to put the right twenty items in front of you, not to deliver a verdict.

## Quickstart

### Requirements

- Windows 10 or 11 with the built-in Windows PowerShell 5.1
- Python 3.11+ (developed and tested on 3.12)
- No third-party packages. sysmap uses only the Python standard library.

### Run

```powershell
git clone https://github.com/OnurSerbes/sysmap-windows.git sysmap
cd sysmap

python -m sysmap scan --analyze   # scan (~1.5 min) and analyze (<1 s); prints the report
python -m sysmap ui               # opens http://127.0.0.1:8765
```

Run the scan once from an **elevated** prompt for the full picture. Prefetch and BAM then supply
last-run times for command-line tools (`python`, `dotnet`, `node`), which UserAssist does not
record. Elevation does not change what sysmap is able to do: the scan is still read-only.

| Command | Purpose |
|---|---|
| `python -m sysmap scan` | Scan and write `snapshots/snapshot-<time>.json` |
| `python -m sysmap scan --no-hash` | Skip SHA256 hashing |
| `python -m sysmap scan --no-signatures` | Skip signature/version checks (much faster, much less useful) |
| `python -m sysmap analyze [file]` | Analyze the latest (or given) snapshot into `snapshots/analysis-<time>.json` |
| `python -m sysmap analyze --limit 100` | Show more rows per section in the report |
| `python -m sysmap ui [--port 8765] [--no-browser]` | Start the local web UI |
| `python -m sysmap summary <snapshot>` | Raw counts of a snapshot |
| `--lang en` / `--lang tr` | Output language for any command |

The language is picked in this order: `--lang`, the `SYSMAP_LANG` environment variable,
`"lang"` in `sysmap.config.json`, then the system locale (Turkish → `tr`, anything else → `en`).

### Example report (excerpt)

```text
Type                    system   used  required  background  unused  orphan  SUSPICIOUS  unknown
Programs                     5     20        10          12     100       1           1      296
Services                   270      0         9          21      13       1           2        0
Scheduled tasks            178      0         0          24       0       6           0        3
Runtimes                     2      0         3           3      30       0           0        0

=== ORPHANS (9) ===
  task     \Vendor\Framework Service  ->  launch target missing: C:\Program Files (x86)\Vendor\...\framework.exe
  service  Vendor Live Service        ->  launch target missing: C:\Program Files\Vendor\...\LiveService.exe

=== UNUSED PROGRAMS (removal candidates) ===
  Microsoft .NET Runtime - 8.0.11 (x64)  (70.4 MB) — older patch: 8.0.22 is installed; .NET apps roll forward to the newest patch

=== RUNTIMES ===
  required  VC++ 2015-2022 Runtime (x64)   used by 76 files  (e.g. G HUB, Options+, DVR)
  unused    VC++ 2012 Runtime (x86)        used by 0 files
```

Excerpt shortened, vendor names anonymized. Run with `--lang tr` for the Turkish report.

## Web UI

`python -m sysmap ui` serves the latest analysis on `127.0.0.1`.

- **Graph.** The dependency map of everything that is not a Windows component. Files are folded
  into the program that owns them. Isolated items are arranged on an outer ring, grouped by class.
  Selecting a node highlights its neighbours with arrows pointing from the item that needs to the
  item that is needed.
- **Focus.** On the left, what needs the selected item (what would be affected if it were
  removed). On the right, what it needs. Two levels each way.
- **Table.** Every column sortable. CSV export includes the advice and the uninstall or disable
  command.
- **Detail panel.**
  - the class, the reason for it, and the dependency chain
  - the trust score broken down signal by signal
  - usage evidence
  - **"What happens if I remove this?"**: the affected items (used or required ones are marked ⚠)
    and the items that would become unneeded with it
- **Commands are copy-only.** Uninstall and disable commands are copied to the clipboard and
  marked as not executed. The UI has no button that runs anything.
- **Two languages.** The **EN / TR** button in the top right switches the whole UI, including every
  explanation, without reloading data. The choice is remembered in the browser.
- **Deep links.** `http://127.0.0.1:8765/#sel=<node-id>&view=focus&lang=en` opens a specific item.

## Configuration

Optional `sysmap.config.json` in the working directory:

```json
{
  "lang": "en",
  "usage_days": 90,
  "trusted_signers": ["Example Software Ltd"],
  "keep": ["MyPortableTool", "C:\\Tools\\"]
}
```

| Key | Default | Meaning |
|---|---|---|
| `lang` | system locale | `en` or `tr` for the CLI and report |
| `usage_days` | `90` | How recent a launch must be to count as "used" |
| `trusted_signers` | `[]` | Extra signer names counted as known publishers (+10) |
| `keep` | `[]` | Items whose name or path contains one of these strings become anchors: they and everything they depend on are treated as needed. Trust is **not** changed. |

The UI's *Add to keep list…* button copies a ready-made snippet. Re-run `python -m sysmap analyze`
afterwards. No new scan is needed.

## Safety model

sysmap is meant to run on a machine you care about, so it is read-only by construction. This is
enforced in code, not just promised in documentation.

- **One gate for external processes.** All subprocess calls go through `sysmap/execs.py`. Only two
  programs are allowed: `powershell.exe` with a fixed argument shape, and `dotnet.exe` with
  `--list-runtimes` only. Anything else raises before it starts.
- **Every PowerShell script is screened before it runs.** `Stop-*`, `Remove-*`, `Set-*`,
  `Start-*`, `New-*` (except reading `.lnk` files via `WScript.Shell`), `Invoke-*`, `Out-File`,
  `.Kill()`, `.Delete()`, `.Save()`, `taskkill`, `schtasks`, `sc config|delete`,
  `reg add|delete` and similar patterns are refused.
- **The registry is opened with `KEY_READ` only.** No write API is imported.
- **A static audit test** (`tests/test_safety_audit.py`) fails the build if any module calls a
  registry write, `os.remove`/`kill`/`rename`, `shutil.rmtree`/`move`, opens a file for writing
  outside the CLI, or uses `subprocess` outside the gate.
- **The only files sysmap writes** are its own JSON outputs in `snapshots/`.
- **No network.** There are no reputation lookups or telemetry, and the UI loads nothing from a CDN.
- **The UI server binds to `127.0.0.1`.** It answers `GET` only, validates the `Host` header
  (DNS-rebinding guard), serves only `analysis-*.json` by strict name pattern, and sets a
  restrictive Content-Security-Policy.

## Privacy

A snapshot is a detailed description of a machine: installed software, paths, user name, computer
name, running processes, open ports. It never leaves the machine unless you move it. `snapshots/`
and `sysmap.config.json` are in `.gitignore`. Treat snapshot and analysis files as private.

## Limitations

- **Heuristics, not proof.** A low trust score means "look at this", not "this is malware". A high
  score does not mean the item is safe. sysmap does not detect rootkits or anything that hides from
  the Windows APIs it reads.
- **Usage evidence is incomplete without admin.** UserAssist only records launches through
  Explorer and the Start menu. Tools you start from a terminal look unused until Prefetch and BAM
  are available. Decisions that depend on this are marked with a lower confidence.
- **Runtime coverage is import-based.** Dependencies loaded dynamically (`LoadLibrary`, plugins,
  game engines loading DLLs from subfolders) can be missed. Unused runtimes are therefore always
  reported with *low* confidence and low removal priority.
- **Program folders are inferred.** Many MSI packages leave `InstallLocation` empty. sysmap falls
  back to the icon and uninstaller paths, then reports the rest as *unknown* rather than guessing.
- **Built for Windows 10/11.** Other platforms are out of scope.

## Test results

Measured on 2026-11-29.

**33 tests passing** (`python -m unittest discover -s tests -t .`, no network, under 1 s)

```mermaid
pie showData
    title "Tests by area (33 total)"
    "Safety audit" : 6
    "Command-line resolution" : 9
    "Classification rules" : 9
    "Localization" : 4
    "UI server" : 5
```

| Area | Tests | Examples |
|---|---|---|
| Safety audit | 6 | No mutating Python calls anywhere in `sysmap/`; subprocess only in the gate; every bundled PowerShell script passes the guard; the guard rejects `Stop-Process`, `.Kill()`, `sc delete`, `Unregister-ScheduledTask`, … |
| Command-line resolution | 9 | Unquoted `svchost` paths, `\SystemRoot\` drivers, `rundll32 /d x.dll,Entry`, nested `cmd /c`, encoded and hidden PowerShell, unquoted paths with spaces whose file is missing |
| Classification rules | 9 | Used program anchors its runtime; an unused runtime stays unused; **an unsigned dependency of a used program is required *and* suspicious**; an old .NET patch is superseded; a service with a missing target is an orphan; an OS service is system; every explanation exists in both languages; the report renders in both |
| Localization | 4 | Every catalog key has both languages with identical placeholders; nested translated parameters; the UI's English and Turkish dictionaries have the same keys |
| UI server | 5 | Serves only expected files, rejects path traversal and foreign `Host` headers, refuses `POST`/`PUT`/`DELETE` |

**One real scan** of a Windows 11 workstation used for several years, as a standard user without
elevation:

| | |
|---|---|
| Inventory | 445 uninstall entries, 163 Appx packages, 316 services, 458 drivers, 211 scheduled tasks, 17 autostart entries |
| Graph | about 3,300 nodes and 3,550 edges, built from about 1,900 inspected files |
| Time | about 1.5 min to scan (mostly signature checks), under 1 s to analyze |
| Found | 9 leftover entries from an uninstalled vendor suite, 12 superseded .NET patches, 3 unsigned items with persistence |

## Project layout

```text
sysmap/
  __main__.py              CLI: scan, analyze, ui, summary
  i18n.py                  English/Turkish message catalog
  safety.py                PowerShell guard (refuses mutating patterns)
  execs.py                 The only subprocess gate (allow-list)
  reg.py                   Registry reads, KEY_READ only
  paths.py                 Command-line parsing, payload extraction, location classes
  snapshot.py              Runs collectors, writes the snapshot
  collectors/              programs, program_files, services, tasks, autoruns,
                           processes, runtimes, usage, fileinfo, pe
  analysis/
    graph.py               Graph build, anchors, propagation, classification, export
    trust.py               Trust signals and weights
    runtime_map.py         Runtime groups: who provides, who needs
    report.py              Terminal report
  ui/
    server.py              127.0.0.1, GET-only server
    static/                index.html, app.js, style.css (no external libraries)
tests/                     Safety audit, path parsing, classification rules, localization, UI server
docs/assets/               Logo
```

## Development

```powershell
python -m unittest discover -s tests -t .   # 33 tests, no network, no admin
python -m sysmap scan --analyze             # real scan of the current machine
python -m sysmap analyze                    # re-run analysis after changing rules
```

- **New collectors** must read through `reg.py` or `execs.run_ps_json` and must keep the safety
  audit green. A PowerShell script is a module-level constant ending in `_PS`, so the audit
  test can find and check it.
- **Rule changes** (trust weights, runtime patterns, integrated components) live in
  `analysis/trust.py`, `analysis/runtime_map.py` and `analysis/graph.py`. Add a case to
  `tests/test_analysis.py` for every new rule.
- **The UI** is plain HTML, CSS and JavaScript with no build step. The server reads the static
  files on every request, so refreshing the browser picks up changes.
- **User-facing text** is not written inline. Analysis and CLI text lives in `sysmap/i18n.py`, UI
  text in the `I18N` object at the top of `app.js`. Add every new key in both languages; the
  localization tests fail otherwise.

## Roadmap

Done: read-only collectors, command-line and payload resolution, PE import analysis, runtime
mapping with .NET patch supersession, usage evidence, two-axis classification with explanations,
impact analysis, local web UI, English and Turkish.

Candidates (not started, order not fixed):

- **Snapshot diff:** what appeared since the last scan (new services, tasks, autostarts, drivers).
  This is the most useful signal for spotting something that installed itself.
- Leftover folders in `ProgramData` and `AppData` from programs that are no longer installed.
- More autostart locations: shell extensions, browser helper objects, Winsock providers.
- Signed release and a single-file executable.

## License

Not yet decided. All rights reserved for now.
