"""Usage:
    python -m sysmap scan [--out snapshots] [--no-hash] [--no-signatures] [--analyze] [--lang en|tr]
    python -m sysmap analyze [snapshot.json] [--limit N] [--lang en|tr]   (default: latest snapshot)
    python -m sysmap ui [--port 8765] [--no-browser] [--lang en|tr]
    python -m sysmap summary snapshot.json [--lang en|tr]
"""
import argparse
import glob
import json
import os
import sys
from datetime import datetime

from .i18n import LANGS, detect_lang, msg, set_lang
from .snapshot import build_snapshot, summarize

CONFIG_FILE = "sysmap.config.json"


def _log(text):
    print(text, file=sys.stderr, flush=True)


def _load_cfg():
    if os.path.isfile(CONFIG_FILE):
        with open(CONFIG_FILE, encoding="utf-8") as f:
            return json.load(f)
    return {}


def _latest(folder):
    files = sorted(glob.glob(os.path.join(folder, "snapshot-*.json")))
    return files[-1] if files else None


def _write_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1, default=str)


def run_analyze(snap_path, out_dir, limit, cfg):
    from .analysis.graph import analyze
    from .analysis.report import render
    with open(snap_path, encoding="utf-8") as f:
        snap = json.load(f)
    if snap.get("schema", 1) < 2:
        _log(msg("cli.old_schema"))
    result = analyze(snap, cfg)
    stamp = os.path.basename(snap_path).replace("snapshot-", "").replace(".json", "")
    out = os.path.join(out_dir, f"analysis-{stamp}.json")
    _write_json(out, result)
    print(render(result, limit))
    print("\n" + msg("cli.analysis_saved", path=os.path.abspath(out), nodes=len(result["nodes"]), edges=len(result["edges"])))


def main(argv=None):
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--lang", choices=LANGS, default=argparse.SUPPRESS, help="Output language (default: SYSMAP_LANG, config 'lang', or system locale)")

    ap = argparse.ArgumentParser(prog="sysmap", parents=[common],
                                 description="Read-only Windows inventory and dependency analyzer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", parents=[common], help="Scan the system and write a snapshot JSON")
    s.add_argument("--out", default="snapshots")
    s.add_argument("--no-hash", action="store_true", help="Skip SHA256 hashing")
    s.add_argument("--no-signatures", action="store_true", help="Skip signature/version checks")
    s.add_argument("--analyze", action="store_true", help="Analyze right after scanning")
    an = sub.add_parser("analyze", parents=[common], help="Build the graph and classification from a snapshot")
    an.add_argument("file", nargs="?")
    an.add_argument("--out", default="snapshots")
    an.add_argument("--limit", type=int, default=25, help="Max rows per report section")
    m = sub.add_parser("summary", parents=[common], help="Raw counts of a snapshot")
    m.add_argument("file")
    u = sub.add_parser("ui", parents=[common], help="Local web UI (127.0.0.1 only, read-only)")
    u.add_argument("--dir", default="snapshots", help="Folder with analysis-*.json")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--no-browser", action="store_true", help="Do not open a browser")
    a = ap.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")

    cfg = _load_cfg()
    set_lang(getattr(a, "lang", None) or detect_lang(cfg.get("lang")))

    if a.cmd == "scan":
        snap = build_snapshot(do_hash=not a.no_hash, do_sig=not a.no_signatures, log=_log)
        os.makedirs(a.out, exist_ok=True)
        path = os.path.join(a.out, f"snapshot-{datetime.now():%Y%m%d-%H%M%S}.json")
        _write_json(path, snap)
        print(summarize(snap))
        print("\n" + msg("cli.snapshot_saved", path=os.path.abspath(path)))
        if a.analyze:
            print()
            run_analyze(path, a.out, 25, cfg)
    elif a.cmd == "analyze":
        path = a.file or _latest(a.out)
        if not path:
            sys.exit(msg("cli.no_snapshot"))
        run_analyze(path, a.out, a.limit, cfg)
    elif a.cmd == "summary":
        with open(a.file, encoding="utf-8") as f:
            print(summarize(json.load(f)))
    elif a.cmd == "ui":
        from .ui.server import serve
        serve(a.dir, a.port, not a.no_browser)


if __name__ == "__main__":
    main()
