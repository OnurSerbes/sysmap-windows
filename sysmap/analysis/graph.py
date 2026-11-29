"""Snapshot -> bağımlılık grafiği -> iki eksenli sınıflandırma (güven + gereklilik).

Kenar anlamı: s --type--> t  =  "s, t'ye ihtiyaç duyar / t'yi içerir".
Gereklilik, çapa (anchor) düğümlerden bu kenarlar boyunca yayılır; güven YAYILMAZ.
"""
import os
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

from ..i18n import T
from ..paths import HOST_BINARIES, location_class, norm_key
from . import trust as TR
from .runtime_map import group_depends, group_label, latest_wins, program_provides, runtime_needs, version_key

# Windows ile entegre gelen, kaldırılması desteklenmeyen/önerilmeyen Microsoft bileşenleri
INTEGRATED = re.compile(r"^(Microsoft Edge|Microsoft Edge WebView2 Runtime|Microsoft Edge Update|"
                        r"Microsoft Update Health Tools|Microsoft GameInput|Universal CRT Redistributable)\b", re.I)

STRONG_EDGES = {"owns", "owned_by", "launches", "loads", "payload", "com_server", "depends_on",
                "uses_runtime", "provided_by", "rt_depends", "appx_dep", "includes"}
SOFT_EDGES = {"component"}

CLASS_ORDER = ["system", "suspicious", "orphan", "used", "required", "background", "unused", "unknown"]
CLASS_LABEL = {c: T(f"cls.{c}") for c in CLASS_ORDER}
ADVICE = {c: T(f"advice.{c}") for c in CLASS_ORDER}

DEFAULT_CFG = {"usage_days": 90, "trusted_signers": [], "keep": []}


def parse_dt(s):
    if not s:
        return None
    try:
        s = re.sub(r"(\.\d{6})\d+", r"\1", str(s))
        d = datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d if d.year >= 2000 else None
    except ValueError:
        return None


class Graph:
    def __init__(self):
        self.nodes, self.edges = {}, []
        self._eset = set()
        self.out, self.inc = defaultdict(list), defaultdict(list)

    def node(self, nid, ntype, label, **kw):
        if nid in self.nodes:
            return self.nodes[nid]
        n = {"id": nid, "type": ntype, "label": label, **kw}
        self.nodes[nid] = n
        return n

    def edge(self, s, t, etype, note=None):
        if not s or not t or s == t or s not in self.nodes or t not in self.nodes:
            return
        k = (s, t, etype)
        if k in self._eset:
            return
        self._eset.add(k)
        self.edges.append({"s": s, "t": t, "type": etype, **({"note": note} if note else {})})
        self.out[s].append((t, etype))
        self.inc[t].append((s, etype))


def analyze(snap: dict, cfg: dict = None) -> dict:
    cfg = {**DEFAULT_CFG, **(cfg or {})}
    g = Graph()
    now = parse_dt(snap.get("created_at")) or datetime.now(timezone.utc)
    window = timedelta(days=cfg["usage_days"])
    files = snap.get("files", {})
    is_admin = snap.get("machine", {}).get("is_admin")

    # ---------------- Dosyalar ----------------
    def file_id(path):
        if not path:
            return None
        k = norm_key(path)
        nid = "file:" + k
        if nid not in g.nodes:
            f = files.get(k) or {"path": path, "exists": False, "location": location_class(path), "not_in_snapshot": True}
            files[k] = f
            g.node(nid, "file", os.path.basename(path) or path, f=f)
        return nid

    for k, f in list(files.items()):
        g.node("file:" + k, "file", os.path.basename(f["path"]) or f["path"], f=f)

    # ---------------- Programlar + sahiplik ----------------
    programs = snap.get("programs", [])
    appx = snap.get("appx", [])
    by_key = {}
    cands = defaultdict(list)
    for p in programs:
        g.node(p["id"], "program", p["name"], p=p)
        by_key.setdefault(p["registry_key"].split("\\")[-1].split(" (")[0], p["id"])
        if p.get("dir"):
            cands[norm_key(p["dir"]).rstrip("\\") + "\\"].append(p)
    owners = {}
    for pre, ps in cands.items():
        best = sorted(ps, key=lambda p: (bool(p.get("system_component")), bool(p.get("parent_key")),
                                          -len(p.get("exe_files") or []), len(p["name"])))[0]
        owners[pre] = best["id"]
    for a in appx:
        g.node(a["id"], "appx", a["name"], a=a)
        if a.get("install_location"):
            owners.setdefault(norm_key(a["install_location"]).rstrip("\\") + "\\", a["id"])
    prefixes = sorted(owners, key=len, reverse=True)

    def owner_of(path):
        k = norm_key(path)
        for pre in prefixes:
            if k.startswith(pre):
                return owners[pre]
        return None

    for p in programs:
        for e in p.get("exe_files") or []:
            file_id(e)
        if p.get("parent_key") and p["parent_key"] in by_key:
            g.edge(by_key[p["parent_key"]], p["id"], "includes")

    for nid in [n for n in g.nodes if n.startswith("file:")]:
        o = owner_of(g.nodes[nid]["f"]["path"])
        if o:
            g.nodes[nid]["owner"] = o
            g.edge(o, nid, "owns")
            g.edge(nid, o, "owned_by")

    # ---------------- Birimler: servis / sürücü / görev / autorun ----------------
    def wire_launch(uid, launch, primary_hint=None):
        """launch'ı kenarlara çevirir, birincil dosya id'sini döndürür."""
        if not launch or not launch.get("path"):
            return primary_hint
        main = file_id(launch["path"])
        g.edge(uid, main, "launches")
        payload_ids = []
        for pl in launch.get("payloads") or []:
            if pl.get("path") and not pl.get("remote"):
                pid = file_id(pl["path"])
                g.edge(uid, pid, "payload")
                payload_ids.append((pid, pl))
        if primary_hint:
            return primary_hint
        if launch.get("host") and payload_ids:
            existing = [pid for pid, pl in payload_ids if pl.get("exists")]
            return existing[0] if existing else main
        return main

    name_map = {}
    for s in snap.get("services", []):
        n = g.node(s["id"], "service", s.get("display_name") or s["name"], s=s)
        dll = file_id(s["service_dll"]) if s.get("service_dll") else None
        if dll:
            g.edge(s["id"], dll, "loads")
        n["primary"] = wire_launch(s["id"], s["launch"], dll)
        name_map[s["name"].lower()] = s["id"]
    for d in snap.get("drivers", []):
        n = g.node(d["id"], "driver", d.get("display_name") or d["name"], s=d)
        n["primary"] = wire_launch(d["id"], d["launch"])
        name_map.setdefault(d["name"].lower(), d["id"])
    groups_of = defaultdict(list)
    for x in snap.get("services", []) + snap.get("drivers", []):
        if x.get("group"):
            groups_of[x["group"].lower()].append(x["id"])
    for x in snap.get("services", []) + snap.get("drivers", []):
        for dep in x.get("depends_on") or []:
            g.edge(x["id"], name_map.get(dep.lower()), "depends_on")
        for grp in x.get("depends_on_group") or []:
            for t in groups_of.get(grp.lower(), []):
                g.edge(x["id"], t, "depends_on", f"grup: {grp}")

    for t in snap.get("tasks", []):
        n = g.node(t["id"], "task", t["path"], s=t)
        prim = None
        for a in t["actions"]:
            if a["type"] == "exec":
                p = wire_launch(t["id"], a["launch"])
                prim = prim or p
            elif a["type"] == "com" and a["com"].get("path"):
                c = file_id(a["com"]["path"])
                g.edge(t["id"], c, "com_server")
                prim = prim or c
        n["primary"] = prim

    for a in snap.get("autoruns", []):
        n = g.node(a["id"], "autorun", f"{a['name']} ({a['kind']})", s=a)
        n["primary"] = wire_launch(a["id"], a.get("launch"))

    # Programın bileşenleri (servis/görev/autorun'un dosyası programa aitse)
    for nid, n in list(g.nodes.items()):
        if n["type"] in ("service", "driver", "task", "autorun") and n.get("primary"):
            o = g.nodes[n["primary"]].get("owner")
            if o:
                n["owner"] = o
                g.edge(o, nid, "component")

    # ---------------- Appx bağımlılıkları ----------------
    full = {a["full_name"]: a["id"] for a in appx}
    for a in appx:
        for dep in a.get("dependencies") or []:
            g.edge(a["id"], full.get(dep), "appx_dep")

    # ---------------- Runtime grupları ----------------
    def group(gid):
        if gid not in g.nodes:
            g.node(gid, "runtime", group_label(gid), family=gid.split(":")[1], versions=[])
            for dep in group_depends(gid):
                group(dep)
                g.edge(gid, dep, "rt_depends")
        return gid

    provs = defaultdict(list)
    for p in programs:
        for gid in program_provides(p["name"]):
            provs[group(gid)].append(p)
    for gid, ps in provs.items():
        if latest_wins(gid) and len(ps) > 1:
            def ver(p):
                m = re.search(r"\d+\.\d+\.\d+", p["name"])
                return version_key(m.group(0) if m else p.get("version"))
            best = max(ver(p) for p in ps)
            for p in ps:
                if ver(p) == best:
                    g.edge(gid, p["id"], "provided_by")
                else:
                    g.nodes[p["id"]]["superseded"] = (gid, ".".join(map(str, best)))
        else:
            for p in ps:
                g.edge(gid, p["id"], "provided_by")
    for r in snap.get("runtimes", []):
        if r["source"] == "dotnet_cli":
            arch = "x86" if "(x86)" in (r.get("location") or "") else "x64"
            gid = group(f"rtg:dotnet:{r['name']}:{str(r['version']).split('.')[0]}:{arch}")
            g.nodes[gid]["versions"].append(r["version"])
            g.nodes[gid]["cli_present"] = True
        elif r["source"] == "appx" and r["family"] == "windows_app_runtime":
            g.edge(group("rtg:windows_app_runtime"), r["program_id"], "provided_by")
        elif r["source"] == "registry" and r["family"] == "python":
            m = re.search(r"(\d+\.\d+)", str(r.get("version")))
            if m:
                group(f"rtg:python:{m.group(1)}")
    group("rtg:netfx")
    for nid in [n for n in g.nodes if n.startswith("file:")]:
        for gid, ev in runtime_needs(g.nodes[nid]["f"]):
            g.edge(nid, group(gid), "uses_runtime", ev)

    # ---------------- Kullanım kanıtı ----------------
    usage = snap.get("usage") or {}
    fu = defaultdict(lambda: {"last_user": None, "sources": set(), "running": False, "running_user": False,
                              "pids": [], "memory_mb": 0.0, "listening": [], "run_count": 0})

    def bump(fid, dt, src, count=0):
        if not fid:
            return
        u = fu[fid]
        u["sources"].add(src)
        u["run_count"] += count or 0
        if dt and (u["last_user"] is None or dt > u["last_user"]):
            u["last_user"] = dt

    listen = defaultdict(list)
    for c in snap.get("network", []):
        if c.get("state") in ("Listen", "Bound"):
            listen[c.get("pid")].append(f"{c['proto']} {c['local']}")
    for pr in snap.get("processes", []):
        if pr.get("path"):
            fid = file_id(pr["path"])
            u = fu[fid]
            u["running"] = True
            u["pids"].append(pr["pid"])
            u["memory_mb"] = round(u["memory_mb"] + (pr.get("memory_mb") or 0), 1)
            u["listening"] += listen.get(pr["pid"], [])
            if (pr.get("session") or 0) > 0:
                u["running_user"] = True
    ua_family = {}
    for x in usage.get("userassist", []):
        dt = parse_dt(x.get("last_run"))
        if x.get("path") and norm_key(x["path"]) in files:
            bump(file_id(x["path"]), dt, "UserAssist", x.get("run_count"))
        elif x.get("app_id") and "!" in x["app_id"]:
            fam = x["app_id"].split("!")[0].lower()
            if dt and (fam not in ua_family or dt > ua_family[fam]):
                ua_family[fam] = dt
    for b in (usage.get("bam") or {}).get("entries", []):
        if b.get("path"):
            bump(file_id(b["path"]), parse_dt(b.get("last_run")), "BAM")
    pf = defaultdict(lambda: None)
    for e in (usage.get("prefetch") or {}).get("entries", []):
        dt = parse_dt(e["last_run"])
        if dt and (pf[e["exe"]] is None or dt > pf[e["exe"]]):
            pf[e["exe"]] = dt
    if pf:
        for nid in [n for n in g.nodes if n.startswith("file:")]:
            b = os.path.basename(g.nodes[nid]["f"]["path"]).lower()
            if b in pf:
                bump(nid, pf[b], "Prefetch")

    # Otomatik başlatılan dosyalar (çalışıyor olması = kullanıcı kullanıyor demek değil)
    autostart = set()
    for a in snap.get("autoruns", []):
        n = g.nodes[a["id"]]
        if a.get("startup_approved") != "disabled" and n.get("primary"):
            autostart.add(n["primary"])
            if a.get("launch") and a["launch"].get("path"):
                autostart.add(file_id(a["launch"]["path"]))
    for s in snap.get("services", []):
        if (s.get("start_mode") or "").lower() in ("auto", "boot", "system") and g.nodes[s["id"]].get("primary"):
            autostart.add(g.nodes[s["id"]]["primary"])
    for t in snap.get("tasks", []):
        if (t.get("state") or "").lower() != "disabled":
            for nid, et in g.out[t["id"]]:
                if et in ("launches", "payload"):
                    autostart.add(nid)

    def usage_of_files(fids):
        last, srcs, run, run_user_manual, mem, lst, cnt = None, set(), False, False, 0.0, [], 0
        for fid in fids:
            if fid not in fu:
                continue
            u = fu[fid]
            cnt += u["run_count"]
            if u["last_user"] and (last is None or u["last_user"] > last):
                last = u["last_user"]
            srcs |= u["sources"]
            run |= u["running"]
            if u["running_user"] and fid not in autostart:
                run_user_manual = True
            mem += u["memory_mb"]
            lst += u["listening"]
        return {"last_user": last, "sources": sorted(srcs), "running": run, "run_count": cnt,
                "running_manual": run_user_manual, "memory_mb": round(mem, 1), "listening": lst}

    for nid, n in g.nodes.items():
        t = n["type"]
        if t == "file":
            n["usage"] = usage_of_files([nid])
        elif t == "program":
            n["usage"] = usage_of_files([x for x, et in g.out[nid] if et == "owns"])
        elif t == "appx":
            last = ua_family.get((n["a"].get("family_name") or "").lower())
            fids = [x for x, et in g.out[nid] if et == "owns"]
            u = usage_of_files(fids)
            if last and (u["last_user"] is None or last > u["last_user"]):
                u["last_user"] = last
                u["sources"] = sorted(set(u["sources"]) | {"UserAssist (app id)"})
            n["usage"] = u
        elif n.get("primary"):
            n["usage"] = usage_of_files([n["primary"]])
        else:
            n["usage"] = usage_of_files([])

    # ---------------- Çekirdek / yetim / güven ----------------
    fobj = lambda fid: g.nodes[fid]["f"] if fid and fid in g.nodes and "f" in g.nodes[fid] else None

    def fid_lookup(path):
        """Yeni düğüm oluşturmadan dosya id'si (döngü içinde güvenli)."""
        if not path:
            return None
        nid = "file:" + norm_key(path)
        return nid if nid in g.nodes else None
    owner_label = lambda fid: g.nodes[g.nodes[fid]["owner"]]["label"] if fid and g.nodes.get(fid, {}).get("owner") else None

    for nid, n in g.nodes.items():
        t = n["type"]
        n["core"] = False
        n["orphan"] = None
        reasons = []
        score = None
        if t == "file":
            f = n["f"]
            n["core"] = TR.is_os_file(f)
            score, reasons = TR.score_file(f, cfg, owner_label(nid))
        elif t in ("service", "driver", "task", "autorun"):
            s = n["s"]
            pf_ = fobj(n.get("primary"))
            n["core"] = TR.is_os_file(pf_)
            score, reasons = TR.score_file(pf_, cfg, owner_label(n.get("primary")))
            launches = [a["launch"] for a in s.get("actions", []) if a.get("launch")] if t == "task" else [s.get("launch")]
            for L in launches:
                pl = next((fobj(fid_lookup(p["path"])) for p in (L or {}).get("payloads") or [] if p.get("path")), None)
                reasons = reasons + TR.launch_adjustments(L, pl)
            # yetim tespiti
            main_missing = [L for L in launches if L and L.get("path") and not L.get("exists")]
            if t == "service" and s.get("service_dll") and not s.get("service_dll_exists"):
                n["orphan"] = T("orphan.service_dll", path=s["service_dll"])
            elif main_missing and len(main_missing) == len([L for L in launches if L and L.get("path")]):
                n["orphan"] = T("orphan.target", path=main_missing[0]["path"])
            elif t == "task" and not launches and all(not a.get("com", {}).get("resolved") for a in s["actions"]):
                pass  # COM sunucusu çözülemedi -> bilinmiyor
            if t == "task":
                if s.get("hidden") and not n["core"]:
                    reasons.append((-10, T("trust.hidden_task")))
                if n["core"] and not s["path"].lower().startswith("\\microsoft\\"):
                    n["core"] = False
            if t == "autorun":
                k = s["kind"]
                if k == "ifeo_debugger":
                    reasons.append((-30, T("trust.ifeo", image=s.get("hijacked_image"))))
                    n["core"] = False
                elif k == "silent_process_exit":
                    reasons.append((-25, T("trust.silent_exit")))
                    n["core"] = False
                elif k == "appinit":
                    reasons.append((-30, T("trust.appinit")))
                    n["core"] = False
                elif k == "winlogon" and s.get("non_default"):
                    reasons.append((-40, T("trust.winlogon", name=s["name"], value=s.get("full_value"))))
                    n["core"] = False
                elif k == "wmi_consumer":
                    if s.get("consumer_class") == "NTEventLogEventConsumer" or s["name"] == "SCM Event Log Consumer":
                        n["core"] = True
                    else:
                        reasons.append((-30, T("trust.wmi", cls=s.get("consumer_class"))))
                if s.get("startup_approved") == "disabled":
                    reasons.append((0, T("trust.startup_disabled")))
            if t in ("service", "driver") and pf_ and (pf_.get("signature") or {}).get("status") == "NotSigned" and not n["core"]:
                reasons.append((-10, T("trust.unsigned_persistent")))
            if score is not None:
                score = max(0, min(100, 50 + sum(d for d, _ in reasons)))
        elif t == "program":
            p = n["p"]
            exes = [x for x, et in g.out[nid] if et == "owns" and g.nodes[x]["f"]["path"].lower().endswith(".exe")]
            main = None
            if p.get("display_icon"):
                di = fid_lookup(p["display_icon"].split(",")[0].strip().strip('"'))
                main = di if di in exes else None
            if not main:
                used_ex = [x for x in exes if fu.get(x, {}).get("last_user") or fu.get(x, {}).get("running")]
                main = (used_ex or exes or [None])[0]
            n["primary"] = main
            if main:
                score, reasons = TR.score_file(fobj(main), cfg)
                signer = (fobj(main).get("signature") or {}).get("signer")
                if TR.publisher_mismatch(p.get("publisher"), signer):
                    reasons.append((-15, T("trust.publisher_mismatch", publisher=p.get("publisher"), signer=signer)))
                unsigned = sum(1 for x in exes if (fobj(x).get("signature") or {}).get("status") == "NotSigned")
                if unsigned:
                    reasons.append((0, T("trust.unsigned_count", unsigned=unsigned, total=len(exes))))
                if score is not None:
                    score = max(0, min(100, 50 + sum(d for d, _ in reasons)))
            else:
                reasons = [(0, T("trust.no_exe"))]
            if INTEGRATED.match(p["name"] or ""):
                n["core"] = n["integrated"] = True
                reasons.append((0, T("trust.integrated")))
            if p.get("install_location_missing"):
                n["orphan"] = T("orphan.install_dir", path=p.get("install_location"))
            elif p.get("uninstaller_exists") is False and not p.get("dir"):
                n["orphan"] = T("orphan.no_uninstaller")
        elif t == "appx":
            a = n["a"]
            kind = a.get("signature_kind")
            score = {"System": 95, "Store": 85, "Enterprise": 70, "Developer": 45, "None": 20}.get(kind, 50)
            why = T(f"appx.{kind}") if kind in ("System", "Store", "Enterprise", "Developer", "None") else T("appx.other", kind=kind)
            reasons = [(0, why)]
            n["core"] = kind == "System" or bool(a.get("non_removable"))
        elif t == "runtime":
            provs = [x for x, et in g.out[nid] if et == "provided_by"]
            n["providers"] = provs
            n["core"] = nid == "rtg:netfx" or any(INTEGRATED.match(g.nodes[p]["label"] or "") for p in provs)
            if n["core"]:
                score, reasons = 95, [(0, T("rt.ships_with_windows"))]
            elif not provs and not n.get("cli_present"):
                n["missing_provider"] = True
                reasons = [(0, T("rt.no_provider"))]
        n["trust"] = {"score": score, "level": TR.level_of(score), "reasons": [{"d": d, "t": x} for d, x in reasons]}

    # Runtime güveni = sağlayıcıların en iyisi (bağımlılık değil, sağlayıcı kimliği)
    for nid, n in g.nodes.items():
        if n["type"] == "runtime" and n["trust"]["score"] is None and n.get("providers"):
            scores = [g.nodes[p]["trust"]["score"] for p in n["providers"] if g.nodes[p]["trust"]["score"] is not None]
            best = max(scores) if scores else None
            pubs = sorted({(g.nodes[p]["p"].get("publisher") or "?") for p in n["providers"] if "p" in g.nodes[p]})
            why = T("rt.trust_from_provider") if scores else T("rt.provider_not_inspected", publishers=", ".join(pubs))
            n["trust"] = {"score": best, "level": TR.level_of(best), "reasons": [{"d": 0, "t": why}]}

    # ---------------- Çapalar ve gereklilik yayılımı ----------------
    keep = [k.lower() for k in cfg.get("keep", [])]

    def matches_keep(n):
        hay = (n["label"] + " " + ((n.get("f") or {}).get("path") or "") + " " + (n.get("p", {}).get("dir") or "")).lower()
        return any(k in hay for k in keep)

    def recent(dt):
        return dt is not None and now - dt <= window

    strong, why_anchor, anchor_kind = [], {}, {}
    background = []
    for nid, n in g.nodes.items():
        t, u = n["type"], n["usage"]
        if n["core"]:
            strong.append(nid)
            why_anchor[nid] = T("anchor.integrated") if n.get("integrated") else T("anchor.core")
            anchor_kind[nid] = "core"
            continue
        if keep and matches_keep(n):
            strong.append(nid)
            why_anchor[nid], anchor_kind[nid] = T("anchor.keep"), "keep"
            continue
        if t in ("program", "appx", "file") and (recent(u["last_user"]) or u["running_manual"]):
            if t == "file" and n.get("owner"):
                continue  # programı üzerinden çapalanır
            strong.append(nid)
            anchor_kind[nid] = "used"
            if recent(u["last_user"]):
                days = (now - u["last_user"]).days
                why_anchor[nid] = T("anchor.used", days=days, sources=", ".join(u["sources"]))
            else:
                why_anchor[nid] = T("anchor.running")
            continue
        if t == "driver" and (n["s"].get("state") or "").lower() == "running":
            strong.append(nid)
            why_anchor[nid], anchor_kind[nid] = T("anchor.hardware"), "hardware"
            continue
        # arka plan çapaları
        s = n.get("s") or {}
        if t == "service" and ((s.get("state") or "").lower() == "running" or (s.get("start_mode") or "").lower() == "auto"):
            background.append(nid)
        elif t == "task" and (s.get("state") or "").lower() in ("ready", "running"):
            background.append(nid)
        elif t == "autorun" and s.get("startup_approved") != "disabled" and s.get("launch"):
            background.append(nid)
        elif t in ("file", "program") and u["running"]:
            background.append(nid)

    def bfs(sources, etypes, skip=None):
        reach = {}
        dq = deque()
        for s in sources:
            if skip and s in skip:
                continue
            reach[s] = (None, s)
            dq.append(s)
        while dq:
            x = dq.popleft()
            for y, et in g.out[x]:
                if et in etypes and y not in reach and not (skip and y in skip):
                    reach[y] = (x, reach[x][1])
                    dq.append(y)
        return reach

    strong_reach = bfs(strong, STRONG_EDGES)
    comp_reach = {}
    for a in strong:
        if g.nodes[a]["type"] in ("program", "appx"):
            for y, et in g.out[a]:
                if et == "component" and y not in strong_reach:
                    comp_reach.setdefault(y, a)
    comp_strong = bfs(list(comp_reach), STRONG_EDGES, skip=set(strong_reach))
    bg_reach = bfs(background, STRONG_EDGES | SOFT_EDGES, skip=set(strong_reach) | set(comp_strong))

    def chain(reach, nid, limit=7):
        out = []
        cur = nid
        while cur is not None and len(out) < limit:
            out.append(g.nodes[cur]["label"])
            cur = reach[cur][0]
        return list(reversed(out))

    # ---------------- Sınıf kararı ----------------
    for nid, n in g.nodes.items():
        t = n["type"]
        nec = {"level": "none", "reason": None, "chain": []}
        if nid in why_anchor:
            nec = {"level": "anchor", "kind": anchor_kind[nid], "reason": why_anchor[nid], "chain": []}
        elif nid in strong_reach:
            root = strong_reach[nid][1]
            nec = {"level": "required", "reason": T("nec.required", root=g.nodes[root]["label"], why=why_anchor.get(root, "")),
                   "chain": chain(strong_reach, nid), "root": root}
        elif nid in comp_strong:
            root = comp_strong[nid][1]
            prog = comp_reach.get(root, root)
            nec = {"level": "component", "reason": T("nec.component", program=g.nodes[prog]["label"]),
                   "chain": [g.nodes[prog]["label"]] + chain(comp_strong, nid), "root": prog}
        elif nid in bg_reach:
            root = bg_reach[nid][1]
            nec = {"level": "background", "reason": T("nec.background", root=g.nodes[root]["label"]),
                   "chain": chain(bg_reach, nid), "root": root}
        n["necessity"] = nec

        tl = n["trust"]["level"]
        if n["core"]:
            cls = "system"
        elif n["orphan"]:
            cls = "orphan"
        elif tl == "suspicious":
            cls = "suspicious"
        elif nec["level"] == "anchor":
            cls = "used" if nec["kind"] == "used" else "required"
        elif nec["level"] == "required":
            cls = "required"
        elif nec["level"] == "component":
            cls = "required" if t in ("service", "driver", "file", "runtime", "program", "appx") else "background"
        elif nec["level"] == "background":
            cls = "background"
        else:
            no_files = t == "program" and not n.get("primary") and not [1 for _, et in g.inc[nid] if et == "provided_by"]
            if t == "program" and n.get("superseded"):
                gid, newest = n["superseded"]
                cls = "unused"
                nec["reason"] = T("nec.superseded", group=g.nodes[gid]["label"], newest=newest)
                n["advice_override"] = T("advice.superseded")
            elif t == "file" and not n["f"].get("exists"):
                cls = "unknown"
            elif no_files:
                cls = "unknown"
                if n["p"].get("system_component"):
                    n["hidden_component"] = True
                    nec["reason"] = T("nec.hidden_component")
                else:
                    nec["reason"] = T("nec.no_files")
            elif t == "task" and not [1 for _, et in g.out[nid] if et in ("launches", "com_server")]:
                cls = "unknown"
            else:
                cls = "unused"
        n["cls"] = cls

        # Güven: kullanım kanıtı eksik olabilir
        conf = "high"
        if cls in ("unused", "background") and not is_admin:
            conf = "medium"
        if t == "runtime" and cls == "unused":
            conf = "medium"
        n["confidence"] = conf

    # Sağlayıcısı kullanılmayan runtime'lar için açıklama (runtime'lar dolaylı yüklenebilir -> düşük öncelik)
    rt_advice = T("advice.runtime_unused")
    for nid, n in g.nodes.items():
        if n["type"] == "runtime" and n["cls"] == "unused":
            users = [s for s, et in g.inc[nid] if et == "uses_runtime"]
            n["necessity"]["reason"] = T("nec.rt_users_unused", count=len(users)) if users else T("nec.rt_no_users")
            n["advice_override"] = rt_advice
            n["confidence"] = "low"
        if n["type"] == "program" and n["cls"] == "unused" and not n.get("superseded"):
            provided = [s for s, et in g.inc[nid] if et == "provided_by"]
            if provided:
                n["necessity"]["reason"] = T("nec.provider_unused", runtimes=", ".join(g.nodes[s]["label"] for s in provided))
                n["advice_override"] = rt_advice
                n["confidence"] = "low"

    return _export(g, snap, cfg, now)


# ---------------- Çıktı ----------------

def _iso(dt):
    return dt.isoformat() if dt else None


def _info(n):
    t = n["type"]
    if t == "file":
        f = n["f"]
        sig = f.get("signature") or {}
        vi = f.get("version_info") or {}
        pe = f.get("pe") or {}
        return {"path": f["path"], "exists": f.get("exists"), "location": f.get("location"),
                "signature": sig.get("status"), "signer": sig.get("signer"), "sha256": f.get("sha256"),
                "company": vi.get("company"), "product": vi.get("product"), "description": vi.get("description"),
                "version": vi.get("file_version"), "size": f.get("size"), "modified": f.get("modified"),
                "arch": pe.get("machine"), "dotnet": bool(pe.get("dotnet_clr") or (f.get("app") or {}).get("dotnet")),
                "electron": bool((f.get("app") or {}).get("electron"))}
    if t == "program":
        p = n["p"]
        return {"publisher": p.get("publisher"), "version": p.get("version"), "install_date": p.get("install_date"),
                "dir": p.get("dir"), "size_mb": round((p.get("size_kb") or 0) / 1024, 1) or None,
                "system_component": p.get("system_component"), "registry_key": p.get("registry_key"),
                "uninstall_hint": p.get("quiet_uninstall_string") or p.get("uninstall_string"),
                "exe_count": len(p.get("exe_files") or [])}
    if t == "appx":
        a = n["a"]
        return {"publisher": a.get("publisher"), "version": a.get("version"), "framework": a.get("is_framework"),
                "signature_kind": a.get("signature_kind"), "location": a.get("install_location"),
                "uninstall_hint": f"Get-AppxPackage {a.get('full_name')} | Remove-AppxPackage" if not a.get("non_removable") else None}
    if t in ("service", "driver"):
        s = n["s"]
        return {"name": s.get("name"), "description": s.get("description"), "state": s.get("state"),
                "start_mode": s.get("start_mode"), "account": s.get("account"), "command": (s.get("launch") or {}).get("raw"),
                "service_dll": s.get("service_dll"), "registry_key": s.get("registry_key"),
                "disable_hint": f'sc.exe config "{s.get("name")}" start= disabled'}
    if t == "task":
        s = n["s"]
        return {"path": s["path"], "state": s.get("state"), "author": s.get("author"), "description": s.get("description"),
                "last_run": s.get("last_run"), "next_run": s.get("next_run"), "triggers": s.get("triggers"),
                "run_as": s.get("principal"), "hidden": s.get("hidden"),
                "commands": [a["launch"]["raw"] for a in s["actions"] if a.get("launch")] +
                            [f"COM {a['com']['clsid']} -> {a['com'].get('path')}" for a in s["actions"] if a.get("com")],
                "disable_hint": f'schtasks /Change /TN "{s["path"]}" /Disable'}
    if t == "autorun":
        s = n["s"]
        return {"kind": s["kind"], "location": s["location"], "command": s.get("command"),
                "startup_approved": s.get("startup_approved")}
    if t == "runtime":
        return {"family": n.get("family"), "versions": n.get("versions"), "missing_provider": n.get("missing_provider")}
    return {}


def _export(g, snap, cfg, now):
    nodes = []
    for nid, n in g.nodes.items():
        u = n["usage"]
        dependents = sorted({s for s, et in g.inc[nid] if et in STRONG_EDGES and et != "owned_by"})
        nodes.append({
            "id": nid, "type": n["type"], "label": n["label"], "cls": n["cls"],
            "core": n["core"], "orphan": n["orphan"], "confidence": n["confidence"],
            "owner": n.get("owner"), "primary": n.get("primary"),
            "trust": n["trust"], "necessity": n["necessity"],
            "usage": {**u, "last_user": _iso(u["last_user"])},
            "dependents": len(dependents),
            "hidden_component": bool(n.get("hidden_component")),
            "advice": n.get("advice_override") or ADVICE[n["cls"]],
            "info": _info(n),
        })
    stats = defaultdict(Counter)
    for x in nodes:
        stats[x["type"]][x["cls"]] += 1
    return {
        "schema": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "snapshot_created_at": snap.get("created_at"),
        "machine": snap.get("machine"),
        "config": cfg,
        "classes": [{"id": c, "label": CLASS_LABEL[c], "advice": ADVICE[c]} for c in CLASS_ORDER],
        "stats": {k: dict(v) for k, v in stats.items()},
        "nodes": nodes,
        "edges": g.edges,
    }
