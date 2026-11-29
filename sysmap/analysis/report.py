"""Readable terminal report for analysis.json (English / Turkish)."""
from collections import Counter

from ..i18n import msg, tx

TYPES = ["program", "appx", "service", "driver", "task", "autorun", "runtime", "file"]
ORDER = ["system", "used", "required", "background", "unused", "orphan", "suspicious", "unknown"]


def _neg(reasons, k=3):
    neg = sorted([r for r in reasons if r["d"] < 0], key=lambda r: r["d"])[:k]
    return "; ".join(tx(r["t"]) for r in neg)


def render(a: dict, limit: int = 25) -> str:
    nodes = a["nodes"]
    by_id = {n["id"]: n for n in nodes}
    short = {c: msg(f"short.{c}") for c in ORDER}
    L = []
    m = a.get("machine") or {}
    L.append(msg("rep.header", ts=a.get("snapshot_created_at"), admin=msg("rep.yes") if m.get("is_admin") else msg("rep.no")))
    L.append("")
    L.append(f"{msg('rep.type'):<22}" + "".join(f"{short[c]:>14}" for c in ORDER))
    for t in TYPES:
        c = Counter(n["cls"] for n in nodes if n["type"] == t)
        L.append(f"{msg('type.' + t):<22}" + "".join(f"{c.get(x, 0):>14}" for x in ORDER))

    units = [n for n in nodes if n["type"] != "file"]
    hidden = sum(1 for n in nodes if n.get("hidden_component"))
    if hidden:
        L.append(msg("rep.hidden_note", n=hidden))

    sus = sorted([n for n in units if n["cls"] == "suspicious"], key=lambda n: n["trust"]["score"] or 0)
    L.append(f"\n=== {msg('rep.suspicious', n=len(sus))} ===")
    for n in sus[:limit]:
        nec = n["necessity"]
        L.append(f"  [{n['trust']['score']:>3}] {n['type']:<8} {n['label']}")
        L.append(f"        {msg('rep.why')}: {_neg(n['trust']['reasons'])}")
        if nec["level"] != "none" and nec.get("reason"):
            L.append(f"        {msg('rep.necessity')}: {tx(nec['reason'])}")

    orph = [n for n in units if n["cls"] == "orphan"]
    L.append(f"\n=== {msg('rep.orphans', n=len(orph))} ===")
    for n in orph[:limit]:
        L.append(f"  {n['type']:<8} {n['label']}  ->  {tx(n['orphan'])}")

    unused = sorted([n for n in units if n["cls"] == "unused" and n["type"] in ("program", "appx")],
                    key=lambda n: -((n["info"] or {}).get("size_mb") or 0))
    L.append(f"\n=== {msg('rep.unused', n=len(unused))} ===")
    for n in unused[:limit]:
        size = (n["info"] or {}).get("size_mb")
        extra = f" — {tx(n['necessity']['reason'])}" if n["necessity"].get("reason") else ""
        L.append(f"  {n['label']}" + (f"  ({size} MB)" if size else "") + extra)

    bg = [n for n in units if n["cls"] == "background" and n["type"] in ("service", "autorun", "task", "program")]
    L.append(f"\n=== {msg('rep.background', n=len(bg))} ===")
    for n in bg[:limit]:
        r = n["necessity"].get("reason")
        L.append(f"  {n['type']:<8} {n['label']}" + (f"  — {tx(r)}" if r else ""))

    rts = sorted([n for n in nodes if n["type"] == "runtime"], key=lambda n: n["label"])
    L.append(f"\n=== {msg('rep.runtimes', n=len(rts))} ===")
    for n in rts:
        users = [e["s"] for e in a["edges"] if e["t"] == n["id"] and e["type"] == "uses_runtime"]
        owners = Counter(by_id[u].get("owner") for u in users if by_id[u].get("owner"))
        tops = ", ".join(by_id[o]["label"] for o, _ in owners.most_common(3))
        why = tx(n["necessity"].get("reason"))
        line = f"  {short[n['cls']]:<13} {n['label']:<45} {msg('rep.used_by_files', n=len(users))}"
        if tops:
            line += "  " + msg("rep.eg", x=tops)
        if n["cls"] in ("required", "background") and why:
            line += f"\n{'':16}{why}"
        L.append(line)
    return "\n".join(L)
