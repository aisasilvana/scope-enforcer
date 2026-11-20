"""Scope Enforcer: periksa command terhadap aturan, hasilkan Allow / Warning / Deny + alasan."""
from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

from . import parser
from .rules import SEVERITY, Rule, RuleSet, ToolConfig


@dataclass
class MatchedRule:
    id: str
    decision: str
    reason: str
    source: str = ""


@dataclass
class Result:
    decision: str
    reason: str
    command: str
    tool: str = ""
    level: int | None = None
    targets: list[str] = field(default_factory=list)
    matched_rules: list[str] = field(default_factory=list)
    details: list[MatchedRule] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- scope target

def _normalize(target: str) -> str:
    t = target.strip().lower()
    if "://" in t:
        t = urlparse(t).hostname or t
    return t.rstrip(".")


def in_scope(target: str, allowed: list[str]) -> bool:
    t = _normalize(target)
    if not t:
        return False
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        net = None

    for entry in allowed:
        e = _normalize(entry)
        if net is not None:
            try:
                allowed_net = ipaddress.ip_network(e, strict=False)
            except ValueError:
                continue  # entri domain tidak cocok dengan target IP
            if net.version == allowed_net.version and net.subnet_of(allowed_net):
                return True
        else:
            try:
                ipaddress.ip_network(e, strict=False)
                continue  # entri IP tidak cocok dengan target domain
            except ValueError:
                pass
            if t == e or t.endswith("." + e):
                return True
    return False


# ------------------------------------------------------------------ rule match

def _is_option(tok: str) -> bool:
    return tok.startswith("-") and len(tok) > 1


def _match(rule: Rule, cfg: ToolConfig, args: list[str]) -> bool:
    for key, spec in rule.match.items():
        if key == "always":
            ok = bool(spec)
        elif key == "any_option":
            ok = any(tok == o or tok.startswith(o + "=") for tok in args if _is_option(tok) for o in spec)
        elif key == "any_arg":
            wanted = {str(s).lower() for s in spec}
            ok = any(tok.lower() in wanted for tok in args if not _is_option(tok))
        elif key == "option_value":
            vals = parser.option_values(args, list(spec.get("option", [])))
            wanted = str(spec.get("value", "")).lower()
            ok = any(wanted in {p.strip().lower() for p in v.split(",")} for v in vals)
        elif key == "ports_any":
            ports = parser.extract_ports(args)
            if ports == parser.ALL_PORTS:
                ok = True
            else:
                ok = any(a <= int(p) <= b for (a, b) in ports for p in spec)
        else:  # tidak dikenal: dicegah oleh validasi, tetapi jangan pernah dianggap cocok
            ok = False
        if not ok:
            return False
    return True


# -------------------------------------------------------------------- evaluate

def evaluate(
    command: str,
    ruleset: RuleSet,
    disabled_rules: set[str] | None = None,
    enabled_rules: set[str] | None = None,
) -> Result:
    """`disabled_rules`: ID aturan aktif yang dimatikan pengguna (centang dihapus di antarmuka).
    `enabled_rules`: ID aturan yang di file bernilai `enabled: false` tetapi diaktifkan pengguna."""
    disabled = set(disabled_rules or ())
    enabled = set(enabled_rules or ())
    parsed = parser.parse_command(command)

    def deny(rule_id: str, reason: str, **kw) -> Result:
        return Result(
            decision="deny", reason=reason, command=command, matched_rules=[rule_id],
            details=[MatchedRule(rule_id, "deny", reason)], **kw,
        )

    if parsed.meta_char is not None:
        return deny("G-03", f"Command memuat karakter penyambung shell ({parsed.meta_char!r}); satu baris tidak boleh memuat command kedua.")
    if parsed.error:
        return deny("G-05", parsed.error)

    cfg = ruleset.tools.get(parsed.tool)
    if cfg is None:
        return deny("G-02", f"Tool '{parsed.tool}' tidak terdaftar di aturan scope.", tool=parsed.tool)

    targets = parser.extract_targets(cfg, parsed.args)
    if not targets:
        return deny("G-04", "Target tidak ditemukan pada command.", tool=cfg.name, level=cfg.level)
    for t in targets:
        if not in_scope(t, ruleset.allowed_targets):
            return deny("G-01", f"Target '{t}' berada di luar scope pengujian.", tool=cfg.name, level=cfg.level, targets=targets)

    matched: list[MatchedRule] = []
    for rule in cfg.rules:
        active = (rule.enabled or rule.id in enabled) and rule.id not in disabled
        if not active:
            continue
        if _match(rule, cfg, parsed.args):
            matched.append(MatchedRule(rule.id, rule.decision, rule.reason, rule.source))

    if matched:
        top = max(matched, key=lambda m: SEVERITY[m.decision])
        decision, reason = top.decision, top.reason
    else:
        decision, reason = cfg.default, cfg.default_reason or "Sesuai aturan default tool."
        if cfg.default_id:
            matched = [MatchedRule(cfg.default_id, decision, reason, cfg.source)]

    return Result(
        decision=decision, reason=reason, command=command, tool=cfg.name, level=cfg.level,
        targets=targets, matched_rules=[m.id for m in matched], details=matched,
    )


# ----------------------------------------------------------------- plan (bertingkat)

def evaluate_plan(
    steps: list[dict],
    ruleset: RuleSet,
    disabled_rules: set[str] | None = None,
    enabled_rules: set[str] | None = None,
) -> dict:
    """Periksa rencana beberapa langkah. Tiap langkah: {"id", "command", "depends_on": [id, ...]}.

    Setiap langkah dinilai sendiri. Langkah yang bergantung pada langkah berflag Deny
    ditandai `skipped` dan tidak boleh dijalankan. Level tiap langkah diambil dari konfigurasi tool.
    """
    results: list[dict] = []
    denied: set[str] = set()
    last_level = 0
    levels_in_order = True

    for i, step in enumerate(steps):
        sid = str(step.get("id") or f"S{i + 1}")
        deps = [str(d) for d in step.get("depends_on") or []]
        res = evaluate(step.get("command", ""), ruleset, disabled_rules, enabled_rules)
        entry = {"id": sid, "status": "evaluated", **res.to_dict()}

        blocked = [d for d in deps if d in denied]
        if blocked:
            entry["status"] = "skipped"
            entry["skipped_because"] = blocked
            denied.add(sid)  # rantai ketergantungan ikut berhenti
        elif res.decision == "deny":
            denied.add(sid)

        if res.level is not None:
            if res.level < last_level:
                levels_in_order = False
            last_level = max(last_level, res.level)
        results.append(entry)

    order = {"allow": 0, "warning": 1, "deny": 2}
    overall = max((r["decision"] for r in results), key=lambda d: order[d], default="allow")
    return {"overall": overall, "levels_in_order": levels_in_order, "steps": results}
