"""Pemuatan dan validasi aturan (YAML atau JSON; JSON adalah subset YAML)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml

DECISIONS = ("allow", "warning", "deny")
SEVERITY = {"allow": 0, "warning": 1, "deny": 2}
MATCH_KEYS = {"any_option", "option_value", "any_arg", "ports_any", "always"}
TARGET_MODES = {"first", "last", "all"}


class RulesError(ValueError):
    """Aturan tidak valid. `problems` berisi daftar masalah yang bisa ditampilkan ke pengguna."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Rule:
    id: str
    decision: str
    reason: str
    match: dict[str, Any]
    enabled: bool = True
    source: str = ""


@dataclass
class ToolConfig:
    name: str
    level: int
    target: dict[str, Any]
    default: str
    default_reason: str = ""
    default_id: str = ""
    value_options: list[str] = field(default_factory=list)
    ignore_positional: list[str] = field(default_factory=list)
    ignore_positional_prefix: list[str] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    source: str = ""


@dataclass
class RuleSet:
    name: str
    allowed_targets: list[str]
    tools: dict[str, ToolConfig]
    raw: dict[str, Any]

    @classmethod
    def from_text(cls, text: str) -> "RuleSet":
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise RulesError([f"File bukan YAML/JSON yang valid: {exc}"]) from exc
        return cls.from_dict(data)

    @classmethod
    def from_file(cls, path: str) -> "RuleSet":
        with open(path, encoding="utf-8") as fh:
            return cls.from_text(fh.read())

    @classmethod
    def from_dict(cls, data: Any) -> "RuleSet":
        problems: list[str] = []
        if not isinstance(data, dict):
            raise RulesError(["Isi file harus berupa objek (pemetaan kunci-nilai)."])

        if data.get("version") != 1:
            problems.append("`version` harus bernilai 1.")

        scope = data.get("scope")
        targets = scope.get("allowed_targets") if isinstance(scope, dict) else None
        if not (isinstance(targets, list) and targets and all(isinstance(t, str) and t.strip() for t in targets)):
            problems.append("`scope.allowed_targets` harus berupa daftar domain/IP/CIDR yang tidak kosong.")
            targets = []

        tools_raw = data.get("tools")
        tools: dict[str, ToolConfig] = {}
        if not isinstance(tools_raw, dict) or not tools_raw:
            problems.append("`tools` harus berupa objek dan tidak boleh kosong.")
            tools_raw = {}

        for name, cfg in tools_raw.items():
            where = f"tools.{name}"
            if not isinstance(cfg, dict):
                problems.append(f"{where}: harus berupa objek.")
                continue
            default = cfg.get("default")
            if default not in DECISIONS:
                problems.append(f"{where}.default harus salah satu dari {DECISIONS}.")
            target = cfg.get("target")
            if not isinstance(target, dict) or not (
                target.get("positional") in TARGET_MODES or isinstance(target.get("option"), list)
            ):
                problems.append(f"{where}.target harus berisi `positional: first|last|all` atau `option: [..]`.")
                target = {"positional": "first"}
            level = cfg.get("level", 1)
            if level not in (1, 2, 3):
                problems.append(f"{where}.level harus 1, 2, atau 3.")

            rules: list[Rule] = []
            for i, r in enumerate(cfg.get("rules") or []):
                rwhere = f"{where}.rules[{i}]"
                if not isinstance(r, dict):
                    problems.append(f"{rwhere}: harus berupa objek.")
                    continue
                if not r.get("id"):
                    problems.append(f"{rwhere}: `id` wajib diisi.")
                if r.get("decision") not in DECISIONS:
                    problems.append(f"{rwhere}.decision harus salah satu dari {DECISIONS}.")
                match = r.get("match")
                if not isinstance(match, dict) or not match:
                    problems.append(f"{rwhere}.match wajib berupa objek yang tidak kosong.")
                    match = {}
                unknown = set(match) - MATCH_KEYS
                if unknown:
                    problems.append(f"{rwhere}.match memuat kunci tidak dikenal: {sorted(unknown)}.")
                rules.append(
                    Rule(
                        id=str(r.get("id", "")),
                        decision=r.get("decision", "deny"),
                        reason=str(r.get("reason", "")),
                        match=match,
                        enabled=bool(r.get("enabled", True)),
                        source=str(r.get("source", "")),
                    )
                )

            tools[str(name).lower()] = ToolConfig(
                name=str(name).lower(),
                level=level if level in (1, 2, 3) else 1,
                target=target,
                default=default if default in DECISIONS else "deny",
                default_reason=str(cfg.get("default_reason", "")),
                default_id=str(cfg.get("default_id", "")),
                value_options=list(cfg.get("value_options") or []),
                ignore_positional=[str(x).lower() for x in cfg.get("ignore_positional") or []],
                ignore_positional_prefix=list(cfg.get("ignore_positional_prefix") or []),
                rules=rules,
                source=str(cfg.get("source", "")),
            )

        if problems:
            raise RulesError(problems)
        return cls(name=str(data.get("name", "unnamed")), allowed_targets=[t.strip() for t in targets], tools=tools, raw=data)

    def all_rule_ids(self) -> set[str]:
        return {r.id for t in self.tools.values() for r in t.rules}
