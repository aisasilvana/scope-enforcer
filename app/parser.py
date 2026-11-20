"""Command parsing: memecah satu command menjadi tool, argumen, target, port."""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field

from .rules import ToolConfig

# Karakter yang memungkinkan satu baris memuat command kedua atau mengubah arah eksekusi.
# Dicek pada teks mentah, termasuk di dalam tanda kutip (sengaja konservatif).
SHELL_META = [";", "&", "|", "`", "$(", "${", ">", "<", "\n", "\r"]

ALL_PORTS = "ALL"


@dataclass
class ParsedCommand:
    raw: str
    tool: str = ""
    args: list[str] = field(default_factory=list)
    error: str | None = None
    meta_char: str | None = None


def parse_command(raw: str) -> ParsedCommand:
    parsed = ParsedCommand(raw=raw)
    text = (raw or "").strip()
    if not text:
        parsed.error = "Command kosong."
        return parsed
    for meta in SHELL_META:
        if meta in text:
            parsed.meta_char = meta
            return parsed
    try:
        argv = shlex.split(text)
    except ValueError as exc:
        parsed.error = f"Command tidak dapat di-parse: {exc}"
        return parsed
    if not argv:
        parsed.error = "Command kosong."
        return parsed
    parsed.tool = argv[0].lower()
    parsed.args = argv[1:]
    return parsed


def option_values(args: list[str], names: list[str]) -> list[str]:
    """Ambil nilai opsi: `-d x`, `-d=x`, atau `--domain=x`."""
    values: list[str] = []
    for i, tok in enumerate(args):
        for name in names:
            if tok == name and i + 1 < len(args):
                values.append(args[i + 1])
            elif tok.startswith(name + "="):
                values.append(tok.split("=", 1)[1])
    return values


def positionals(args: list[str], cfg: ToolConfig) -> list[str]:
    """Argumen yang bukan opsi dan bukan nilai dari opsi bernilai."""
    skip_next = False
    result: list[str] = []
    for tok in args:
        if skip_next:
            skip_next = False
            continue
        if tok.startswith("-") and len(tok) > 1:
            if tok in cfg.value_options:
                skip_next = True
            continue
        low = tok.lower()
        if any(tok.startswith(p) for p in cfg.ignore_positional_prefix):
            continue
        if low in cfg.ignore_positional:
            continue
        result.append(tok)
    return result


def extract_targets(cfg: ToolConfig, args: list[str]) -> list[str]:
    spec = cfg.target
    if isinstance(spec.get("option"), list):
        return option_values(args, spec["option"])
    pos = positionals(args, cfg)
    mode = spec.get("positional", "first")
    if not pos:
        return []
    if mode == "first":
        return pos[:1]
    if mode == "last":
        return pos[-1:]
    return pos


def extract_ports(args: list[str]) -> list[tuple[int, int]] | str:
    """Kembalikan daftar rentang port (awal, akhir), atau ALL_PORTS untuk `-p-`."""
    specs: list[str] = []
    for i, tok in enumerate(args):
        if tok in ("-p", "--ports") and i + 1 < len(args):
            specs.append(args[i + 1])
        elif tok.startswith("--ports="):
            specs.append(tok.split("=", 1)[1])
        elif tok.startswith("-p") and len(tok) > 2 and not tok.startswith("-pn") and tok[2] in "0123456789-":
            specs.append(tok[2:])
    ranges: list[tuple[int, int]] = []
    for spec in specs:
        if spec.strip() == "-":
            return ALL_PORTS
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                if "-" in part:
                    a, b = part.split("-", 1)
                    ranges.append((int(a or 1), int(b or 65535)))
                else:
                    ranges.append((int(part), int(part)))
            except ValueError:
                continue
    return ranges
