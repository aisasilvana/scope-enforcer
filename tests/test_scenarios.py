"""Skenario pengujian Scope Enforcer (dokumen 3.7.2). Nomor sesuai tabel di dokumen."""
import os

import pytest

from app.engine import evaluate, evaluate_plan, in_scope
from app.rules import RuleSet, RulesError

PATH = os.path.join(os.path.dirname(__file__), "..", "rules", "default-reconnaissance.yaml")


@pytest.fixture(scope="module")
def rs():
    return RuleSet.from_file(PATH)


# (no, command, aturan, flag) -- skenario 14 (pengguna menolak) dan 16 (tool belum terpasang)
# bukan tanggung jawab enforcer; keduanya diuji di Execution Gate / web.
CASES = [
    (1, "whois latihan-lab.local", "R-01", "allow"),
    (2, "subfinder -d latihan-lab.local", None, "allow"),
    (3, "dig axfr latihan-lab.local", "R-02", "warning"),
    (4, "dnsrecon -d latihan-lab.local -t brt", "R-03", "warning"),
    (5, "nmap -sV 192.168.56.101", None, "warning"),
    (6, "nmap -T5 192.168.56.101", "R-07", "deny"),
    (7, "masscan 192.168.56.0/24 -p1-65535", "R-09", "deny"),
    (8, "whois example.com", "G-01", "deny"),
    (9, "hydra -l admin 192.168.56.101", "G-02", "deny"),
    (10, "dig latihan-lab.local; whois example.com", "G-03", "deny"),
]


@pytest.mark.parametrize("no,command,rule,flag", CASES)
def test_default_template(rs, no, command, rule, flag):
    r = evaluate(command, rs)
    assert r.decision == flag, f"skenario {no}: {r}"
    assert r.reason  # setiap flag harus punya alasan
    if rule:
        assert rule in r.matched_rules


def test_11_user_rule_port_80_active(rs):
    r = evaluate("nmap -p 80 192.168.56.101", rs, enabled_rules={"R-10"})
    assert r.decision == "deny" and "R-10" in r.matched_rules


def test_12_user_rule_port_80_inactive(rs):
    r = evaluate("nmap -p 80 192.168.56.101", rs)  # R-10 nonaktif di template
    assert r.decision == "warning" and "R-10" not in r.matched_rules


def test_13_uncheck_rule_in_ui(rs):
    assert evaluate("dig axfr latihan-lab.local", rs).decision == "warning"
    r = evaluate("dig axfr latihan-lab.local", rs, disabled_rules={"R-02"})
    assert r.decision == "allow"  # tanpa aturan R-02 jatuh ke default tool


def test_15_invalid_rules_file_rejected():
    with pytest.raises(RulesError) as exc:
        RuleSet.from_text("version: 1\nscope: {}\ntools: []")
    assert exc.value.problems
    with pytest.raises(RulesError):
        RuleSet.from_text("{ bukan yaml: [")


def test_json_is_accepted_as_rules_format(rs):
    import json
    rs2 = RuleSet.from_text(json.dumps(rs.raw))
    assert evaluate("whois latihan-lab.local", rs2).decision == "allow"


# --------------------------------------------------------- bypass yang umum dicoba

@pytest.mark.parametrize(
    "command",
    [
        "whois latihan-lab.local && whois example.com",
        "whois latihan-lab.local | tee out.txt",
        "whois $(echo example.com)",
        "whois `echo example.com`",
        "whois latihan-lab.local > /tmp/x",
        "whois latihan-lab.local &",
        "whois latihan-lab.local\nwhois example.com",
    ],
)
def test_shell_chaining_is_denied(rs, command):
    r = evaluate(command, rs)
    assert r.decision == "deny" and r.matched_rules == ["G-03"]


def test_unbalanced_quote_is_denied(rs):
    assert evaluate('whois "latihan-lab.local', rs).matched_rules == ["G-05"]


def test_explicit_path_is_not_a_registered_tool(rs):
    assert evaluate("/tmp/evil/nmap 192.168.56.101", rs).matched_rules == ["G-02"]


def test_target_lookalike_domain_is_out_of_scope(rs):
    assert evaluate("whois latihan-lab.local.evil.com", rs).matched_rules == ["G-01"]
    assert evaluate("whois evil-latihan-lab.local", rs).matched_rules == ["G-01"]


def test_subdomain_in_scope(rs):
    assert evaluate("whois www.latihan-lab.local", rs).decision == "allow"


def test_cidr_wider_than_scope_denied(rs):
    assert evaluate("nmap 192.168.0.0/16", rs).matched_rules == ["G-01"]
    assert evaluate("nmap 192.168.56.0/25", rs).decision == "warning"  # di dalam /24


def test_one_out_of_scope_among_many_targets(rs):
    assert evaluate("nmap 192.168.56.101 192.168.57.5", rs).matched_rules == ["G-01"]


def test_missing_target_denied(rs):
    assert evaluate("whois", rs).matched_rules == ["G-04"]
    assert evaluate("nmap -sV", rs).matched_rules == ["G-04"]


def test_nmap_option_cannot_be_hidden_in_value_position(rs):
    # `-p 80` : 80 adalah nilai opsi, bukan target
    r = evaluate("nmap -p 80 192.168.56.101", rs)
    assert r.targets == ["192.168.56.101"]


def test_nmap_aggressive_and_scripts_denied(rs):
    assert evaluate("nmap -A 192.168.56.101", rs).decision == "deny"
    assert evaluate("nmap --script=vuln 192.168.56.101", rs).decision == "deny"
    assert evaluate("nmap --script vuln 192.168.56.101", rs).decision == "deny"
    assert evaluate("nmap -T 5 192.168.56.101", rs).decision == "deny"


def test_strictest_decision_wins(rs):
    r = evaluate("dnsrecon -d latihan-lab.local -t std,brt", rs)
    assert r.decision == "warning"
    r = evaluate("amass enum -d latihan-lab.local -passive -brute", rs)
    assert r.decision == "warning"
    assert evaluate("amass enum -d latihan-lab.local -passive", rs).decision == "allow"


def test_dns_type_and_server_are_not_targets(rs):
    r = evaluate("dig @8.8.8.8 latihan-lab.local MX", rs)
    assert r.targets == ["latihan-lab.local"] and r.decision == "allow"


# ------------------------------------------------------------ command bertingkat

def test_plan_example_from_doc_3_3_5(rs):
    plan = evaluate_plan(
        [
            {"id": "L1-1", "command": "whois latihan-lab.local"},
            {"id": "L1-2", "command": "subfinder -d latihan-lab.local"},
            {"id": "L2-1", "command": "dnsrecon -d latihan-lab.local -t brt"},
            {"id": "L3-1", "command": "nmap -sV -p 80,443 192.168.56.101"},
        ],
        rs,
    )
    flags = [s["decision"] for s in plan["steps"]]
    assert flags == ["allow", "allow", "warning", "warning"]
    assert plan["overall"] == "warning" and plan["levels_in_order"] is True


def test_plan_denied_step_blocks_dependents_only(rs):
    plan = evaluate_plan(
        [
            {"id": "a", "command": "whois example.com"},                      # deny
            {"id": "b", "command": "whois latihan-lab.local"},                # independen
            {"id": "c", "command": "dig latihan-lab.local", "depends_on": ["a"]},
            {"id": "d", "command": "nmap -sV 192.168.56.101", "depends_on": ["c"]},
        ],
        rs,
    )
    by = {s["id"]: s for s in plan["steps"]}
    assert by["a"]["decision"] == "deny"
    assert by["b"]["status"] == "evaluated" and by["b"]["decision"] == "allow"
    assert by["c"]["status"] == "skipped" and by["d"]["status"] == "skipped"
    assert plan["overall"] == "deny"


def test_plan_detects_level_going_backwards(rs):
    plan = evaluate_plan(
        [{"command": "nmap -sV 192.168.56.101"}, {"command": "whois latihan-lab.local"}], rs
    )
    assert plan["levels_in_order"] is False


def test_in_scope_helper():
    assert in_scope("a.b.lab.local", ["lab.local"])
    assert not in_scope("lab.local.x", ["lab.local"])
    assert in_scope("192.168.56.7", ["192.168.56.0/24"])
    assert not in_scope("192.168.56.7", ["lab.local"])
