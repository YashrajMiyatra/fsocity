"""EP1.3 — Firewall & CIDR Triage: spot an exposed internal database."""

from __future__ import annotations

import json
from pathlib import Path

from fsociety_lab.models import Lab

# SHA-256 of "fsociety-lab:v1:ep1.3:fsociety{FW-209:5432}"
FLAG_HASH = "a0955d483e96b3c0a9fa48edf3b778367ffe9f0a3138ea451a8ead60438a8478"

_RULES = [
    {
        "id": "FW-101",
        "action": "allow",
        "protocol": "tcp",
        "port": 443,
        "source_cidr": "0.0.0.0/0",
        "dest_subnet": "10.20.0.0/24",
        "note": "Public HTTPS ingress to reverse proxy",
    },
    {
        "id": "FW-104",
        "action": "allow",
        "protocol": "tcp",
        "port": 22,
        "source_cidr": "192.0.2.0/28",
        "dest_subnet": "10.20.1.0/24",
        "note": "Office VPN range to management bastion",
    },
    {
        "id": "FW-112",
        "action": "allow",
        "protocol": "tcp",
        "port": 5432,
        "source_cidr": "10.20.0.0/24",
        "dest_subnet": "10.20.2.0/24",
        "note": "App tier to internal PostgreSQL cluster",
    },
    {
        "id": "FW-118",
        "action": "deny",
        "protocol": "tcp",
        "port": 6379,
        "source_cidr": "0.0.0.0/0",
        "dest_subnet": "10.20.2.0/24",
        "note": "Explicitly block external Redis access",
    },
    {
        "id": "FW-209",
        "action": "allow",
        "protocol": "tcp",
        "port": 5432,
        "source_cidr": "0.0.0.0/0",
        "dest_subnet": "10.20.2.0/24",
        "note": "TEMP debug rule — remove after migration!",
    },
    {
        "id": "FW-999",
        "action": "deny",
        "protocol": "any",
        "port": 0,
        "source_cidr": "0.0.0.0/0",
        "dest_subnet": "10.20.0.0/16",
        "note": "Default deny fallback",
    },
]


def _build_artifacts(workspace: Path) -> list[Path]:
    rules_path = workspace / "firewall_rules.json"
    rules_path.write_text(json.dumps(_RULES, indent=2) + "\n", encoding="utf-8")

    map_path = workspace / "NETMAP.md"
    map_path.write_text(
        "# E-Corp Lab Network Map\n\n"
        "- `10.20.0.0/24` — Public edge / app tier (only HTTPS 443 should face the internet)\n"
        "- `10.20.1.0/24` — Management bastion (VPN-only)\n"
        "- `10.20.2.0/24` — Private data tier (PostgreSQL `5432`, Redis `6379` — NEVER public)\n\n"
        "## Task\n"
        "Find the rule that allows the entire internet (`0.0.0.0/0`) into the private data tier.\n"
        "Flag format: `fsociety{<rule_id>:<port>}`\n",
        encoding="utf-8",
    )
    return [rules_path, map_path]


LAB = Lab(
    id="ep1.3",
    episode="eps1.3_firewall-triage",
    title="Exposed Data Tier Rule Audit",
    category="Networking",
    difficulty="medium",
    points=200,
    summary="Audit CIDR firewall rules to catch an accidentally exposed database.",
    briefing=(
        "A security review suspects a forgotten 'temporary' rule left an internal "
        "data-tier service exposed to the whole internet. Inspect the JSON policy "
        "and pinpoint the offending rule before an automated scanner finds it."
    ),
    objective=(
        "Audit firewall_rules.json against NETMAP.md and find the rule that:\n"
        "  1. Has action 'allow'\n"
        "  2. Uses source_cidr '0.0.0.0/0' (the entire IPv4 internet)\n"
        "  3. Targets the private data tier (10.20.2.0/24)"
    ),
    flag_format="fsociety{<rule_id>:<port>}",
    flag_hash=FLAG_HASH,
    hints=(
        "Inspect firewall_rules.json — look for rules where dest_subnet is 10.20.2.0/24 and action is 'allow'.",
        "Check Python's ipaddress module or simply read the source_cidr field: 0.0.0.0/0 means every IPv4 host.",
        "Format the answer as fsociety{<id>:<port>} using uppercase for the rule ID.",
    ),
    takeaways=(
        "Never leave 'TEMP debug' allow-all rules (`0.0.0.0/0`) on data-tier subnets (databases, caches, queues).",
        "Default-deny rules at the bottom (`FW-999`) do not protect you if a broader `allow` rule appears earlier.",
        "Automate policy checks in CI using Python's `ipaddress` module to reject unexpected public ingress rules before deploy.",
    ),
    build_artifacts=_build_artifacts,
)
