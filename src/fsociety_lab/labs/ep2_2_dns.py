"""EP2.2 — DNS Anomaly Detection: spot high-entropy subdomain beaconing."""

from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

from fsociety_lab.models import Lab

# Uses RFC 5737 / RFC 1918 private IPs and RFC 2606 .example reserved domain.
_SEED = 2208
_NORMAL_HOSTS = ["10.20.0.11", "10.20.0.12", "10.20.0.18", "10.20.0.23"]
_NORMAL_DOMAINS = [
    "api.internal.example",
    "updates.ubuntu.example",
    "time.ntp.example",
    "git.corp.example",
    "docs.corp.example",
]
_BEACON_HOST = "10.20.0.44"
_BEACON_BASE = "relay-metrics.example"

# SHA-256 of "fsociety-lab:v1:ep2.2:fsociety{<src_ip>:<base_domain>}"
FLAG_HASH = "0cde7d4ea3b5de3338cdb493300e22d2d01c30891e17b83b169838e720b1b7b5"


def _random_label(rng: random.Random, length: int = 32) -> str:
    alphabet = "abcdef0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _build_artifacts(workspace: Path) -> list[Path]:
    rng = random.Random(_SEED)
    base = datetime(2026, 5, 11, 3, 15, 0)
    rows: list[tuple[str, str, str, str, int]] = []

    # Normal corporate DNS lookups
    for i in range(44):
        ts = base + timedelta(seconds=i * 17 + rng.randint(0, 6))
        src = rng.choice(_NORMAL_HOSTS)
        domain = rng.choice(_NORMAL_DOMAINS)
        qtype = rng.choice(["A", "AAAA"])
        rows.append((ts.isoformat(), src, domain, qtype, rng.randint(48, 92)))

    # Anomalous high-entropy TXT subdomain queries from one host
    for i in range(28):
        ts = base + timedelta(seconds=i * 25 + 3)
        sub = f"{_random_label(rng, 24)}.{i:02d}.{_BEACON_BASE}"
        rows.append((ts.isoformat(), _BEACON_HOST, sub, "TXT", rng.randint(140, 220)))

    rows.sort(key=lambda item: item[0])

    csv_path = workspace / "dns_queries.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["timestamp", "src_ip", "query_domain", "qtype", "bytes"])
        writer.writerows(rows)

    note_path = workspace / "NETSEC_NOTE.txt"
    note_path.write_text(
        "DNS TELEMETRY REVIEW\n"
        "One internal host is sending repeated long, random-looking TXT subdomain queries.\n"
        "This pattern often indicates DNS tunneling or cover-channel beaconing.\n"
        "Task: Identify the internal source IP and the suspicious base domain (last two labels).\n"
        "Flag format: fsociety{<src_ip>:<base_domain>}\n",
        encoding="utf-8",
    )
    return [csv_path, note_path]


LAB = Lab(
    id="ep2.2",
    episode="eps2.2_dns-anomaly",
    title="DNS Tunneling Beacon Hunt",
    category="Networking",
    difficulty="hard",
    points=225,
    summary="Analyze DNS query logs to spot high-entropy subdomain beaconing.",
    briefing=(
        "Even locked-down networks allow DNS resolution. Attackers abuse this by "
        "encoding data inside long, unique TXT subdomain lookups so firewalls miss it. "
        "Find the noisy workstation and the base domain receiving the beacons."
    ),
    objective=(
        "Analyze dns_queries.csv and report:\n"
        "  1. The internal src_ip sending abnormal TXT subdomain queries.\n"
        "  2. The base domain (e.g. foo.example) it repeatedly queries."
    ),
    flag_format="fsociety{<src_ip>:<base_domain>}",
    flag_hash=FLAG_HASH,
    hints=(
        "Filter for TXT queries:\n  grep ',TXT,' dns_queries.csv | head -n 10",
        "Look at the src_ip column and the last two dot-separated labels of query_domain.",
        "Aggregate query lengths or bytes per src_ip using Python's csv module or awk.",
    ),
    takeaways=(
        "DNS tunneling leaves clear statistical fingerprints: unique high-entropy subdomains, heavy TXT volume, and larger query sizes.",
        "Baseline average query length and distinct subdomain count per parent domain to catch anomalies quickly.",
        "Enforce split-horizon DNS and route outbound queries through monitored recursive resolvers only.",
    ),
    build_artifacts=_build_artifacts,
)
