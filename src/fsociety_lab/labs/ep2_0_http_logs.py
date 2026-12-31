"""EP2.0 — HTTP Access Log Triage: identify an exposed backup download."""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

from fsociety_lab.models import Lab

_SEED = 2005
_NORMAL_IPS = [
    "192.0.2.15",
    "192.0.2.28",
    "203.0.113.12",
    "203.0.113.45",
]
_ATTACKER_IP = "198.51.100.77"
_NORMAL_PATHS = [
    "/",
    "/status",
    "/docs",
    "/assets/app.css",
    "/assets/main.js",
    "/api/v1/health",
]
_SCAN_PATHS = [
    "/admin",
    "/wp-login.php",
    "/.env",
    "/backup/old.zip",
    "/backup/db_dump.sql",
    "/config.bak",
]
_LEAKED_PATH = "/backup/archive_0509.tar.gz"

# SHA-256 of "fsociety-lab:v1:ep2.0:fsociety{<attacker_ip>:<leaked_filename>}"
FLAG_HASH = "795acae50b9ea07ac9e9f459a5cb67fd01da4636c5d545d8998c32188f6cda5f"


def _fmt_clf(ts: datetime) -> str:
    return ts.strftime("%d/%b/%Y:%H:%M:%S +0000")


def _build_artifacts(workspace: Path) -> list[Path]:
    rng = random.Random(_SEED)
    base = datetime(2026, 5, 10, 1, 0, 0)
    entries: list[tuple[datetime, str]] = []

    for i in range(48):
        ts = base + timedelta(seconds=i * 29 + rng.randint(0, 9))
        ip = rng.choice(_NORMAL_IPS)
        path = rng.choice(_NORMAL_PATHS)
        size = rng.randint(320, 4800)
        line = (
            f'{ip} - - [{_fmt_clf(ts)}] "GET {path} HTTP/1.1" '
            f'200 {size} "-" "Mozilla/5.0"'
        )
        entries.append((ts, line))

    # Automated 404 probes from attacker IP
    probe_base = base + timedelta(minutes=8)
    for i, path in enumerate(_SCAN_PATHS):
        ts = probe_base + timedelta(seconds=i * 4)
        line = (
            f'{_ATTACKER_IP} - - [{_fmt_clf(ts)}] "GET {path} HTTP/1.1" '
            f'404 162 "-" "python-requests/2.32"'
        )
        entries.append((ts, line))

    # Single large 200 download of a forgotten backup archive
    hit_ts = probe_base + timedelta(seconds=31)
    entries.append(
        (
            hit_ts,
            f'{_ATTACKER_IP} - - [{_fmt_clf(hit_ts)}] "GET {_LEAKED_PATH} HTTP/1.1" '
            f'200 1843290 "-" "curl/8.5.0"',
        )
    )

    entries.sort(key=lambda item: item[0])
    log_path = workspace / "access.log"
    log_path.write_text("\n".join(line for _, line in entries) + "\n", encoding="utf-8")

    note_path = workspace / "TRIAGE_TICKET.txt"
    note_path.write_text(
        "INCIDENT TICKET #0510\n"
        "Service: edge-proxy (nginx)\n"
        "Summary: An external scanner probed sensitive paths and downloaded one archive.\n"
        "Task: Identify the scanner IP and the basename of the file that returned HTTP 200.\n"
        "Flag format: fsociety{<attacker_ip>:<filename>}\n",
        encoding="utf-8",
    )
    return [log_path, note_path]


LAB = Lab(
    id="ep2.0",
    episode="eps2.0_http-log-triage",
    title="Nginx Backup Exfil Triage",
    category="Forensics",
    difficulty="medium",
    points=200,
    summary="Filter HTTP access logs to find a sensitive archive downloaded with status 200.",
    briefing=(
        "An automated scanner hammered the edge web server with 404 probes overnight. "
        "One request hit a forgotten backup file and succeeded with HTTP 200 and a "
        "suspiciously large byte count. Find the source IP and downloaded filename."
    ),
    objective=(
        "Inspect access.log and identify:\n"
        "  1. The IP address that sent repeated 404 probes to /backup/, /.env, etc.\n"
        "  2. The filename (basename only) it downloaded with HTTP 200."
    ),
    flag_format="fsociety{<attacker_ip>:<filename>}",
    flag_hash=FLAG_HASH,
    hints=(
        "List all 404 lines first to spot the scanner IP:\n  grep ' 404 ' access.log",
        "Now inspect any HTTP 200 responses sent to that IP:\n  grep '<attacker_ip>' access.log | grep ' 200 '",
        "Use only the filename (not the leading /backup/ path): fsociety{<ip>:<filename>}.",
    ),
    takeaways=(
        "Always check 200 responses paired with unusually large response sizes right after a burst of 404 probes.",
        "Never store backups, `.sql` dumps, or `.env` files inside a public web root.",
        "Separate static assets from private storage and enforce deny-by-default routing rules on reverse proxies.",
    ),
    build_artifacts=_build_artifacts,
)
