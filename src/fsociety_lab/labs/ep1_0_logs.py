"""EP1.0 — Log Forensics: detect an SSH brute-force breach in auth.log."""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

from fsociety_lab.models import Lab

# Deterministic seed so every learner gets an identical, reproducible log file.
_SEED = 5109

# Uses RFC 5737 documentation IP ranges (safe, non-routable examples).
_NORMAL_IPS = [
    "192.0.2.10",
    "192.0.2.14",
    "192.0.2.21",
    "203.0.113.7",
    "203.0.113.19",
]
_ATTACKER_IP = "198.51.100.42"
_NORMAL_USERS = ["elliot", "angela", "gideon", "lloyd", "trenton"]
_TRIED_USERS = ["root", "admin", "ubuntu", "deploy", "postgres", "oracle", "svc_backup"]
_COMPROMISED_USER = "svc_backup"

# SHA-256 of "fsociety-lab:v1:ep1.0:fsociety{<attacker_ip>:<compromised_user>}"
FLAG_HASH = "b7065d125ef54dce8f1c4cd78bffd2809ba69e71ddc6ac2ea5a4af8c956446af"


def _fmt_ts(ts: datetime) -> str:
    return ts.strftime("%b %d %H:%M:%S")


def _build_artifacts(workspace: Path) -> list[Path]:
    rng = random.Random(_SEED)
    base = datetime(2026, 5, 9, 2, 10, 0)
    entries: list[tuple[datetime, str]] = []

    # Normal office / cron SSH activity
    for i in range(42):
        ts = base + timedelta(seconds=i * 37 + rng.randint(0, 12))
        ip = rng.choice(_NORMAL_IPS)
        user = rng.choice(_NORMAL_USERS)
        pid = 1000 + i * 3
        port = 40000 + rng.randint(100, 18000)
        if i % 6 == 0:
            line = (
                f"{_fmt_ts(ts)} allsafe-bastion sshd[{pid}]: "
                f"Failed password for {user} from {ip} port {port} ssh2"
            )
        else:
            line = (
                f"{_fmt_ts(ts)} allsafe-bastion sshd[{pid}]: "
                f"Accepted publickey for {user} from {ip} port {port} ssh2"
            )
        entries.append((ts, line))

    # Decoy noise: a second external IP with only 4 typos/failed probes
    decoy_base = base + timedelta(minutes=7)
    for i in range(4):
        ts = decoy_base + timedelta(seconds=i * 9)
        pid = 3100 + i
        line = (
            f"{_fmt_ts(ts)} allsafe-bastion sshd[{pid}]: "
            f"Failed password for invalid user guest from 203.0.113.88 port {52100 + i} ssh2"
        )
        entries.append((ts, line))

    # Real brute-force burst followed by a single password login
    burst_base = base + timedelta(minutes=11)
    for i in range(34):
        ts = burst_base + timedelta(seconds=i * 2 + rng.randint(0, 1))
        user = _TRIED_USERS[i % len(_TRIED_USERS)]
        pid = 4200 + i
        port = 55000 + i
        invalid = "invalid user " if user in {"admin", "oracle", "deploy"} else ""
        line = (
            f"{_fmt_ts(ts)} allsafe-bastion sshd[{pid}]: "
            f"Failed password for {invalid}{user} from {_ATTACKER_IP} port {port} ssh2"
        )
        entries.append((ts, line))

    breach_ts = burst_base + timedelta(seconds=76)
    entries.append(
        (
            breach_ts,
            f"{_fmt_ts(breach_ts)} allsafe-bastion sshd[4299]: "
            f"Accepted password for {_COMPROMISED_USER} from {_ATTACKER_IP} port 55102 ssh2",
        )
    )
    entries.append(
        (
            breach_ts + timedelta(seconds=3),
            f"{_fmt_ts(breach_ts + timedelta(seconds=3))} allsafe-bastion sshd[4299]: "
            f"pam_unix(sshd:session): session opened for user {_COMPROMISED_USER}(uid=1008) by (uid=0)",
        )
    )

    entries.sort(key=lambda item: item[0])
    log_path = workspace / "auth.log"
    log_path.write_text("\n".join(line for _, line in entries) + "\n", encoding="utf-8")

    note_path = workspace / "INCIDENT_NOTE.txt"
    note_path.write_text(
        "INCIDENT TICKET #0509\n"
        "Host: allsafe-bastion\n"
        "Summary: On-call monitoring flagged abnormal SSH activity overnight.\n"
        "Task: Identify the brute-force source IP and the account it compromised.\n"
        "Flag format: fsociety{<attacker_ip>:<compromised_user>}\n",
        encoding="utf-8",
    )
    return [log_path, note_path]


LAB = Lab(
    id="ep1.0",
    episode="eps1.0_log-forensics",
    title="Auth Log Breach Triage",
    category="Forensics",
    difficulty="easy",
    points=100,
    summary="Hunt down a brute-force SSH attacker and compromised account in auth.log.",
    briefing=(
        "Allsafe's bastion server logged abnormal SSH traffic overnight. "
        "Before rotating credentials or blocking anything, an incident responder "
        "must verify which IP launched the brute-force burst and whether any account "
        "was successfully accessed."
    ),
    objective=(
        "Inspect the generated auth.log and find:\n"
        "  1. The IP address responsible for the brute-force SSH burst.\n"
        "  2. The username that had an 'Accepted password' login from that IP."
    ),
    flag_format="fsociety{<attacker_ip>:<compromised_user>}",
    flag_hash=FLAG_HASH,
    hints=(
        "Count failed password lines per IP:\n  grep 'Failed password' auth.log | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -nr",
        "Once you spot the top attacker IP, search for successful logins from it:\n  grep 'Accepted' auth.log | grep '<attacker_ip>'",
        "Wrap both values separated by a colon: fsociety{<ip>:<username>}",
    ),
    takeaways=(
        "Always separate noise (a few typo/probe attempts) from high-frequency bursts using aggregation (`sort | uniq -c | sort -nr`).",
        "Password auth on exposed SSH bastions invites brute-force attacks — prefer key-based auth (`Accepted publickey`) and rate-limiting.",
        "RFC 5737 test IP blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are reserved for docs and training labs.",
    ),
    build_artifacts=_build_artifacts,
)
