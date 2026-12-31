# fsociety-lab

> *"hello, friend."*

An interactive, *Mr. Robot*-inspired **defensive Linux & cybersecurity learning lab CLI** featuring **all 4 seasons (45 playable episodes, 8,875 pts)** — built in pure Python with zero external runtime dependencies.

Practice real-world defensive security skills across **Forensics, Crypto, Linux, Networking, AppSec, Cloud, and Incident Response** inside a themed terminal shell with `readline` tab-completion, per-season progress bars, atomic JSON persistence, and constant-time flag verification.

![CI](https://github.com/YashrajMiyatra/fsocity/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-00ff5f?style=flat-square&logo=python&logoColor=white)
![Episodes](https://img.shields.io/badge/episodes-45%20(S1–S4)-00ff5f?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-00ff5f?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## Screenshots

### Interactive Shell — All 4 Seasons (`status` & `list s1`)
![fsociety-lab interactive shell](assets/screenshot-shell.png)

### Capstone Preview (`info`), Category Filters & Hints
![fsociety-lab info and filters](assets/screenshot-lab.png)

---

## Quick Start

Requires **Python 3.10+**. No third-party packages needed.

```bash
git clone https://github.com/YashrajMiyatra/fsocity.git
cd fsocity

# Launch interactive REPL (with tab-completion)
PYTHONPATH=src python3 -m fsociety_lab
```

Or install in editable mode (adds the `fsociety-lab` command):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
fsociety-lab
```

### Commands

Works inside the `fsociety>` shell and as direct CLI subcommands:

| Command | Description |
| :--- | :--- |
| `list [s1-s4\|category]` | List labs (CLI flags: `--season 1..4`, `--category`, `--difficulty`, `--status`) |
| `info <id>` *(alias: `show`)* | Preview a lab's briefing, objective & stats without staging files |
| `start <id>` | Stage sandboxed lab artifacts under `~/.fsociety_lab/workspace/<id>/` |
| `hint <id>` | Reveal the next progressive hint (`-25 pts` if unsolved) |
| `submit <id> <flag>` | Verify a flag (`fsociety{...}`) and record your score |
| `status` | Show rank, score, overall & per-season progress bars |
| `export [-o file.json]` | Export your full progress summary as JSON |
| `clear` / `version` | Clear terminal or print version *(REPL)* |
| `reset --yes` | Wipe saved progress and staged lab files |

**Useful flags & env vars:** `--no-color` / `NO_COLOR=1`, `--no-anim`, `FSOCIETY_LAB_HOME=/path`

**Rank progression (8,875 pts total):** `lurker` (0) → `script-kiddie` (500) → `analyst` (1,600) → `operator` (4,000) → `mr-robot` (5,975) → `fsociety` (8,875)

---

## Full Episode Catalog (45 Episodes)

| Season | Episodes | Points | Focus Areas |
| :--- | :---: | ---: | :--- |
| **Season 1** (`ep1.0`–`ep1.9`) | 10 | 1,600 | SSH logs, ciphers, POSIX perms, firewalls, API auth, phishing, containers, TLS certs, CNAME takeover, SBOM |
| **Season 2** (`ep2.0`–`ep2.11`) | 12 | 2,400 | Nginx logs, `sshd_config`, DNS anomalies, password KDFs, IAM, TLS downgrade, cron, systemd, `/tmp` exec, pickle, NetFlow, Base32 |
| **Season 3** (`ep3.0`–`ep3.9`) | 10 | 1,975 | UPS audit, git secret scan, public buckets, IMDSv1 SSRF, 500 spikes, `sudoers`, BEC mail, backup checksums, K8s RBAC, VLANs |
| **Season 4** (`ep4.0`–`ep4.12`) | 13 | 2,900 | MFA fatigue, CORS, HSTS, webhooks, JWT `alg:none`, DELETE bursts, VPN PSK, rate limits, NTP skew, orphan IPs, 5-layer chain, key perms, capstone IR |

<details>
<summary><b>Season 1 (10 episodes — 1,600 pts)</b></summary>

| ID | Episode | Category | Diff | Pts |
| :--- | :--- | :--- | :--- | ---: |
| `ep1.0` | `eps1.0_log-forensics` | Forensics | easy | 100 |
| `ep1.1` | `eps1.1_layered-cipher` | Crypto | easy | 125 |
| `ep1.2` | `eps1.2_posix-perms` | Linux | medium | 175 |
| `ep1.3` | `eps1.3_firewall-triage` | Networking | medium | 200 |
| `ep1.4` | `eps1.4_3xpl0its-triage` | AppSec | medium | 150 |
| `ep1.5` | `eps1.5_br4ve-phish` | Forensics | easy | 125 |
| `ep1.6` | `eps1.6_v1ew-c0ntainer` | Cloud | medium | 175 |
| `ep1.7` | `eps1.7_wh1ter0se-certs` | Crypto | medium | 175 |
| `ep1.8` | `eps1.8_m1rr0r1ng-dns` | Networking | medium | 175 |
| `ep1.9` | `eps1.9_zer0-day-sbom` | AppSec | hard | 200 |

</details>

<details>
<summary><b>Season 2 (12 episodes — 2,400 pts)</b></summary>

| ID | Episode | Category | Diff | Pts |
| :--- | :--- | :--- | :--- | ---: |
| `ep2.0` | `eps2.0_http-log-triage` | Forensics | medium | 200 |
| `ep2.1` | `eps2.1_ssh-hardening` | Linux | medium | 200 |
| `ep2.2` | `eps2.2_dns-anomaly` | Networking | hard | 225 |
| `ep2.3` | `eps2.3_secret-hygiene` | Crypto | hard | 225 |
| `ep2.4` | `eps2.4_m4ster-sl4ve-iam` | Cloud | medium | 175 |
| `ep2.5` | `eps2.5_h4ndshake-tls` | Crypto | medium | 175 |
| `ep2.6` | `eps2.6_succ3ss0r-cron` | Linux | medium | 175 |
| `ep2.7` | `eps2.7_init5-systemd` | Linux | medium | 175 |
| `ep2.8` | `eps2.8_h1dden-pr0cess` | IR | hard | 225 |
| `ep2.9` | `eps2.9_pyth0n-p1ckle` | AppSec | hard | 225 |
| `ep2.10` | `eps2.10_b34c0n-flow` | Networking | hard | 225 |
| `ep2.11` | `eps2.11_d3c0d3-hex` | Crypto | medium | 175 |

</details>

<details>
<summary><b>Season 3 (10 episodes — 1,975 pts)</b></summary>

| ID | Episode | Category | Diff | Pts |
| :--- | :--- | :--- | :--- | ---: |
| `ep3.0` | `eps3.0_p0wer-saver-ups` | IR | medium | 175 |
| `ep3.1` | `eps3.1_und0-git` | AppSec | easy | 150 |
| `ep3.2` | `eps3.2_legacy-s3` | Cloud | medium | 175 |
| `ep3.3` | `eps3.3_metadata-ssrf` | Cloud | hard | 225 |
| `ep3.4` | `eps3.4_runtime-err0r` | Forensics | medium | 175 |
| `ep3.5` | `eps3.5_kill-pr0cess` | Linux | hard | 225 |
| `ep3.6` | `eps3.6_fr3d-mail` | Forensics | medium | 175 |
| `ep3.7` | `eps3.7_dont-d3lete-bkp` | IR | medium | 175 |
| `ep3.8` | `eps3.8_stage3-k8s` | Cloud | hard | 250 |
| `ep3.9` | `eps3.9_shutdown-vlan` | Networking | hard | 250 |

</details>

<details>
<summary><b>Season 4 (13 episodes — 2,900 pts)</b></summary>

| ID | Episode | Category | Diff | Pts |
| :--- | :--- | :--- | :--- | ---: |
| `ep4.0` | `ep4.0_unauthorized-mfa` | IR | medium | 200 |
| `ep4.1` | `ep4.1_payment-cors` | AppSec | medium | 200 |
| `ep4.2` | `ep4.2_forbidden-hdr` | AppSec | medium | 200 |
| `ep4.3` | `ep4.3_not-found-webhook` | AppSec | medium | 200 |
| `ep4.4` | `ep4.4_auth-req-jwt` | Crypto | hard | 250 |
| `ep4.5` | `ep4.5_method-not-audit` | Forensics | medium | 200 |
| `ep4.6` | `ep4.6_proxy-auth-vpn` | Networking | medium | 200 |
| `ep4.7` | `ep4.7_timeout-ddos` | Networking | hard | 250 |
| `ep4.8` | `ep4.8_conflict-ntp` | IR | medium | 200 |
| `ep4.9` | `ep4.9_gone-decomm` | Cloud | medium | 200 |
| `ep4.10` | `ep4.10_payload-b64x` | Crypto | hard | 250 |
| `ep4.11` | `ep4.11_exit-perms` | Linux | hard | 250 |
| `ep4.12` | `ep4.12_hello-elliot` | IR | hard | 300 |

</details>

---

## Engineering Highlights

- **Zero external dependencies** — pure standard library (`argparse`, `csv`, `dataclasses`, `hashlib`, `hmac`, `json`, `os`, `readline`, `shlex`, `stat`, `textwrap`, `unittest`).
- **Atomic JSON persistence** — writes to a temp file, calls `os.fsync()`, and swaps via `os.replace()`.
- **Constant-time flag checks** — domain-separated SHA-256 digests compared via `hmac.compare_digest()` instead of storing plaintext flags or using `==`.
- **Reusable artifact builders** (`src/fsociety_lab/labs/_builders.py`) — keeps all 45 labs clean, deterministic, and easy to extend.
- **Strictly safe & offline** — RFC 5737 test IP blocks, RFC 2606 `.example` domains, placeholder keys only, sandboxed user workspace.

## Development & Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Educational Disclaimer

All challenges in `fsociety-lab` are strictly **defensive, offline, and sandboxed** for educational purposes only. No offensive exploits, network scanners, or live targets are included.

## License

[MIT](LICENSE)
