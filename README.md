# fsociety-lab

> *"hello, friend."*

An interactive, *Mr. Robot*-inspired **defensive Linux & cybersecurity learning lab CLI** built in pure Python (zero external runtime dependencies).

Practice real-world fundamentals — log forensics, layered obfuscation triage, POSIX file permissions, CIDR firewall auditing, HTTP backup leak triage, OpenSSH hardening, DNS tunneling detection, and cryptographic hygiene — inside a themed terminal shell with tab-completion, atomic progress persistence, and constant-time flag verification.

![CI](https://github.com/YashrajMiyatra/fsocity/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-00ff5f?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-00ff5f?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

---

## Screenshots

### Interactive Shell — Season 1 & 2 (`list` & `status`)
![fsociety-lab interactive shell](assets/screenshot-shell.png)

### Lab Preview (`info`), Category Filters & Hints
![fsociety-lab info and filters](assets/screenshot-lab.png)

---

## Episodes

### Season 1
| ID | Episode | Category | Difficulty | Points | What You Learn |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `ep1.0` | `eps1.0_log-forensics` | Forensics | easy | 100 | Aggregate SSH `auth.log` bursts and spot compromised accounts |
| `ep1.1` | `eps1.1_layered-cipher` | Crypto | easy | 125 | Peel back hex → XOR → ROT13 → Base64 obfuscation |
| `ep1.2` | `eps1.2_posix-perms` | Linux | medium | 175 | Audit `rwx` / octal permissions to catch world-writable cron scripts |
| `ep1.3` | `eps1.3_firewall-triage` | Networking | medium | 200 | Audit CIDR ingress rules to catch exposed private data tiers |

### Season 2
| ID | Episode | Category | Difficulty | Points | What You Learn |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `ep2.0` | `eps2.0_http-log-triage` | Forensics | medium | 200 | Filter nginx `access.log` to catch an exposed backup download |
| `ep2.1` | `eps2.1_ssh-hardening` | Linux | medium | 200 | Strip `#` comments to find active `sshd_config` drift |
| `ep2.2` | `eps2.2_dns-anomaly` | Networking | hard | 225 | Spot high-entropy TXT subdomain beaconing in DNS telemetry |
| `ep2.3` | `eps2.3_secret-hygiene` | Crypto | hard | 225 | Catch insecure unsalted password hashing in auth policy reviews |

**Rank progression (1,450 pts total):** `lurker` (0) → `script-kiddie` (100) → `analyst` (300) → `operator` (600) → `mr-robot` (1000) → `fsociety` (1450)

---

## Quick Start

Requires **Python 3.10+**. No third-party packages needed.

```bash
git clone https://github.com/YashrajMiyatra/fsocity.git
cd fsocity

# Run directly from source (interactive REPL with tab-completion)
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

Works both inside the `fsociety>` shell (with `readline` tab-completion for commands and lab IDs) and as direct CLI subcommands:

| Command | Description |
| :--- | :--- |
| `list [category]` | List all labs (CLI flags: `--category`, `--difficulty`, `--status`) |
| `info <id>` *(alias: `show`)* | Preview a lab's briefing, objective & stats without staging files |
| `start <id>` | Stage sandboxed lab artifacts under `~/.fsociety_lab/workspace/<id>/` |
| `hint <id>` | Reveal the next progressive hint (`-25 pts` if unsolved) |
| `submit <id> <flag>` | Verify a flag (`fsociety{...}`) and record your score |
| `status` | Show rank, score, and progress bar |
| `export [-o file.json]` | Export your progress report as JSON |
| `clear` / `version` | Clear terminal or display version *(REPL)* |
| `reset --yes` | Wipe saved progress and staged lab files |

Useful flags & environment variables:
- `--no-color` or `NO_COLOR=1` — disable ANSI escape sequences
- `--no-anim` — skip the boot typing animation
- `FSOCIETY_LAB_HOME=/path` — override the state & workspace directory

---

## Engineering Highlights

This project was built to teach **both security concepts and clean Python engineering**:

- **Zero external dependencies** — pure standard library (`argparse`, `csv`, `dataclasses`, `hashlib`, `hmac`, `json`, `os`, `readline`, `shlex`, `stat`, `textwrap`, `unittest`).
- **Atomic JSON persistence** — writes to a temp file, calls `os.fsync()`, and swaps via `os.replace()` so progress never corrupts on interruption.
- **Constant-time flag checks** — domain-separated SHA-256 digests compared via `hmac.compare_digest()` instead of storing plaintext flags or using `==`.
- **Clean `src/` package layout** — modular `models`, `storage`, `engine`, `ui`, `shell`, `cli`, and `labs/` registry.
- **Good CLI citizenship** — respects `NO_COLOR`, auto-disables color when stdout isn't a TTY, pads table columns before adding ANSI codes, supports tab-completion, and returns proper exit codes.
- **Reproducible, safe labs** — uses RFC 5737 test IP blocks and RFC 2606 `.example` domains, staging all artifacts in an isolated user directory.

### Project Structure

```text
fsocity/
├── .github/workflows/ci.yml   # GitHub Actions (Python 3.10–3.13)
├── assets/                    # Terminal screenshots for README
├── src/fsociety_lab/
│   ├── cli.py                 # argparse entry point & subcommands
│   ├── engine.py              # Flag hashing, scoring, filters, export & rank logic
│   ├── models.py              # Immutable Lab & mutable UserState dataclasses
│   ├── shell.py               # Interactive REPL shell, tab-completion & formatters
│   ├── storage.py             # Atomic JSON state & workspace management
│   ├── ui.py                  # Pure-stdlib ANSI theme & TTY detection
│   └── labs/                  # Modular challenge episodes (ep1.0 – ep2.3)
├── tests/
│   └── test_fsociety_lab.py   # Engine, persistence, CLI & solvability tests (17 tests)
├── LICENSE                    # MIT License
└── pyproject.toml             # PEP 621 package metadata
```

---

## Development & Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Educational Disclaimer

All challenges in `fsociety-lab` are strictly **defensive, offline, and sandboxed** for educational purposes only. No offensive exploits, network scanners, or live targets are included.

## License

[MIT](LICENSE)
