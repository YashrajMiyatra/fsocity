"""Season 2 remaining episodes (ep2.4 - ep2.11)."""

from __future__ import annotations

from fsociety_lab.labs._builders import (
    config_audit_builder,
    csv_telemetry_builder,
    encoded_drop_builder,
    json_policy_builder,
)
from fsociety_lab.models import Lab

# Base32 -> reverse -> hex encoding of ep2.11 flag
_EP2_11_HEX = (
    "355434474455424f4a335936463242474f3358475859344c"
    "594c5a5157505a4f46543436465a4d47433336534832564d"
    "4a335936575a5a4d"
)

EP2_4 = Lab(
    id="ep2.4",
    episode="eps2.4_m4ster-sl4ve-iam",
    title="Over-Privileged IAM Role Audit",
    category="Cloud",
    difficulty="medium",
    points=175,
    summary="Spot a wildcard iam:* privilege grant on a CI/CD role.",
    briefing=(
        "Least-privilege IAM policies prevent a compromised build runner from "
        "becoming full cloud admin. Review the exported IAM policies and flag the "
        "role with wildcard IAM permissions."
    ),
    objective=(
        "Inspect iam_roles.json and report the role holding action 'iam:*'."
    ),
    flag_format="fsociety{<role_name>:<action>}",
    flag_hash="e65576c42d75e89adc58ed52fd575c368904bca55bc80e1aabd44cb83d176701",
    hints=(
        "Check the `actions` list for every role in iam_roles.json.",
        "Wildcard `iam:*` allows creating admin keys and escalating privileges.",
        "Format: fsociety{<role>:<action>}.",
    ),
    takeaways=(
        "Never grant `iam:*` or `*:*` to CI/CD runners — scope permissions strictly to deployment targets.",
        "Periodically prune unused permissions using access-analyzer reports.",
    ),
    build_artifacts=json_policy_builder(
        "iam_roles.json",
        {
            "account": "staging-cloud",
            "roles": [
                {"name": "readonly-auditor", "actions": ["logs:Read", "metrics:Read"]},
                {"name": "static-publisher", "actions": ["storage:PutObject", "cdn:Invalidate"]},
                {"name": "ci-deployer-role", "actions": ["deploy:Release", "iam:*"]},
                {"name": "backup-reader", "actions": ["backup:List", "backup:Get"]},
            ],
        },
        "IAM_REVIEW.txt",
        "Identify the IAM role granted the wildcard `iam:*` action.\n"
        "Flag format: fsociety{<role_name>:<action>}",
    ),
)

EP2_5 = Lab(
    id="ep2.5",
    episode="eps2.5_h4ndshake-tls",
    title="Legacy TLS Protocol Downgrade",
    category="Crypto",
    difficulty="medium",
    points=175,
    summary="Catch deprecated TLSv1.0 enabled in a reverse proxy config.",
    briefing=(
        "TLSv1.0 and TLSv1.1 are officially deprecated due to known cryptographic "
        "weaknesses. Audit the active nginx TLS settings (ignore comments)."
    ),
    objective=(
        "Inspect tls_proxy.conf and report the active directive and the deprecated "
        "protocol version still allowed."
    ),
    flag_format="fsociety{<directive>:<protocol>}",
    flag_hash="21672d5ca22a6ac95e70dde6ea894075d49df130c976ead132c2c7f8f9ce2c0c",
    hints=(
        "Filter out lines starting with `#` in tls_proxy.conf.",
        "Only `TLSv1.2` and `TLSv1.3` should appear on `ssl_protocols`.",
        "Format: fsociety{ssl_protocols:<deprecated_version>}.",
    ),
    takeaways=(
        "Disable SSLv3, TLSv1.0, and TLSv1.1 across all edge proxies — enforce TLS 1.2 and TLS 1.3 only.",
        "Enable HSTS so browsers refuse insecure HTTP downgrades.",
    ),
    build_artifacts=config_audit_builder(
        "tls_proxy.conf",
        "# Reverse proxy TLS policy\n"
        "ssl_prefer_server_ciphers on;\n"
        "#ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_protocols TLSv1.0 TLSv1.2 TLSv1.3;\n"
        "ssl_session_tickets off;\n"
        "add_header Strict-Transport-Security 'max-age=63072000' always;\n",
        "TLS_TICKET.txt",
        "Report the active directive and the deprecated TLS version enabled.\n"
        "Flag format: fsociety{<directive>:<version>}",
    ),
)

EP2_6 = Lab(
    id="ep2.6",
    episode="eps2.6_succ3ss0r-cron",
    title="Unsafe Cron PATH Execution",
    category="Linux",
    difficulty="medium",
    points=175,
    summary="Audit a root crontab for a script invoked via relative path.",
    briefing=(
        "Cron jobs executing scripts without absolute paths (or relying on writable "
        "PATH entries) let attackers hijack execution order. Review crontab.sample."
    ),
    objective=(
        "Find the script invoked via a relative path (missing leading '/') in crontab.sample."
    ),
    flag_format="fsociety{<script_name>:relative_path}",
    flag_hash="4273ce35e08a27faff61156aed7facce24ed3679c8ac1bd16744435c6b06cbf5",
    hints=(
        "Ignore comment lines beginning with `#`.",
        "Compare the script path on each scheduled line — one omits `/usr/local/bin/`.",
        "Format: fsociety{<script>:relative_path}.",
    ),
    takeaways=(
        "Always use full absolute paths in cron jobs and lock `PATH` to root-owned directories (`/usr/bin:/bin`).",
        "Keep cron-invoked scripts owned by `root` with mode `0750` or `0755`.",
    ),
    build_artifacts=config_audit_builder(
        "crontab.sample",
        "# Root maintenance schedule\n"
        "PATH=/tmp:/usr/local/bin:/usr/bin:/bin\n"
        "0 2 * * * /usr/local/bin/rotate_logs.sh\n"
        "15 3 * * * /usr/local/bin/check_disk.sh\n"
        "30 4 * * * cleanup_logs.sh\n"
        "0 5 * * * /usr/local/bin/verify_backup.sh\n",
        "CRON_AUDIT.txt",
        "Report the script invoked without an absolute path.\n"
        "Flag format: fsociety{<script_name>:relative_path}",
    ),
)

EP2_7 = Lab(
    id="ep2.7",
    episode="eps2.7_init5-systemd",
    title="Over-Privileged Systemd Service",
    category="Linux",
    difficulty="medium",
    points=175,
    summary="Spot a web report worker unnecessarily configured as User=root.",
    briefing=(
        "Running application workers as `root` expands the blast radius of any bug. "
        "Inspect the systemd unit summary and flag the service running as `root`."
    ),
    objective=(
        "Review systemd_units.csv and report the unit file configured with User=root."
    ),
    flag_format="fsociety{<unit_name>:<user>}",
    flag_hash="3a7f3f60fe7142c2a34926192a6e1c928f2f2a9b73e42e0e2c5412d7d27f5ff9",
    hints=(
        "Inspect the `user` column in systemd_units.csv.",
        "Report the full `.service` filename and the user value.",
        "Format: fsociety{<unit>:root}.",
    ),
    takeaways=(
        "Use dedicated unprivileged service accounts (or `DynamicUser=yes`) for systemd daemons.",
        "Pair least-privilege users with `NoNewPrivileges=true` and `ProtectSystem=strict`.",
    ),
    build_artifacts=csv_telemetry_builder(
        "systemd_units.csv",
        ["unit", "user", "no_new_privs", "protect_system"],
        [
            ["api-gateway.service", "svc_api", "true", "strict"],
            ["metrics-pull.service", "svc_metrics", "true", "strict"],
            ["report-worker.service", "root", "false", "no"],
            ["cache-warmer.service", "svc_cache", "true", "full"],
        ],
        "UNIT_AUDIT.txt",
        "Identify the systemd unit running as root.\n"
        "Flag format: fsociety{<unit>:<user>}",
    ),
)

EP2_8 = Lab(
    id="ep2.8",
    episode="eps2.8_h1dden-pr0cess",
    title="Suspicious /tmp Binary Execution",
    category="IR",
    difficulty="hard",
    points=225,
    summary="Hunt a hidden process executing from /tmp/ in process telemetry.",
    briefing=(
        "Legitimate production daemons run from `/usr/bin`, `/opt`, or container images "
        "— rarely from hidden dotfiles inside `/tmp/`. Triage the process snapshot."
    ),
    objective=(
        "Inspect processes.csv and report the PID and binary path executing from /tmp/."
    ),
    flag_format="fsociety{<pid>:<exe_path>}",
    flag_hash="6c6d53c0299ee7ba764accd9eef6703c5331d2007f178bf2e301439bb5f53c66",
    hints=(
        "Filter processes.csv for `/tmp/`.",
        "Combine the `pid` and `exe_path` columns.",
        "Format: fsociety{<pid>:/tmp/...}.",
    ),
    takeaways=(
        "Mounting `/tmp` and `/var/tmp` with `noexec` blocks direct execution of dropped binaries.",
        "Alert in EDR whenever a process launches from world-writable temp directories.",
    ),
    build_artifacts=csv_telemetry_builder(
        "processes.csv",
        ["pid", "user", "exe_path", "outbound_port"],
        [
            [1012, "root", "/usr/sbin/sshd", 0],
            [1440, "www-data", "/usr/sbin/nginx", 0],
            [2091, "postgres", "/usr/lib/postgresql/16/bin/postgres", 0],
            [4481, "svc_app", "/tmp/.kworker_sync", 4444],
            [4610, "svc_app", "/usr/bin/python3", 443],
        ],
        "IR_SNAPSHOT.txt",
        "Identify the PID and executable path running from /tmp/.\n"
        "Flag format: fsociety{<pid>:<exe_path>}",
    ),
)

EP2_9 = Lab(
    id="ep2.9",
    episode="eps2.9_pyth0n-p1ckle",
    title="Unsafe Deserialization Config",
    category="AppSec",
    difficulty="hard",
    points=225,
    summary="Catch a worker queue configured to deserialize untrusted payloads with pickle.",
    briefing=(
        "Python's `pickle` executes arbitrary code when loading untrusted data. "
        "Audit the worker serializer settings and flag the unsafe queue."
    ),
    objective=(
        "Inspect workers.json and report the queue configured with serializer='pickle'."
    ),
    flag_format="fsociety{<queue_name>:<serializer>}",
    flag_hash="a80027fb362c1d1e063c780e353455fbb8165c9ec5e23f43c47ebd59c472644d",
    hints=(
        "Check the `serializer` value for every queue in workers.json.",
        "`json` and `msgpack` are data-only formats; `pickle` is unsafe for untrusted input.",
        "Format: fsociety{<queue>:pickle}.",
    ),
    takeaways=(
        "Never pass untrusted bytes to `pickle.loads`, `yaml.load`, or `eval` — use safe formats like JSON.",
        "If signed internal serialization is unavoidable, enforce strict cryptographic MAC verification before parsing.",
    ),
    build_artifacts=json_policy_builder(
        "workers.json",
        {
            "queues": [
                {"name": "email_outbox", "serializer": "json", "max_retries": 3},
                {"name": "audit_ingest", "serializer": "msgpack", "max_retries": 5},
                {"name": "invoice_queue", "serializer": "pickle", "max_retries": 3},
                {"name": "search_index", "serializer": "json", "max_retries": 4},
            ]
        },
        "APPSEC_NOTE.txt",
        "Report the worker queue using an unsafe serializer.\n"
        "Flag format: fsociety{<queue_name>:<serializer>}",
    ),
)

EP2_10 = Lab(
    id="ep2.10",
    episode="eps2.10_b34c0n-flow",
    title="NetFlow Periodic Beacon Hunt",
    category="Networking",
    difficulty="hard",
    points=225,
    summary="Spot regular C2-style callback intervals in NetFlow telemetry.",
    briefing=(
        "Normal user traffic fluctuates randomly, whereas automated beacons check in "
        "on a nearly identical timer and byte size. Find the beaconing pair."
    ),
    objective=(
        "Analyze netflow.csv and report the internal src_ip and external dst_ip "
        "exhibiting steady 60-second callbacks."
    ),
    flag_format="fsociety{<src_ip>:<dst_ip>}",
    flag_hash="d507e0cbe3da494f578cdf712f50a42bdd22d380cce97a54391a003b55bc140e",
    hints=(
        "Look at `interval_sec` and `jitter_sec` in netflow.csv.",
        "A host checking in every 60s with 0s jitter is a textbook beacon.",
        "Format: fsociety{<src_ip>:<dst_ip>}.",
    ),
    takeaways=(
        "Low interval variance (near-zero jitter) and identical payload sizes are strong indicators of automated beaconing.",
        "Combine NetFlow aggregation with DNS logs to isolate compromised internal hosts.",
    ),
    build_artifacts=csv_telemetry_builder(
        "netflow.csv",
        ["src_ip", "dst_ip", "flows", "avg_bytes", "interval_sec", "jitter_sec"],
        [
            ["10.20.4.11", "192.0.2.50", 18, 1420, 42, 27],
            ["10.20.4.12", "198.51.100.14", 31, 880, 19, 14],
            ["10.20.4.19", "203.0.113.99", 120, 256, 60, 0],
            ["10.20.4.25", "192.0.2.80", 9, 2310, 95, 51],
        ],
        "NETFLOW_TASK.txt",
        "Identify the internal src_ip and external dst_ip with steady 60s callbacks.\n"
        "Flag format: fsociety{<src_ip>:<dst_ip>}",
    ),
)

EP2_11 = Lab(
    id="ep2.11",
    episode="eps2.11_d3c0d3-hex",
    title="Base32 Reverse-Hex Dead Drop",
    category="Crypto",
    difficulty="medium",
    points=175,
    summary="Peel back a hex -> reverse -> Base32 obfuscation chain.",
    briefing=(
        "Another obfuscated dead drop surfaced with a different encoding stack. "
        "Reverse each step carefully to recover the plaintext message."
    ),
    objective=(
        "Reverse the pipeline in drop_b32.txt in exact opposite order:\n"
        "  hex -> reverse string -> Base32 decode"
    ),
    flag_format="fsociety{...}",
    flag_hash="07c4de3691c3484ba4b50c52cf9372391c0ac8173595e2542510032a9f6b11f0",
    hints=(
        "Convert hex to ASCII first: `bytes.fromhex(payload).decode('ascii')`.",
        "Reverse the resulting string with `[::-1]`.",
        "Decode with `base64.b32decode(...).decode('utf-8')`.",
    ),
    takeaways=(
        "Base32, hex, and string reversal only change representation — they offer zero cryptographic confidentiality.",
        "Recognizing common alphabets (hex `0-9a-f`, Base32 `A-Z2-7=`, Base64 `A-Za-z0-9+/=`) speeds up triage.",
    ),
    build_artifacts=encoded_drop_builder(
        "drop_b32.txt",
        "base32 -> reverse -> hex",
        _EP2_11_HEX,
        "Reverse the pipeline: bytes.fromhex -> [::-1] -> base64.b32decode.\n"
        "Flag format: fsociety{...}",
    ),
)

SEASON_2_EXTRA: list[Lab] = [
    EP2_4,
    EP2_5,
    EP2_6,
    EP2_7,
    EP2_8,
    EP2_9,
    EP2_10,
    EP2_11,
]
