"""Season 4 episodes (ep4.0 - ep4.12) — including the capstone IR finale."""

from __future__ import annotations

from fsociety_lab.labs._builders import (
    config_audit_builder,
    csv_telemetry_builder,
    encoded_drop_builder,
    json_policy_builder,
    log_events_builder,
    perm_tree_builder,
)
from fsociety_lab.models import Lab

# Base64 -> ROT13 -> Base32 -> reverse -> hex encoding of ep4.10 flag
_EP4_10_HEX = (
    "3d3d3d324459554b32434d36555a45494d4c514554464650"
    "4844564355544648544b3455473249474c533249455a4d4a"
    "4e33565755475647464b553657334550564b345358344a47"
    "4d4b32435551564a"
)

EP4_0 = Lab(
    id="ep4.0",
    episode="ep4.0_unauthorized-mfa",
    title="MFA Push Fatigue Triage",
    category="IR",
    difficulty="medium",
    points=200,
    summary="Spot a user hit by an MFA push-bombing burst before one approval.",
    briefing=(
        "Attackers bypass passwords by spamming MFA push prompts until an exhausted "
        "employee taps Approve. Review the MFA telemetry to find the targeted user."
    ),
    objective=(
        "Inspect mfa_events.csv and report the user who suffered a push burst "
        "and the count of denied prompts right before approval."
    ),
    flag_format="fsociety{<user>:<denied_count>}",
    flag_hash="14aca6109f78401cbb7371aab5dee3bad54b132eb5e1a0dc17b62e4dbd12ad69",
    hints=(
        "Check `denied_pushes` and `final_status` for each user.",
        "Only one user has a double-digit denied burst ending in `approved`.",
        "Format: fsociety{<user>:<denied_pushes>}.",
    ),
    takeaways=(
        "Replace blind push approvals with phishing-resistant FIDO2/WebAuthn passkeys or number matching.",
        "Rate-limit repeated MFA denials and trigger an immediate SOC alert + password reset.",
    ),
    build_artifacts=csv_telemetry_builder(
        "mfa_events.csv",
        ["user", "denied_pushes", "window_min", "final_status"],
        [
            ["angela", 1, 10, "approved"],
            ["gideon", 0, 10, "approved"],
            ["trenton", 19, 8, "approved"],
            ["lloyd", 2, 10, "denied"],
        ],
        "MFA_ALERT.txt",
        "Report the user experiencing MFA fatigue and their denied push count.\nFlag format: fsociety{<user>:<denied_count>}",
    ),
)

EP4_1 = Lab(
    id="ep4.1",
    episode="ep4.1_payment-cors",
    title="Wildcard CORS Credentials Flaw",
    category="AppSec",
    difficulty="medium",
    points=200,
    summary="Spot a dangerous wildcard origin combined with allow_credentials=true.",
    briefing=(
        "Allowing arbitrary origins (`*`) alongside authenticated browser credentials "
        "exposes sensitive responses cross-origin. Audit the CORS policy JSON."
    ),
    objective=(
        "Inspect cors_policies.json and report the service with allow_origin='*' "
        "and allow_credentials=true."
    ),
    flag_format="fsociety{<service>:<allow_origin>}",
    flag_hash="01737662afc4f3669dd4ae6870fb67d7ae2a06f6ae7464f2b7e9baeed10c469b",
    hints=(
        "Compare `allow_origin` and `allow_credentials` across services.",
        "A public static CDN with `allow_credentials: false` is fine; the API is not.",
        "Format: fsociety{<service>:*}",
    ),
    takeaways=(
        "Use an explicit origin allowlist for credentialed APIs — never reflect arbitrary `Origin` headers or combine `*` with credentials.",
        "Set `SameSite=Lax` or `Strict` on session cookies for defense in depth.",
    ),
    build_artifacts=json_policy_builder(
        "cors_policies.json",
        [
            {"service": "public-cdn", "allow_origin": "*", "allow_credentials": False},
            {"service": "portal-api", "allow_origin": "https://portal.corp.example", "allow_credentials": True},
            {"service": "checkout-api", "allow_origin": "*", "allow_credentials": True},
            {"service": "docs-site", "allow_origin": "https://docs.corp.example", "allow_credentials": False},
        ],
        "CORS_AUDIT.txt",
        "Report the service combining allow_origin='*' with allow_credentials=true.\nFlag format: fsociety{<service>:<allow_origin>}",
    ),
)

EP4_2 = Lab(
    id="ep4.2",
    episode="ep4.2_forbidden-hdr",
    title="Missing HTTP HSTS Header",
    category="AppSec",
    difficulty="medium",
    points=200,
    summary="Spot a payment host missing the Strict-Transport-Security header.",
    briefing=(
        "HTTP security headers harden browsers against downgrade, framing, and XSS "
        "attacks. Audit the header check report across external hosts."
    ),
    objective=(
        "Inspect security_headers.csv and identify the host missing "
        "Strict-Transport-Security."
    ),
    flag_format="fsociety{<host>:Strict-Transport-Security}",
    flag_hash="83a1e4c956ca59b3062cb96b6d0715fe4e5d43ba14abf17ffae4404ef0b7b2a5",
    hints=(
        "Look at the `hsts` column in security_headers.csv.",
        "Only one host shows `missing`.",
        "Format: fsociety{<host>:Strict-Transport-Security}.",
    ),
    takeaways=(
        "Deploy `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `frame-ancestors` consistently.",
        "Test production headers continuously in CI/CD monitoring.",
    ),
    build_artifacts=csv_telemetry_builder(
        "security_headers.csv",
        ["host", "hsts", "csp", "x_content_type"],
        [
            ["www.corp.example", "ok", "ok", "ok"],
            ["sso.corp.example", "ok", "ok", "ok"],
            ["pay.corp.example", "missing", "ok", "ok"],
            ["api.corp.example", "ok", "ok", "ok"],
        ],
        "HEADER_AUDIT.txt",
        "Find the host missing Strict-Transport-Security.\nFlag format: fsociety{<host>:Strict-Transport-Security}",
    ),
)

EP4_3 = Lab(
    id="ep4.3",
    episode="ep4.3_not-found-webhook",
    title="Unsigned Webhook Receiver",
    category="AppSec",
    difficulty="medium",
    points=200,
    summary="Catch a webhook endpoint with HMAC signature verification disabled.",
    briefing=(
        "Webhooks without HMAC signature verification let anyone forge fake billing "
        "or deployment events. Inspect the webhook receiver configuration."
    ),
    objective=(
        "Inspect webhooks.json and report the receiver with verify_hmac set to false."
    ),
    flag_format="fsociety{<receiver>:false}",
    flag_hash="4e6b99e24387b2a4506526e8d7fc743daac467b3c426c8bbeee985eac6ad3d0b",
    hints=(
        "Check `verify_hmac` on each receiver object.",
        "Format: fsociety{<name>:false}.",
    ),
    takeaways=(
        "Always verify webhook HMAC signatures using `hmac.compare_digest` over the raw request body.",
        "Include a timestamp tolerance window to block replay attacks.",
    ),
    build_artifacts=json_policy_builder(
        "webhooks.json",
        {
            "receivers": [
                {"name": "ci-hooks", "verify_hmac": True, "replay_window_sec": 300},
                {"name": "billing-events", "verify_hmac": False, "replay_window_sec": 0},
                {"name": "alert-sink", "verify_hmac": True, "replay_window_sec": 120},
            ]
        },
        "WEBHOOK_AUDIT.txt",
        "Identify the webhook receiver with verify_hmac=false.\nFlag format: fsociety{<name>:false}",
    ),
)

EP4_4 = Lab(
    id="ep4.4",
    episode="ep4.4_auth-req-jwt",
    title="JWT Algorithm Confusion Audit",
    category="Crypto",
    difficulty="hard",
    points=250,
    summary="Spot an API gateway permitting the unsigned JWT alg='none'.",
    briefing=(
        "Accepting `alg: none` allows an attacker to strip a JWT's signature and "
        "forge arbitrary claims. Audit the verifier configs across gateways."
    ),
    objective=(
        "Inspect jwt_verifiers.json and find the gateway allowing algorithm 'none'."
    ),
    flag_format="fsociety{<gateway>:none}",
    flag_hash="d1f43d63f0e99f049ca400d2a34bba19192eb11919b4c6611554d333d36716f6",
    hints=(
        "Inspect the `allowed_algs` array on every gateway.",
        "Modern verifiers pin asymmetric algorithms like `RS256` or `EdDSA` only.",
        "Format: fsociety{<gateway>:none}.",
    ),
    takeaways=(
        "Explicitly pin allowed JWT signing algorithms server-side and reject `none` unconditionally.",
        "Verify `iss`, `aud`, and `exp` claims on every token before authorizing requests.",
    ),
    build_artifacts=json_policy_builder(
        "jwt_verifiers.json",
        {
            "gateways": [
                {"name": "main-gw", "allowed_algs": ["EdDSA"], "require_exp": True},
                {"name": "mobile-gw", "allowed_algs": ["RS256"], "require_exp": True},
                {"name": "partner-gw", "allowed_algs": ["RS256", "none"], "require_exp": True},
                {"name": "internal-gw", "allowed_algs": ["EdDSA"], "require_exp": True},
            ]
        },
        "JWT_AUDIT.txt",
        "Report the gateway allowing alg='none'.\nFlag format: fsociety{<gateway>:none}",
    ),
)

EP4_5 = Lab(
    id="ep4.5",
    episode="ep4.5_method-not-audit",
    title="Off-Hours Mass DELETE Burst",
    category="Forensics",
    difficulty="medium",
    points=200,
    summary="Identify the service account issuing mass DELETE calls off-hours.",
    briefing=(
        "Review the overnight database API audit summary and catch the unexpected "
        "destructive HTTP method burst outside the maintenance window."
    ),
    objective=(
        "Inspect api_audit.csv and report the actor and method responsible for "
        "a huge off-hours destructive burst."
    ),
    flag_format="fsociety{<actor>:<method>}",
    flag_hash="23a7ff5807ed8d6e7b038302c68f2de3c794e499fe346b076c138a68336e1646",
    hints=(
        "Look at `count` and `in_change_window` in api_audit.csv.",
        "Combine `actor` and `method`.",
        "Format: fsociety{<actor>:DELETE}.",
    ),
    takeaways=(
        "Alert on anomalous spikes in destructive operations (`DELETE`, `DROP`, `TRUNCATE`) outside approved change windows.",
        "Use soft-deletes and approval workflows for bulk record purges.",
    ),
    build_artifacts=csv_telemetry_builder(
        "api_audit.csv",
        ["actor", "method", "count", "in_change_window"],
        [
            ["svc_reader", "GET", 1840, "yes"],
            ["svc_writer", "POST", 210, "yes"],
            ["svc_migrator", "DELETE", 942, "no"],
            ["svc_cleanup", "DELETE", 12, "yes"],
        ],
        "AUDIT_BURST.txt",
        "Report the actor and method with an anomalous off-hours destructive burst.\nFlag format: fsociety{<actor>:<method>}",
    ),
)

EP4_6 = Lab(
    id="ep4.6",
    episode="ep4.6_proxy-auth-vpn",
    title="VPN Gateway Weak PSK Drift",
    category="Networking",
    difficulty="medium",
    points=200,
    summary="Catch an active weak pre-shared key directive in a VPN config.",
    briefing=(
        "Strong certificate-based mutual auth protects remote VPN gateways. Audit "
        "vpn_gateway.conf (ignoring '#' comments) for the weakened setting."
    ),
    objective=(
        "Inspect vpn_gateway.conf and report the active directive allowing weak PSKs."
    ),
    flag_format="fsociety{<directive>:<value>}",
    flag_hash="8f95d1d7fc647f66b745140d6d2176d82dc557eecf4f67a99ce6acd66ef73ab9",
    hints=(
        "Strip `#` comments first.",
        "Find the active line with `yes` enabling weak PSK fallback.",
        "Format: fsociety{<directive>:yes}.",
    ),
    takeaways=(
        "Prefer modern key exchange (WireGuard or IKEv2 with certificates) over static weak pre-shared keys.",
        "Require MFA on every remote VPN tunnel.",
    ),
    build_artifacts=config_audit_builder(
        "vpn_gateway.conf",
        "# VPN Gateway policy\n"
        "auth_mode = certificate_mfa\n"
        "enforce_pfs = yes\n"
        "#allow_weak_psk = yes\n"
        "allow_weak_psk = yes\n"
        "idle_timeout_sec = 900\n",
        "VPN_AUDIT.txt",
        "Report the active directive enabling weak PSK fallback.\nFlag format: fsociety{<directive>:<value>}",
    ),
)

EP4_7 = Lab(
    id="ep4.7",
    episode="ep4.7_timeout-ddos",
    title="Edge Rate-Limit Gap Audit",
    category="Networking",
    difficulty="hard",
    points=250,
    summary="Spot the regional edge node deployed with rate limiting disabled.",
    briefing=(
        "A single unthrottled edge node lets attackers bypass traffic shaping and "
        "exhaust backend pools. Audit the edge rate-limit inventory."
    ),
    objective=(
        "Inspect edge_limits.csv and find the node with max_rps set to 0 (disabled)."
    ),
    flag_format="fsociety{<node>:<max_rps>}",
    flag_hash="2c6922a5bbdccb6da0123da913a3ab24e55ba09303c6fa40004a9b2fa6c8dda5",
    hints=(
        "Scan the `max_rps` column in edge_limits.csv.",
        "Format: fsociety{<node>:0}.",
    ),
    takeaways=(
        "Enforce rate-limit defaults via infrastructure-as-code so regional nodes cannot drift to `0` (unlimited).",
        "Pair per-IP throttles with global circuit breakers.",
    ),
    build_artifacts=csv_telemetry_builder(
        "edge_limits.csv",
        ["node", "region", "max_rps", "burst"],
        [
            ["edge-us-01", "us-east", 500, 100],
            ["edge-us-02", "us-west", 500, 100],
            ["edge-eu-01", "eu-central", 500, 100],
            ["edge-eu-03", "eu-west", 0, 0],
        ],
        "EDGE_AUDIT.txt",
        "Identify the edge node with rate limiting disabled (max_rps=0).\nFlag format: fsociety{<node>:<max_rps>}",
    ),
)

EP4_8 = Lab(
    id="ep4.8",
    episode="ep4.8_conflict-ntp",
    title="Clock Skew Forensic Correlation",
    category="IR",
    difficulty="medium",
    points=200,
    summary="Detect severe NTP clock drift breaking cross-host log timelines.",
    briefing=(
        "Accurate UTC timestamps are essential for incident reconstruction. "
        "One database replica drifted nearly an hour behind NTP — locate it."
    ),
    objective=(
        "Inspect ntp_status.csv and report the host with massive clock skew "
        "and its exact offset_sec value."
    ),
    flag_format="fsociety{<host>:<offset_sec>}",
    flag_hash="4548715f251ac200f746d75fb823d5ac375a0a1c6d2ea5cf58f3ebc970845f1e",
    hints=(
        "Compare `offset_sec` across all hosts in ntp_status.csv.",
        "Normal hosts drift under 1 second; find the outlier.",
        "Format: fsociety{<host>:<offset_sec>}.",
    ),
    takeaways=(
        "Sync all servers to redundant authenticated NTP sources in UTC to keep forensic timelines trustworthy.",
        "Monitor clock offset in observability dashboards — skew also breaks TLS and Kerberos auth.",
    ),
    build_artifacts=csv_telemetry_builder(
        "ntp_status.csv",
        ["host", "stratum", "offset_sec"],
        [
            ["web-01", 2, 0.01],
            ["api-01", 2, 0.02],
            ["db-primary", 2, 0.01],
            ["db-replica-02", 16, 3420],
        ],
        "NTP_ALERT.txt",
        "Report the drifted host and its offset_sec value.\nFlag format: fsociety{<host>:<offset_sec>}",
    ),
)

EP4_9 = Lab(
    id="ep4.9",
    episode="ep4.9_gone-decomm",
    title="Orphaned Public IP Inventory",
    category="Cloud",
    difficulty="medium",
    points=200,
    summary="Locate a forgotten public IP address no longer attached to a live host.",
    briefing=(
        "Orphaned public IPs and leftover DNS pointers invite impersonation and "
        "unexpected billing. Audit the exported IP asset list."
    ),
    objective=(
        "Inspect public_ips.csv and report the IP marked with state='orphaned'."
    ),
    flag_format="fsociety{<ip>:orphaned}",
    flag_hash="21624dc7a1d43ad361ac4f27579aef0354e0d7dfcde924e5d3ee5f9d4d6e2eea",
    hints=(
        "Filter public_ips.csv for `orphaned`.",
        "Format: fsociety{<ip>:orphaned}.",
    ),
    takeaways=(
        "Release unused public IPs during teardown and manage allocations via Terraform/IaC.",
        "Maintain automated attack-surface inventory checks on every external address.",
    ),
    build_artifacts=csv_telemetry_builder(
        "public_ips.csv",
        ["ip", "service", "state"],
        [
            ["192.0.2.100", "edge-lb", "attached"],
            ["198.51.100.120", "vpn-gw", "attached"],
            ["203.0.113.204", "old-staging", "orphaned"],
            ["192.0.2.115", "nat-egress", "attached"],
        ],
        "ASSET_AUDIT.txt",
        "Report the public IP in state='orphaned'.\nFlag format: fsociety{<ip>:orphaned}",
    ),
)

EP4_10 = Lab(
    id="ep4.10",
    episode="ep4.10_payload-b64x",
    title="Five-Layer Encoding Chain",
    category="Crypto",
    difficulty="hard",
    points=250,
    summary="Peel back hex -> reverse -> Base32 -> ROT13 -> Base64.",
    briefing=(
        "A final dead-drop payload chains five classic encoding transforms together. "
        "Reverse them cleanly in Python to prove why obscurity never equals encryption."
    ),
    objective=(
        "Reverse drop_chain.txt in exact opposite order:\n"
        "  hex -> reverse -> Base32 -> ROT13 -> Base64"
    ),
    flag_format="fsociety{...}",
    flag_hash="3eef3c8e17cdc5abcd2d76ca3495fe6551d4cb290ec740a91cfe7d4f86a134b4",
    hints=(
        "Start with `bytes.fromhex(payload).decode('ascii')[::-1]`.",
        "Next call `base64.b32decode(...).decode('ascii')` and `codecs.decode(..., 'rot_13')`.",
        "Finish with `base64.b64decode(...).decode('utf-8')`.",
    ),
    takeaways=(
        "Five stacked encodings are just as reversible as one — confidentiality requires real keys and modern AEAD ciphers.",
        "Automate repetitive decoding steps cleanly with Python scripts instead of manual copy-paste.",
    ),
    build_artifacts=encoded_drop_builder(
        "drop_chain.txt",
        "base64 -> rot13 -> base32 -> reverse -> hex",
        _EP4_10_HEX,
        "Reverse order: hex -> [::-1] -> base32 -> rot13 -> base64.\n"
        "Flag format: fsociety{...}",
    ),
)

EP4_11 = Lab(
    id="ep4.11",
    episode="ep4.11_exit-perms",
    title="World-Readable Key Exposure",
    category="Linux",
    difficulty="hard",
    points=250,
    summary="Audit a key directory for a private key placeholder set to 0644.",
    briefing=(
        "OpenSSH refuses private keys readable by group/others — and for good reason. "
        "Audit the staged key directory and flag the over-exposed key file."
    ),
    objective=(
        "Inspect keys_mock/ and report the private `.key` file readable by others "
        "along with its 4-digit octal mode."
    ),
    flag_format="fsociety{<filename>:<octal_mode>}",
    flag_hash="9f833e87d0808531c59c3e624f29c503c8d46dc533dea0cb8edf958b356646a7",
    hints=(
        "Run `ls -la keys_mock/` or `stat -c '%a %n' keys_mock/*`.",
        "Private keys must be `0600` (or `0400`); public `.pub` files are fine at `0644`.",
        "Format: fsociety{<key_file>:0644}.",
    ),
    takeaways=(
        "Enforce `0600` on private keys and credentials — never leave them group- or world-readable.",
        "Public keys (`.pub`) and certificates are meant to be shared; private keys never are.",
    ),
    build_artifacts=perm_tree_builder(
        "keys_mock",
        [
            ("deploy_rsa.pub", "ssh-ed25519 AAAA_PLACEHOLDER_PUBLIC_KEY\n", 0o644),
            ("backup_ed25519.key", "# PLACEHOLDER ONLY\n", 0o600),
            ("deploy_rsa.key", "# PLACEHOLDER ONLY — DO NOT COMMIT REAL KEYS\n", 0o644),
            ("known_hosts", "bastion.corp.example ssh-ed25519 AAAA_HOST\n", 0o644),
        ],
        "KEY_AUDIT.txt",
        "Inspect keys_mock/ and report the private `.key` file with overly permissive mode.\n"
        "Flag format: fsociety{<filename>:<octal_mode>}",
    ),
)

EP4_12 = Lab(
    id="ep4.12",
    episode="ep4.12_hello-elliot",
    title="Capstone: Cross-Event Correlation",
    category="IR",
    difficulty="hard",
    points=300,
    summary="Finale: correlate operator, ticket ID, and host across incident logs.",
    briefing=(
        "Everything comes together. In the final incident timeline, dozens of routine "
        "maintenance entries mask one critical escalation record. Correlate the user, "
        "ticket ID, and target host to close out Season 4."
    ),
    objective=(
        "Inspect events.log and locate the single `severity=critical` event. "
        "Extract `user`, `ticket`, and `host`."
    ),
    flag_format="fsociety{<user>:<ticket>:<host>}",
    flag_hash="8594dbdef478a74375ccc2ab1e17154e2f66041d673f078ea6b21e35ee7b208d",
    hints=(
        "Filter events.log for `severity=critical`.",
        "Read `user=`, `ticket=`, and `host=` in order.",
        "Goodbye, friend. Format: fsociety{<user>:<ticket>:<host>}.",
    ),
    takeaways=(
        "Real incident response means correlating multiple structured fields across timelines — never relying on one log line alone.",
        "Structured logging (`key=value` or JSON) makes high-pressure triage dramatically faster and less error-prone.",
        "You cleared all 4 seasons of fsociety-lab. Keep building, defending, and staying curious.",
    ),
    build_artifacts=log_events_builder(
        "events.log",
        [
            "severity=info user=gideon ticket=INC-4001 host=web-01 msg=deploy_ok",
            "severity=info user=angela ticket=INC-4002 host=api-02 msg=config_reload",
            "severity=warn user=lloyd ticket=INC-4003 host=db-01 msg=latency_spike",
            "severity=info user=trenton ticket=INC-4004 host=proxy-01 msg=cert_renew",
            "severity=info user=darlene ticket=INC-4008 host=bastion-02 msg=audit_ok",
        ],
        [
            "severity=critical user=elliot ticket=INC-4012 host=bastion-07 msg=root_session_closed_timeline_sealed",
        ],
        seed=4012,
        ticket_name="FINALE_BRIEF.txt",
        ticket_text="Locate the severity=critical event in events.log.\nFlag format: fsociety{<user>:<ticket>:<host>}",
    ),
)

SEASON_4: list[Lab] = [
    EP4_0,
    EP4_1,
    EP4_2,
    EP4_3,
    EP4_4,
    EP4_5,
    EP4_6,
    EP4_7,
    EP4_8,
    EP4_9,
    EP4_10,
    EP4_11,
    EP4_12,
]
