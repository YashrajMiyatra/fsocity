"""Season 3 episodes (ep3.0 - ep3.9)."""

from __future__ import annotations

from fsociety_lab.labs._builders import (
    config_audit_builder,
    csv_telemetry_builder,
    email_header_builder,
    json_policy_builder,
    log_events_builder,
)
from fsociety_lab.models import Lab

EP3_0 = Lab(
    id="ep3.0",
    episode="eps3.0_p0wer-saver-ups",
    title="UPS Firmware Audit Log",
    category="IR",
    difficulty="medium",
    points=175,
    summary="Spot an unauthorized firmware override in facility UPS logs.",
    briefing=(
        "Uninterruptible power supplies are critical infrastructure too. Review the "
        "facility UPS audit log and catch the unauthorized firmware override event."
    ),
    objective=(
        "Inspect ups_audit.log and report the actor and action type of the "
        "unauthorized event."
    ),
    flag_format="fsociety{<actor>:<action>}",
    flag_hash="8389d2d0c0559dfbf98f095b570d2694cd5d7f7be4bc47a5633bd24da2742780",
    hints=(
        "Filter ups_audit.log for `unauthorized` or `override`.",
        "Extract `actor=` and `action=` values.",
        "Format: fsociety{<actor>:<action>}.",
    ),
    takeaways=(
        "Isolate OT/facility controllers (UPS, BMC, IPMI) on a dedicated management VLAN.",
        "Require signed firmware and alert immediately on unauthorized controller actions.",
    ),
    build_artifacts=log_events_builder(
        "ups_audit.log",
        [
            "ups-01 actor=monitor action=status_poll result=ok",
            "ups-01 actor=monitor action=battery_check result=ok",
            "ups-02 actor=monitor action=temp_read result=ok",
            "ups-01 actor=scheduler action=self_test result=ok",
            "ups-02 actor=monitor action=load_check result=ok",
        ],
        [
            "ups-01 actor=svc_ups action=fw_override result=unauthorized_change_blocked",
        ],
        seed=3001,
        ticket_name="FACILITY_ALERT.txt",
        ticket_text="Find the unauthorized actor and action in ups_audit.log.\nFlag format: fsociety{<actor>:<action>}",
    ),
)

EP3_1 = Lab(
    id="ep3.1",
    episode="eps3.1_und0-git",
    title="Git Secret Scan Triage",
    category="AppSec",
    difficulty="easy",
    points=150,
    summary="Review a secret-scanner report to locate a committed key placeholder.",
    briefing=(
        "A pre-merge secret scanner flagged a dummy key marker left behind in a "
        "repository commit. Identify the file path and variable name."
    ),
    objective=(
        "Inspect secret_scan.csv and report the file and variable name with severity='HIGH'."
    ),
    flag_format="fsociety{<file_path>:<var_name>}",
    flag_hash="950cc9c56625d76ab18123b3ba0be2b6d12cb02d6d15368e106f32685def5832",
    hints=(
        "Filter secret_scan.csv for `HIGH`.",
        "Combine the `file` and `symbol` columns.",
        "Format: fsociety{<file>:<symbol>}.",
    ),
    takeaways=(
        "Deleting a secret in a later commit does not remove it from Git history — rotate exposed keys immediately.",
        "Enable pre-commit hooks and repository secret scanning to block accidental commits.",
    ),
    build_artifacts=csv_telemetry_builder(
        "secret_scan.csv",
        ["file", "symbol", "severity", "note"],
        [
            ["README.md", "EXAMPLE_URL", "INFO", "documentation link"],
            ["tests/fixtures.py", "TEST_USER", "LOW", "unit test label"],
            ["config/payments.py", "DUMMY_API_KEY", "HIGH", "placeholder token pattern"],
            ["docs/guide.md", "SAMPLE_PORT", "INFO", "config example"],
        ],
        "SCAN_REPORT.txt",
        "Report the file and symbol flagged HIGH in secret_scan.csv.\nFlag format: fsociety{<file>:<symbol>}",
    ),
)

EP3_2 = Lab(
    id="ep3.2",
    episode="eps3.2_legacy-s3",
    title="Public Storage Bucket Exposure",
    category="Cloud",
    difficulty="medium",
    points=175,
    summary="Audit object storage ACLs to catch a public-read invoice bucket.",
    briefing=(
        "Public object storage buckets remain one of the most common cloud data "
        "leaks. Review the bucket inventory and flag the exposed archive bucket."
    ),
    objective=(
        "Inspect buckets.json and find the bucket containing sensitive data with acl='public-read'."
    ),
    flag_format="fsociety{<bucket_name>:<acl>}",
    flag_hash="ce865ee762ce40c6213795892f09d68a53bbed31953717697156ec8e4bfc37f5",
    hints=(
        "Public marketing/static assets may be intentionally readable; look for internal/invoice data.",
        "Check both `classification` and `acl` fields.",
        "Format: fsociety{<name>:<acl>}.",
    ),
    takeaways=(
        "Enable account-wide 'Block Public Access' defaults and serve static assets through a CDN origin policy instead of public ACLs.",
        "Classify storage buckets (`public`, `internal`, `confidential`) and enforce policies automatically.",
    ),
    build_artifacts=json_policy_builder(
        "buckets.json",
        {
            "buckets": [
                {"name": "corp-brand-assets", "acl": "public-read", "classification": "public"},
                {"name": "corp-app-logs", "acl": "private", "classification": "internal"},
                {"name": "corp-invoices-archive", "acl": "public-read", "classification": "confidential"},
                {"name": "corp-db-snapshots", "acl": "private", "classification": "confidential"},
            ]
        },
        "BUCKET_AUDIT.txt",
        "Find the confidential bucket exposed with public-read ACL.\nFlag format: fsociety{<bucket_name>:<acl>}",
    ),
)

EP3_3 = Lab(
    id="ep3.3",
    episode="eps3.3_metadata-ssrf",
    title="Cloud Metadata SSRF Probe",
    category="Cloud",
    difficulty="hard",
    points=225,
    summary="Spot an internal service querying the cloud metadata endpoint.",
    briefing=(
        "Server-Side Request Forgery (SSRF) against the instance metadata IP "
        "`169.254.169.254` can leak temporary cloud role credentials. Hunt the "
        "offending service in the egress proxy log."
    ),
    objective=(
        "Inspect egress_proxy.log and report the service name and metadata host IP."
    ),
    flag_format="fsociety{<service>:<dest_ip>}",
    flag_hash="84ef91abae68dc3fb5b370a4ddd5dc043aef0ae961e2770adaa242ede0f2215d",
    hints=(
        "Search egress_proxy.log for `169.254.169.254`.",
        "Extract the `service=` field on that line.",
        "Format: fsociety{<service>:169.254.169.254}.",
    ),
    takeaways=(
        "Enforce IMDSv2 (session token required) and block egress to `169.254.169.254` from untrusted pods.",
        "Validate user-supplied URLs with strict scheme/host allowlists to prevent SSRF.",
    ),
    build_artifacts=log_events_builder(
        "egress_proxy.log",
        [
            "service=auth-api dst=192.0.2.30 status=200",
            "service=billing-svc dst=192.0.2.40 status=200",
            "service=mailer dst=203.0.113.15 status=200",
            "service=pdf-renderer dst=192.0.2.55 status=200",
        ],
        [
            "service=pdf-renderer dst=169.254.169.254 path=/latest/meta-data/ status=403_blocked_by_imdsv2",
        ],
        seed=3004,
        ticket_name="SSRF_ALERT.txt",
        ticket_text="Report the service attempting to reach the cloud metadata IP.\nFlag format: fsociety{<service>:<dest_ip>}",
    ),
)

EP3_4 = Lab(
    id="ep3.4",
    episode="eps3.4_runtime-err0r",
    title="Malformed Header 500 Spike",
    category="Forensics",
    difficulty="medium",
    points=175,
    summary="Correlate repeated HTTP 500 errors to a client IP and header name.",
    briefing=(
        "On-call paged after a sudden burst of 500 responses from the ingress API. "
        "Correlate the error log to find the source IP and offending header."
    ),
    objective=(
        "Inspect runtime_errors.log and identify the client IP and malformed header "
        "causing repeated HTTP 500 failures."
    ),
    flag_format="fsociety{<client_ip>:<header_name>}",
    flag_hash="074bc0c1eeb6963f4db9c6dfb4808f72fa4e3eba47850cf0465768ba514fd3fb",
    hints=(
        "Filter runtime_errors.log for `status=500`.",
        "Note the repeated `client=` IP and `header=` name.",
        "Format: fsociety{<ip>:<header>}.",
    ),
    takeaways=(
        "Validate and normalize untrusted proxy headers (`X-Forwarded-*`) before parsing them in app code.",
        "Return `400 Bad Request` for malformed client input instead of leaking unhandled `500` tracebacks.",
    ),
    build_artifacts=log_events_builder(
        "runtime_errors.log",
        [
            "level=info client=192.0.2.10 status=200 msg=ok",
            "level=info client=192.0.2.14 status=200 msg=ok",
            "level=warn client=203.0.113.8 status=404 msg=not_found",
            "level=info client=192.0.2.21 status=200 msg=ok",
        ],
        [
            "level=error client=198.51.100.91 status=500 header=X-Forwarded-Proto msg=parse_error",
            "level=error client=198.51.100.91 status=500 header=X-Forwarded-Proto msg=parse_error",
            "level=error client=198.51.100.91 status=500 header=X-Forwarded-Proto msg=parse_error",
        ],
        seed=3005,
        ticket_name="ERROR_TICKET.txt",
        ticket_text="Identify the client IP and header triggering repeated 500 errors.\nFlag format: fsociety{<client_ip>:<header_name>}",
    ),
)

EP3_5 = Lab(
    id="ep3.5",
    episode="eps3.5_kill-pr0cess",
    title="Sudoers NOPASSWD Escalation",
    category="Linux",
    difficulty="hard",
    points=225,
    summary="Spot an overly broad active NOPASSWD:ALL sudoers entry.",
    briefing=(
        "Granting `NOPASSWD: ALL` to an automation account turns any bug in that "
        "account into instant passwordless root access. Audit sudoers.sample."
    ),
    objective=(
        "Inspect sudoers.sample (ignore '#' comments) and find the user granted "
        "passwordless ALL privileges."
    ),
    flag_format="fsociety{<user>:NOPASSWD:ALL}",
    flag_hash="dddd01e9d557b8c26a1e5f97085d4308c6c4374658d6ae1bc0b5ecb3774cba33",
    hints=(
        "Ignore commented lines starting with `#`.",
        "Find the active line containing `NOPASSWD: ALL`.",
        "Format: fsociety{<user>:NOPASSWD:ALL}.",
    ),
    takeaways=(
        "Never grant `NOPASSWD: ALL` to service accounts — whitelist exact binary paths with fixed arguments.",
        "Always edit sudo policies with `visudo` so syntax errors cannot lock out administration.",
    ),
    build_artifacts=config_audit_builder(
        "sudoers.sample",
        "# Sample sudoers policy\n"
        "Defaults env_reset\n"
        "Defaults secure_path=/usr/sbin:/usr/bin:/sbin:/bin\n"
        "#backup_svc ALL=(ALL) NOPASSWD: ALL\n"
        "deploy_bot ALL=(root) /usr/bin/systemctl restart app.service\n"
        "ops_bot ALL=(ALL) NOPASSWD: ALL\n",
        "SUDO_AUDIT.txt",
        "Find the active user granted NOPASSWD: ALL.\nFlag format: fsociety{<user>:NOPASSWD:ALL}",
    ),
)

EP3_6 = Lab(
    id="ep3.6",
    episode="eps3.6_fr3d-mail",
    title="BEC Spear-Phish Header Audit",
    category="Forensics",
    difficulty="medium",
    points=175,
    summary="Dissect DMARC-failing executive impersonation headers.",
    briefing=(
        "A message impersonating the CFO asked payroll for an urgent account swap. "
        "Inspect the raw headers to identify the relay IP and impersonating domain."
    ),
    objective=(
        "Read payroll_update.eml and extract the failing sender IP and Reply-To domain."
    ),
    flag_format="fsociety{<sender_ip>:<reply_to_domain>}",
    flag_hash="6eedce1882ebcb095107a3307784444157a1cda8308fed7a45ed470e6008d5da",
    hints=(
        "Check `Authentication-Results` for `dmarc=fail` and the sender IP.",
        "Extract the domain after `@` in `Reply-To:`.",
        "Format: fsociety{<ip>:<domain>}.",
    ),
    takeaways=(
        "Verify wire/payroll changes out-of-band using a known phone number — never solely over email.",
        "Deploy DMARC enforcement (`p=quarantine` / `p=reject`) with aggregate reporting.",
    ),
    build_artifacts=email_header_builder(
        "payroll_update.eml",
        "From: CFO Office <cfo@corp.example>\n"
        "Reply-To: Executive Desk <wire@exec-payroll.example>\n"
        "To: payroll@corp.example\n"
        "Subject: Confidential Account Update\n"
        "Received: from mail.exec-payroll.example (203.0.113.52)\n"
        "Authentication-Results: mx.corp.example; spf=fail (sender ip is 203.0.113.52); dkim=fail; dmarc=fail\n"
        "\n"
        "Please redirect Friday's settlement batch.\n",
        "BEC_NOTE.txt",
        "Extract the failing sender IP and Reply-To domain.\nFlag format: fsociety{<sender_ip>:<reply_to_domain>}",
    ),
)

EP3_7 = Lab(
    id="ep3.7",
    episode="eps3.7_dont-d3lete-bkp",
    title="Backup Integrity Verification",
    category="IR",
    difficulty="medium",
    points=175,
    summary="Spot a corrupted or tampered backup snapshot via checksum mismatch.",
    briefing=(
        "An incident responder's worst nightmare is discovering corrupted backups "
        "during recovery. Review the verification report and flag the failed snapshot."
    ),
    objective=(
        "Inspect backup_verify.csv and report the archive filename whose checksum "
        "status is 'mismatch'."
    ),
    flag_format="fsociety{<archive_name>:mismatch}",
    flag_hash="f9e135b3e76aa3c81db70421aa9dd689d7872e83d8ea6040f04fbf53642ad859",
    hints=(
        "Filter backup_verify.csv for `mismatch`.",
        "Copy the exact archive name from the first column.",
        "Format: fsociety{<archive>:mismatch}.",
    ),
    takeaways=(
        "Verify backup checksums automatically and practice real restore drills regularly.",
        "Store immutable offline copies (3-2-1 backup rule) so tampering cannot erase recovery paths.",
    ),
    build_artifacts=csv_telemetry_builder(
        "backup_verify.csv",
        ["archive", "size_mb", "sha256_status"],
        [
            ["snap-2026-05-10-db.tar.zst", 4120, "ok"],
            ["snap-2026-05-11-db.tar.zst", 4134, "ok"],
            ["snap-2026-05-12-db.tar.zst", 3890, "mismatch"],
            ["snap-2026-05-13-db.tar.zst", 4152, "ok"],
        ],
        "BACKUP_ALERT.txt",
        "Report the archive whose SHA-256 verification status is mismatch.\nFlag format: fsociety{<archive>:mismatch}",
    ),
)

EP3_8 = Lab(
    id="ep3.8",
    episode="eps3.8_stage3-k8s",
    title="Kubernetes RBAC Cluster-Admin",
    category="Cloud",
    difficulty="hard",
    points=250,
    summary="Catch a dev service account bound to cluster-admin in RBAC JSON.",
    briefing=(
        "Binding a development service account to `cluster-admin` hands full control "
        "over every namespace and secret in the cluster. Audit the RBAC bindings."
    ),
    objective=(
        "Inspect k8s_rbac.json and find the non-system service account bound to "
        "the `cluster-admin` role."
    ),
    flag_format="fsociety{<service_account>:cluster-admin}",
    flag_hash="74532fbe0dbebb3cefe4eabd52acd2d725902dda1f86c0f345c93233895c637f",
    hints=(
        "Check `role` values equal to `cluster-admin`.",
        "Ignore the control-plane `kube-system` binding — find the `dev` namespace account.",
        "Format: fsociety{<subject>:cluster-admin}.",
    ),
    takeaways=(
        "Never bind application or CI service accounts to `cluster-admin` — use namespace-scoped Roles.",
        "Audit ClusterRoleBindings regularly as part of cluster compliance checks.",
    ),
    build_artifacts=json_policy_builder(
        "k8s_rbac.json",
        {
            "bindings": [
                {"subject": "system-controller", "namespace": "kube-system", "role": "cluster-admin"},
                {"subject": "metrics-reader", "namespace": "monitoring", "role": "view"},
                {"subject": "dev-ci-sa", "namespace": "dev", "role": "cluster-admin"},
                {"subject": "app-runner", "namespace": "prod", "role": "edit-limited"},
            ]
        },
        "RBAC_AUDIT.txt",
        "Find the non-kube-system service account bound to cluster-admin.\nFlag format: fsociety{<subject>:cluster-admin}",
    ),
)

EP3_9 = Lab(
    id="ep3.9",
    episode="eps3.9_shutdown-vlan",
    title="VLAN Segmentation Violation",
    category="Networking",
    difficulty="hard",
    points=250,
    summary="Spot an unintended route bridging Guest Wi-Fi directly to the DB VLAN.",
    briefing=(
        "Network segmentation stops lateral movement. Audit the VLAN routing matrix "
        "and flag the route connecting the untrusted guest VLAN to the private DB VLAN."
    ),
    objective=(
        "Inspect vlan_routes.json and report the source and destination VLANs where "
        "an untrusted guest network can reach the database VLAN."
    ),
    flag_format="fsociety{<src_vlan>:<dst_vlan>}",
    flag_hash="a05d2a694ea182846713278c25543ba8372b15c0ceb0aec02c752f81612f3129",
    hints=(
        "Look for a route with `action: 'allow'` from `guest` to `prod-db`.",
        "Report the VLAN IDs separated by a colon.",
        "Format: fsociety{VLAN-XX:VLAN-YY}.",
    ),
    takeaways=(
        "Enforce zero-trust micro-segmentation between guest, corporate, app, and data VLANs.",
        "Validate switch/firewall route matrices automatically after every network change.",
    ),
    build_artifacts=json_policy_builder(
        "vlan_routes.json",
        {
            "vlans": {
                "VLAN-10": "corp-workstations",
                "VLAN-20": "prod-db",
                "VLAN-30": "app-tier",
                "VLAN-40": "guest-wifi",
            },
            "routes": [
                {"src": "VLAN-30", "dst": "VLAN-20", "action": "allow", "note": "app to db"},
                {"src": "VLAN-40", "dst": "VLAN-10", "action": "deny", "note": "isolate guest"},
                {"src": "VLAN-40", "dst": "VLAN-20", "action": "allow", "note": "TEMP kiosk test"},
                {"src": "VLAN-10", "dst": "VLAN-30", "action": "allow", "note": "internal portal"},
            ],
        },
        "VLAN_AUDIT.txt",
        "Report the unintended allow route from guest Wi-Fi to prod DB.\nFlag format: fsociety{<src_vlan>:<dst_vlan>}",
    ),
)

SEASON_3: list[Lab] = [
    EP3_0,
    EP3_1,
    EP3_2,
    EP3_3,
    EP3_4,
    EP3_5,
    EP3_6,
    EP3_7,
    EP3_8,
    EP3_9,
]
