"""Season 1 remaining episodes (ep1.4 - ep1.9)."""

from __future__ import annotations

from fsociety_lab.labs._builders import (
    csv_telemetry_builder,
    email_header_builder,
    json_policy_builder,
)
from fsociety_lab.models import Lab

EP1_4 = Lab(
    id="ep1.4",
    episode="eps1.4_3xpl0its-triage",
    title="Unauthenticated API Route Audit",
    category="AppSec",
    difficulty="medium",
    points=150,
    summary="Find an admin API endpoint missing authentication middleware.",
    briefing=(
        "A route manifest exported from the API gateway shows every REST endpoint "
        "and its auth middleware. One sensitive admin route accidentally shipped "
        "with auth disabled."
    ),
    objective=(
        "Inspect routes.json and identify the endpoint with auth='none' "
        "that exposes administrative functionality."
    ),
    flag_format="fsociety{<route_path>:<auth_mode>}",
    flag_hash="545b1dcabda2f9a6367693d6b20e95b38c8703b28cef403b20395ad28b1ea7be",
    hints=(
        "Compare the `auth` field across every entry in routes.json.",
        "Public health/status endpoints legitimately use `none` — focus on `/api/v1/admin/*`.",
        "Format: fsociety{/api/v1/...:none}.",
    ),
    takeaways=(
        "Apply authentication middleware globally by default and opt out only explicit public routes like `/health`.",
        "Add automated route-inventory tests in CI so sensitive endpoints never ship unprotected.",
    ),
    build_artifacts=json_policy_builder(
        "routes.json",
        [
            {"path": "/health", "method": "GET", "auth": "none", "tier": "public"},
            {"path": "/api/v1/profile", "method": "GET", "auth": "jwt", "tier": "user"},
            {"path": "/api/v1/invoices", "method": "GET", "auth": "jwt", "tier": "user"},
            {"path": "/api/v1/admin/users", "method": "GET", "auth": "mtls+jwt", "tier": "admin"},
            {"path": "/api/v1/admin/export", "method": "POST", "auth": "none", "tier": "admin"},
        ],
        "AUDIT_TICKET.txt",
        "Check routes.json for any admin-tier route missing authentication.\n"
        "Flag format: fsociety{<path>:<auth>}",
    ),
)

EP1_5 = Lab(
    id="ep1.5",
    episode="eps1.5_br4ve-phish",
    title="Spoofed Billing Email Forensics",
    category="Forensics",
    difficulty="easy",
    points=125,
    summary="Analyze .eml headers to detect SPF failure and spoofed Reply-To.",
    briefing=(
        "Finance forwarded a suspicious invoice reminder claiming to be from "
        "Allsafe Billing. Inspect the raw email headers to pinpoint the sender IP "
        "and the spoofed Reply-To domain."
    ),
    objective=(
        "Read invoice_notice.eml and extract:\n"
        "  1. The originating sender IP from Authentication-Results.\n"
        "  2. The Reply-To domain (after '@')."
    ),
    flag_format="fsociety{<sender_ip>:<reply_to_domain>}",
    flag_hash="946088fbaa9ec92bedd2c2ab04710f97bf83cb715ffcbff243012c2b593c6b29",
    hints=(
        "Look at the `Authentication-Results` line for `spf=fail` and `sender ip`.",
        "Compare `From:` against `Reply-To:` — they do not match.",
        "Format: fsociety{<ip>:<domain>}.",
    ),
    takeaways=(
        "Display names and `From:` headers are trivially forged — always inspect `SPF`, `DKIM`, `DMARC`, and `Reply-To`.",
        "Publish strict DMARC (`p=reject`) records on corporate domains to block spoofing.",
    ),
    build_artifacts=email_header_builder(
        "invoice_notice.eml",
        "From: Allsafe Billing <billing@allsafe.example>\n"
        "Reply-To: Accounts <urgent@billing-verify.example>\n"
        "To: angela@allsafe.example\n"
        "Subject: Urgent: Wire Verification Required\n"
        "Received: from relay.billing-verify.example (198.51.100.66)\n"
        "Authentication-Results: mx.allsafe.example; spf=fail (sender ip is 198.51.100.66); dkim=none; dmarc=fail\n"
        "\n"
        "Please confirm payment details before 17:00 UTC.\n",
        "TRIAGE_NOTE.txt",
        "Identify the sender IP failing SPF and the Reply-To domain.\n"
        "Flag format: fsociety{<sender_ip>:<reply_to_domain>}",
    ),
)

EP1_6 = Lab(
    id="ep1.6",
    episode="eps1.6_v1ew-c0ntainer",
    title="Privileged Container Escape Risk",
    category="Cloud",
    difficulty="medium",
    points=175,
    summary="Spot a container running with privileged mode enabled.",
    briefing=(
        "Running a container with `privileged: true` grants nearly full host "
        "kernel access. Review the deployment manifest and identify the risky service."
    ),
    objective=(
        "Inspect containers.json and find the service running with `privileged: true`."
    ),
    flag_format="fsociety{<service_name>:privileged}",
    flag_hash="7cbc551556c76c33f10f229a795d305e5bfa3d2f818af5db6506acf7b1bce6b7",
    hints=(
        "Check the `privileged` boolean field on each container object.",
        "Only one service sets it to `true`.",
        "Format: fsociety{<name>:privileged}.",
    ),
    takeaways=(
        "Never run application containers as `privileged: true` or with `CAP_SYS_ADMIN` unless strictly justified.",
        "Enforce Pod Security Standards (`restricted`) and read-only root filesystems in orchestrators.",
    ),
    build_artifacts=json_policy_builder(
        "containers.json",
        {
            "cluster": "prod-eu",
            "services": [
                {"name": "web-edge", "privileged": False, "readOnlyRootFs": True, "runAsNonRoot": True},
                {"name": "auth-api", "privileged": False, "readOnlyRootFs": True, "runAsNonRoot": True},
                {"name": "worker-sync", "privileged": True, "readOnlyRootFs": False, "runAsNonRoot": False},
                {"name": "metrics-agent", "privileged": False, "readOnlyRootFs": True, "runAsNonRoot": True},
            ],
        },
        "CLOUD_AUDIT.txt",
        "Find the container service configured with privileged=true.\n"
        "Flag format: fsociety{<service_name>:privileged}",
    ),
)

EP1_7 = Lab(
    id="ep1.7",
    episode="eps1.7_wh1ter0se-certs",
    title="Deprecated TLS Signature Audit",
    category="Crypto",
    difficulty="medium",
    points=175,
    summary="Inspect certificate inventory to flag a weak SHA-1 signed cert.",
    briefing=(
        "Modern browsers reject TLS certificates signed with SHA-1 due to collision "
        "attacks. Audit the exported certificate inventory and report the weak host."
    ),
    objective=(
        "Review certs.csv and find the hostname using a deprecated signature algorithm."
    ),
    flag_format="fsociety{<hostname>:<sig_alg>}",
    flag_hash="137b3cf5952120296b93e3a957280e1af8d8a9f4089571ffde544def1fd9051b",
    hints=(
        "Compare the `sig_alg` column across all rows in certs.csv.",
        "`sha256WithRSA` and `ecdsa-with-SHA256` are modern; find the outlier.",
        "Format: fsociety{<host>:<sig_alg>}.",
    ),
    takeaways=(
        "SHA-1 certificate signatures are deprecated due to practical collision attacks (SHAttered).",
        "Automate certificate inventory monitoring for weak algorithms, key sizes, and upcoming expirations.",
    ),
    build_artifacts=csv_telemetry_builder(
        "certs.csv",
        ["hostname", "sig_alg", "key_bits", "expires"],
        [
            ["www.corp.example", "sha256WithRSA", 2048, "2027-02-14"],
            ["api.corp.example", "ecdsa-with-SHA256", 256, "2027-04-01"],
            ["sso.corp.example", "sha256WithRSA", 4096, "2027-08-22"],
            ["legacy-pay.corp.example", "sha1WithRSA", 1024, "2026-12-30"],
            ["docs.corp.example", "ecdsa-with-SHA256", 256, "2027-06-11"],
        ],
        "CERT_TICKET.txt",
        "Identify the hostname still using a deprecated SHA-1 certificate signature.\n"
        "Flag format: fsociety{<hostname>:<sig_alg>}",
    ),
)

EP1_8 = Lab(
    id="ep1.8",
    episode="eps1.8_m1rr0r1ng-dns",
    title="Dangling CNAME Takeover Check",
    category="Networking",
    difficulty="medium",
    points=175,
    summary="Spot a stale DNS CNAME pointing to an unclaimed target domain.",
    briefing=(
        "When a cloud app is deleted without removing its DNS CNAME record, anyone "
        "may claim that target name and serve phishing content under your subdomain."
    ),
    objective=(
        "Inspect dns_records.csv and find the dangling CNAME record whose target "
        "status is 'unclaimed'."
    ),
    flag_format="fsociety{<subdomain>:<target>}",
    flag_hash="02ab6274d68baee3281f74b62e562e0420a19a89cf2152d161d9db4b56b473f5",
    hints=(
        "Filter dns_records.csv for rows where status is `unclaimed`.",
        "Combine the `name` and `target` columns.",
        "Format: fsociety{<subdomain>:<target>}.",
    ),
    takeaways=(
        "Always delete DNS records *before* or alongside decommissioning cloud services to prevent subdomain takeovers.",
        "Run periodic checks validating that every CNAME target still resolves to an owned resource.",
    ),
    build_artifacts=csv_telemetry_builder(
        "dns_records.csv",
        ["name", "type", "target", "status"],
        [
            ["www.corp.example", "A", "192.0.2.10", "active"],
            ["docs.corp.example", "CNAME", "corp-docs.hosting.example", "active"],
            ["status.corp.example", "CNAME", "corp-status.pages.example", "active"],
            ["promo.corp.example", "CNAME", "abandoned-cdn.example", "unclaimed"],
            ["api.corp.example", "A", "192.0.2.20", "active"],
        ],
        "DNS_AUDIT.txt",
        "Find the dangling CNAME subdomain and its unclaimed target.\n"
        "Flag format: fsociety{<name>:<target>}",
    ),
)

EP1_9 = Lab(
    id="ep1.9",
    episode="eps1.9_zer0-day-sbom",
    title="SBOM Critical Dependency Triage",
    category="AppSec",
    difficulty="hard",
    points=200,
    summary="Review an SBOM export to locate a critical unpatched dependency.",
    briefing=(
        "Incident response requested an immediate Software Bill of Materials (SBOM) "
        "sweep after a critical XML parser advisory dropped. Report the vulnerable "
        "package and its pinned version."
    ),
    objective=(
        "Inspect sbom.csv and report the package with severity='CRITICAL' and its version."
    ),
    flag_format="fsociety{<package>:<version>}",
    flag_hash="5f1cab49240d4bdcb4c687efc96cfca501d1912aa80f3f3e6bbee51f0c33705b",
    hints=(
        "Search sbom.csv for `CRITICAL`.",
        "Note both the package name and the pinned version column.",
        "Format: fsociety{<package>:<version>}.",
    ),
    takeaways=(
        "Maintain an up-to-date SBOM in CI so zero-day advisories can be triaged in minutes instead of days.",
        "Pin dependency versions cleanly and automate security upgrade pull requests.",
    ),
    build_artifacts=csv_telemetry_builder(
        "sbom.csv",
        ["package", "version", "severity", "patched_in"],
        [
            ["http-kit", "3.4.1", "NONE", "-"],
            ["json-lite", "2.1.0", "LOW", "2.1.1"],
            ["crypto-wrap", "4.0.2", "NONE", "-"],
            ["xml-parser-core", "1.2.4", "CRITICAL", "1.2.9"],
            ["log-fmt", "1.8.3", "MODERATE", "1.8.5"],
        ],
        "SBOM_ALERT.txt",
        "Locate the dependency marked CRITICAL in sbom.csv.\n"
        "Flag format: fsociety{<package>:<version>}",
    ),
)

SEASON_1_EXTRA: list[Lab] = [EP1_4, EP1_5, EP1_6, EP1_7, EP1_8, EP1_9]
