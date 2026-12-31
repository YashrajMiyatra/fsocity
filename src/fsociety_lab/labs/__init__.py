"""Challenge lab registry — all 4 seasons (45 episodes)."""

from __future__ import annotations

from fsociety_lab.labs.ep1_0_logs import LAB as EP1_0_LOGS
from fsociety_lab.labs.ep1_1_cipher import LAB as EP1_1_CIPHER
from fsociety_lab.labs.ep1_2_perms import LAB as EP1_2_PERMS
from fsociety_lab.labs.ep1_3_firewall import LAB as EP1_3_FIREWALL
from fsociety_lab.labs.ep2_0_http_logs import LAB as EP2_0_HTTP_LOGS
from fsociety_lab.labs.ep2_1_ssh import LAB as EP2_1_SSH
from fsociety_lab.labs.ep2_2_dns import LAB as EP2_2_DNS
from fsociety_lab.labs.ep2_3_crypto_audit import LAB as EP2_3_CRYPTO_AUDIT
from fsociety_lab.labs.season1_extra import SEASON_1_EXTRA
from fsociety_lab.labs.season2_extra import SEASON_2_EXTRA
from fsociety_lab.labs.season3 import SEASON_3
from fsociety_lab.labs.season4 import SEASON_4
from fsociety_lab.models import Lab


def load_all_labs() -> list[Lab]:
    """Return all 45 registered learning labs in season/episode order."""
    return [
        EP1_0_LOGS,
        EP1_1_CIPHER,
        EP1_2_PERMS,
        EP1_3_FIREWALL,
        *SEASON_1_EXTRA,
        EP2_0_HTTP_LOGS,
        EP2_1_SSH,
        EP2_2_DNS,
        EP2_3_CRYPTO_AUDIT,
        *SEASON_2_EXTRA,
        *SEASON_3,
        *SEASON_4,
    ]
