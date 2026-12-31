"""Challenge lab registry."""

from __future__ import annotations

from fsociety_lab.labs.ep1_0_logs import LAB as EP1_0_LOGS
from fsociety_lab.labs.ep1_1_cipher import LAB as EP1_1_CIPHER
from fsociety_lab.labs.ep1_2_perms import LAB as EP1_2_PERMS
from fsociety_lab.labs.ep1_3_firewall import LAB as EP1_3_FIREWALL
from fsociety_lab.models import Lab


def load_all_labs() -> list[Lab]:
    """Return all registered learning labs in episode order."""
    return [EP1_0_LOGS, EP1_1_CIPHER, EP1_2_PERMS, EP1_3_FIREWALL]
