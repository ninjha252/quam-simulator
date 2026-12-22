"""Where the attacker physically sits -- a threat-model parameter (G8).

WHY
---
Every attack in the catalogue originally entered from INSIDE the control zone
(Manager enclave): Industroyer is a compromised-substation lateral-movement
model, the insider is inside by definition. Measured 2026-09-22: under that
placement, zones-and-conduits segmentation drops ZERO attack messages. Reported
naively that reads "segmentation is useless", which is wrong -- segmentation's
job is to stop the attacker REACHING the control zone, and every model started
after that had already happened.

The real Ukraine 2015 intrusion began with spear-phishing on the corporate side
and pivoted into the ICS network. ``attack_entry_node`` lets a scenario place
the attacker's foothold there -- e.g. ``"hmi.ops"``, the operator workstation --
so segmentation can be evaluated against the pivot it exists to stop.

RULES THIS RESPECTS
-------------------
* Each threat calls :func:`place` on messages IT authored. Nothing here reads
  another provider's ground truth.
* This sets ``injection_node`` (the PHYSICAL ingress). The claimed ``src`` -- the
  identity being impersonated -- is untouched, so RBAC/ACL still sees the forged
  source, exactly as before.
* Absent ``attack_entry_node`` -> no-op -> byte-identical.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional


def entry_node(params: Mapping[str, Any]) -> Optional[str]:
    v = params.get("attack_entry_node") if params else None
    return str(v) if v else None


def place(msg: Any, params: Mapping[str, Any]) -> Any:
    """Stamp the attacker's physical ingress on ``msg`` (the caller's own message)."""
    node = entry_node(params)
    if node is not None:
        msg.injection_node = node
    return msg
