"""Anchor the head of NetOps Copilot's change journal on Concordium.

The keyed journal already refuses an edited, truncated or forged history, but only against an
anchor kept by the operator: whoever holds the journal key can still rewrite the past. Writing
the head on chain, after each approved change, takes that power away from the operator too. A
client or an auditor later asks for the journal (and, keyed, the key) and checks that its entry
N still ends in the head registered at that time, by the operator's verified account. A rewrite
after the fact contradicts a public, timestamped record.

What goes on chain (RegisterData, at most 256 bytes) is a commitment, not the journal: the
agent's badge, the store, the entry number and its head hash. No configuration, no device name.
"""

import json
import re

from netops_copilot.changes import GENESIS, JournalIntegrityError, Store

TAG = "netops-journal/v1"
MAX_DATA = 256


class AnchorError(Exception):
    pass


def commitment(store: Store, badge: str) -> dict:
    """The head of the journal as it verifies now. Refuses a journal that does not verify."""
    entries = _verified(store)
    if not entries:
        raise AnchorError("the journal is empty: approve a change before anchoring it")
    head = entries[-1]
    return {"t": TAG, "agent": badge, "store": store.store_id[:16], "seq": head["seq"],
            "head": head["hash"], "alg": head.get("alg", "sha256")}


def _verified(store: Store) -> list[dict]:
    entries = store.journal()  # keyed: raises JournalIntegrityError on any tampering
    if not store.verify_journal():
        raise AnchorError("the change journal does not verify: it is not anchored or audited")
    return entries


def encode(c: dict) -> bytes:
    data = json.dumps(c, sort_keys=True, separators=(",", ":")).encode()
    if len(data) > MAX_DATA:
        raise AnchorError(f"the commitment is {len(data)} bytes, RegisterData takes {MAX_DATA}")
    return data


def payload(store: Store, badge: str, account: str, network: str) -> dict:
    c = commitment(store, badge)
    return {"network": network, "kind": "register_data", "sender": account,
            "data_hex": encode(c).hex(), "commitment": c}


def audit(store: Store, data_hex: str, sender: str | None = None,
          owner: str | None = None) -> dict:
    """Checks the journal today against a commitment read from chain.

    Passes only if the journal still verifies and its entry `seq` still ends in the anchored
    head. Later entries are allowed (the journal grows); a changed past is not.
    """
    try:
        c = json.loads(bytes.fromhex(data_hex))
    except ValueError as exc:
        raise AnchorError("the anchored data is not a journal commitment") from exc
    if c.get("t") != TAG or not re.fullmatch(r"[0-9a-f]{64}", str(c.get("head", ""))):
        raise AnchorError("the anchored data is not a journal commitment")
    if owner and sender != owner:
        return {"ok": False, "reason": f"anchored by {sender}, not by the agent's owner {owner}",
                **c}
    if c["store"] != store.store_id[:16]:
        return {"ok": False, "reason": "the commitment is for another journal", **c}
    try:
        entries = _verified(store)
    except (JournalIntegrityError, AnchorError) as exc:  # the journal is refused
        return {"ok": False, "reason": f"the journal no longer verifies ({exc})", **c}
    if c["seq"] > len(entries):
        return {"ok": False, "reason": f"the journal has {len(entries)} entries, "
                                       f"entry {c['seq']} was anchored: it was truncated", **c}
    now = entries[c["seq"] - 1]["hash"] if c["seq"] else GENESIS
    if now != c["head"]:
        return {"ok": False, "reason": f"entry {c['seq']} no longer ends in the anchored head: "
                                       "the history was rewritten", **c}
    return {"ok": True, "reason": f"entry {c['seq']} matches the anchor; "
                                  f"{len(entries) - c['seq']} entries since", **c}
