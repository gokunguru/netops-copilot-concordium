"""Anchor the head of NetOps Copilot's change journal on Concordium.

The keyed journal already refuses an edited, truncated or forged history, but only against an
anchor kept by the operator: whoever holds the journal key can still rewrite the past. Writing
the head on chain, after each approved change, takes that power away from the operator too. A
client or an auditor later asks for the journal (and, keyed, the key) and checks that its entry
N still ends in the head registered at that time, by the operator's verified account. A rewrite
after the fact contradicts a public, timestamped record.

What goes on chain (RegisterData, at most 256 bytes) is a commitment, not the journal: the
agent's badge, the store, the entry number and its head hash. No configuration, no device name.

Since v2 the agent signs the commitment with its own key before the owner's account anchors it.
The anchor then proves two things after an incident: the owner's verified account wrote it (the
transaction sender), and the agent itself produced it (the signature recovers to a key that
CIS-8 binds to that account). v1 anchors, unsigned, still audit; they only prove the first.
"""

import base64
import json
import re

from netops_copilot.changes import GENESIS, JournalIntegrityError, Store

from netops_concordium.identity import AgentKey, IdentityError, compress, recover_public_key

TAG = "netops-journal/v2"
TAG_V1 = "netops-journal/v1"
MAX_DATA = 256
# Domain separation: a journal signature can never pass as a challenge answer or a CIS-8 proof.
HEAD_PREFIX = b"netops-copilot/journal-head/v1:"


class AnchorError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def commitment(store: Store, badge: str) -> dict:
    """The head of the journal as it verifies now, unsigned. Refuses a journal that does not
    verify. The head is base64url so that the agent's signature still fits in 256 bytes."""
    entries = _verified(store)
    if not entries:
        raise AnchorError("the journal is empty: approve a change before anchoring it")
    head = entries[-1]
    return {"t": TAG, "agent": badge, "store": store.store_id[:16], "seq": head["seq"],
            "head": _b64(bytes.fromhex(head["hash"]))}


def signed_bytes(c: dict) -> bytes:
    """What the agent signs: the commitment as anchored, without its signature."""
    body = {k: v for k, v in c.items() if k != "sig"}
    return HEAD_PREFIX + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign(c: dict, key: AgentKey) -> dict:
    signature = bytes.fromhex(key.personal_sign(signed_bytes(c)))
    return {**c, "sig": _b64(signature)}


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


def payload(store: Store, badge: str, account: str, network: str, key: AgentKey) -> dict:
    c = sign(commitment(store, badge), key)
    return {"network": network, "kind": "register_data", "sender": account,
            "data_hex": encode(c).hex(), "commitment": c,
            "signer": key.compressed_public_key_hex}


def decode(data_hex: str) -> dict:
    """A commitment read from chain, head in hex, with `signer`: the compressed key that
    signed it (v2), or None (v1). A v2 commitment whose signature does not recover is refused."""
    try:
        c = json.loads(bytes.fromhex(data_hex))
    except ValueError as exc:
        raise AnchorError("the anchored data is not a journal commitment") from exc
    if not isinstance(c, dict) or c.get("t") not in (TAG, TAG_V1):
        raise AnchorError("the anchored data is not a journal commitment")
    if c["t"] == TAG_V1:
        if not re.fullmatch(r"[0-9a-f]{64}", str(c.get("head", ""))):
            raise AnchorError("the anchored data is not a journal commitment")
        return {k: v for k, v in c.items() if k != "alg"} | {"signer": None}
    try:
        head = _unb64(str(c.get("head", "")))
        signature = _unb64(str(c.get("sig", "")))
        if len(head) != 32:
            raise ValueError("a head is 32 bytes")
        signer = compress(recover_public_key(signed_bytes(c), signature.hex()))
    except (ValueError, IdentityError) as exc:
        raise AnchorError(f"the anchored commitment is not validly signed ({exc})") from exc
    return {k: v for k, v in c.items() if k != "sig"} | {"head": head.hex(), "signer": signer}


def audit(store: Store, data_hex: str, sender: str | None = None,
          owner: str | None = None) -> dict:
    """Checks the journal today against a commitment read from chain.

    Passes only if the journal still verifies and its entry `seq` still ends in the anchored
    head. Later entries are allowed (the journal grows); a changed past is not.
    """
    c = decode(data_hex)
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
