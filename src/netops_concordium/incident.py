"""After an incident: who answers for what the agent did?

An agent cannot answer for its acts; the human or company that owns it does. Given an anchor
read from chain, this walks the chain of responsibility and says at each link what proves it:

1. the journal: entry N still ends in the anchored head (nothing rewritten since);
2. the anchor: written by the account that owns the agent (the transaction sender);
3. the agent: the commitment is signed by an agent key (v2 anchors);
4. the key: CIS-8 binds it to that same account, now, or until a revocation that came after the
   anchor. A key revoked before the anchor proves the opposite: the owner had already disowned
   it (a leak), and does not answer for what it signed afterwards;
5. the operator: who approved the change, from the journal entry.

The owner (who answers for the agent) and the operator (who approved the change) are different
roles: a company owns the agent, one of its engineers approves a change. Both are reported.

The owner is a Concordium account, verified by an identity provider. Its holder's identity is
not on chain: it can be disclosed only to an authority, under a legal procedure, through the
identity provider and the anonymity revokers.
"""

from dataclasses import dataclass, field
from datetime import datetime

from netops_copilot.changes import Store

from netops_concordium.anchor import AnchorError, audit, decode
from netops_concordium.identity import IdentityError, compress
from netops_concordium.registry import Registry

# CIS-8 event tag logged by revoke (and by a new owner displacing the old one).
EXTERNAL_KEY_REVOKED = "e8"
DISCLOSURE = ("verified Concordium account; the holder's identity is not on chain and can be "
              "disclosed only to an authority, through the identity provider and anonymity revokers")


@dataclass
class Report:
    seq: int | None = None
    anchored_at: str | None = None
    tx: str | None = None
    owner: str | None = None
    answers: str | None = None
    why: str = ""
    signer: str | None = None
    operators: list[dict] = field(default_factory=list)
    checks: list[tuple[str, bool, str]] = field(default_factory=list)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, ok, detail))
        return ok

    def as_dict(self) -> dict:
        return {"seq": self.seq, "anchored_at": self.anchored_at, "tx": self.tx,
                "owner": self.owner, "answers": self.answers, "why": self.why,
                "signer": self.signer, "operators": self.operators,
                "checks": [{"check": n, "ok": ok, "detail": d} for n, ok, d in self.checks]}


def revoked_at(revocation: dict, key: str, owner: str, cis8: dict) -> str:
    """The time the owner revoked `key` on CIS-8, from a transaction read by read-revocation.mjs.

    Refuses anything else: another sender, another contract, or no ExternalKeyRevoked event
    naming this key."""
    if revocation.get("sender") != owner:
        raise AnchorError(f"the revocation was sent by {revocation.get('sender')}, "
                          f"not by the owner {owner}")
    forms = {key, _uncompressed_tail(key)} - {None}
    for update in revocation.get("updates", []):
        contract = update.get("contract", {})
        if (str(contract.get("index")), str(contract.get("subindex"))) != (
                str(cis8["index"]), str(cis8["subindex"])):
            continue
        for log in update.get("logs", []):
            log = log.lower()
            if log.startswith(EXTERNAL_KEY_REVOKED) and any(f in log for f in forms):
                return revocation["time"]
    raise AnchorError("this transaction is not the CIS-8 revocation of the key that signed")


def _uncompressed_tail(key: str) -> str | None:
    """x coordinate alone: present in the event whichever form the contract logs the key in."""
    return key[2:] if len(key) == 66 else None


def _operators(store: Store, seq: int) -> list[dict]:
    out = []
    for e in store.journal()[:seq]:
        out.append({"seq": e["seq"], "time": e.get("time"),
                    "action": e.get("type") or e.get("action"),
                    "change": e.get("change"), "operator": e.get("operator")})
    return out


def investigate(registry: Registry, store: Store, read: dict, badge: str,
                revocation: dict | None = None) -> Report:
    r = Report(anchored_at=read.get("time"), tx=read.get("tx"))
    record = registry.call("agent_by_token_address", token_address=badge) or {}
    r.owner = record.get("owner_account")
    if not r.check("agent", bool(r.owner), f"badge {badge}, token {record.get('token_id')}, "
                                             f"owner {r.owner}" if r.owner else "not registered"):
        r.why = "no registered agent behind this badge"
        return r

    c = decode(read["data_hex"])
    r.seq, r.signer = c["seq"], c["signer"]
    result = audit(store, read["data_hex"], read.get("sender"), r.owner)
    if not r.check("journal and anchor", result["ok"], result["reason"]):
        r.why = "the journal contradicts the chain: the record itself is disputed"
        return r
    r.check("anchored by the owner", True, f"sender {read.get('sender')}")
    r.operators = _operators(store, r.seq)

    if c["agent"] != badge:
        r.check("agent named in the anchor", False, f"the anchor names {c['agent']}")
        r.why = "the anchor is about another agent"
        return r
    if r.signer is None:
        r.check("signed by the agent", False, "v1 anchor, unsigned")
        r.answers = r.owner
        r.why = ("the owner anchored this record; nothing on chain shows the agent produced it "
                 "(unsigned v1 anchor)")
        return r
    r.check("signed by the agent", True, f"key {r.signer[:12]}…")

    current = compress(((record.get("external_reference") or {}).get("key") or {})
                       .get("public_key_hex") or "00" * 33)
    binding = registry.owner_of_key({"namespace": "eip155:1", "key_type": "secp256k1-compressed",
                                     "public_key_hex": r.signer})
    if binding and binding.get("status", "Active") == "Active":
        bound_to = binding.get("owner")
        if not r.check("key binding (CIS-8)", bound_to == r.owner, f"bound to {bound_to}"):
            r.why = "the signing key belongs to another account: not this owner's agent"
            return r
        which = "the agent's current key" if r.signer == current else "a key still bound"
        r.answers = r.owner
        r.why = f"signed by {which}, bound to the owner's verified account"
        return r

    if revocation is None:
        r.check("key binding (CIS-8)", False, "no active binding: the key was revoked")
        r.why = ("undetermined: the signing key is no longer bound; give its revocation "
                 "transaction (--revocation) to know whether the anchor came before it")
        return r
    try:
        cis8 = registry.contract_info()["cis8_contract"]
        when = revoked_at(revocation, r.signer, r.owner, cis8)
    except (AnchorError, IdentityError, KeyError) as exc:
        r.check("key revocation", False, str(exc))
        r.why = "the revocation given does not concern this key and owner"
        return r
    if not r.anchored_at or not _before(r.anchored_at, when):
        r.check("key revocation", False, f"revoked at {when}, anchored at {r.anchored_at}")
        r.why = ("signed after the owner revoked the key (a leaked key): the owner does not "
                 "answer for it")
        return r
    r.check("key revocation", True, f"revoked at {when}, after the anchor")
    r.answers = r.owner
    r.why = "signed while the key was bound to the owner; revoked only afterwards"
    return r


def _before(a: str, b: str) -> bool:
    return datetime.fromisoformat(a) < datetime.fromisoformat(b)


def render(r: Report) -> str:
    lines = [f"Incident review: journal entry {r.seq}, anchored {r.anchored_at}"
             + (f" (tx {r.tx[:12]}…)" if r.tx else "")]
    for name, ok, detail in r.checks:
        lines.append(f"  [{'ok' if ok else 'FAIL'}] {name}: {detail}")
    for o in r.operators:
        if o["seq"] == r.seq:
            lines.append(f"Change approved by: {o['operator']} "
                         f"({o['action']} {o['change']}, {o['time']})")
    if r.answers:
        lines.append(f"ANSWERS FOR THE AGENT: {r.answers}")
        lines.append(f"  {DISCLOSURE}")
    else:
        lines.append("NOBODY ATTRIBUTED.")
    lines.append(f"  {r.why}")
    return "\n".join(lines)
