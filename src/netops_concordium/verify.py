"""Client side: may this agent touch my network?

Before it hands an agent access, the client checks four things, each against the chain or the
agent itself, never against what the agent says about itself:

1. the badge is valid: the agent is registered (CIS-8004), Active, and its card is the one pinned;
2. the agent's key is still bound to the owner's verified Concordium account (CIS-8, not revoked);
3. the agent is live and holds that key: it signs a fresh challenge, and the signature recovers to
   the bound key;
4. the owner on the badge and the owner of the key are the same account.

Access is granted only if every check passes. The verdict lists each check, so a refusal says
exactly why.
"""

import json
import secrets
from dataclasses import dataclass, field

import httpx

from netops_concordium.identity import IdentityError, challenge_bytes, compress, recover_public_key
from netops_concordium.registry import Registry, RegistryError


@dataclass
class Verdict:
    token_address: str
    granted: bool = False
    owner: str | None = None
    agent_key: str | None = None
    checks: list[tuple[str, bool, str]] = field(default_factory=list)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append((name, ok, detail))
        return ok

    def as_dict(self) -> dict:
        return {"token_address": self.token_address, "granted": self.granted,
                "owner": self.owner, "agent_key": self.agent_key,
                "checks": [{"check": n, "ok": ok, "detail": d} for n, ok, d in self.checks]}


def new_challenge(token_address: str) -> str:
    """A fresh nonce bound to the badge being checked, so an answer cannot be reused elsewhere."""
    return f"{token_address}:{secrets.token_hex(16)}"


def ask_agent(agent_url: str, challenge: str, client: httpx.Client | None = None) -> str:
    """Sends the challenge to the agent and returns its signature (hex)."""
    client = client or httpx.Client(timeout=15)
    try:
        resp = client.post(agent_url.rstrip("/") + "/challenge", json={"challenge": challenge})
        resp.raise_for_status()
        return resp.json()["signature"]
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        raise IdentityError(f"the agent did not answer the challenge ({exc})") from exc


def verify_agent(registry: Registry, token_address: str, answer) -> Verdict:
    """answer(challenge) -> signature hex: how the agent is reached (HTTP in practice)."""
    v = Verdict(token_address)
    try:
        badge = registry.check_badge(token_address)
    except RegistryError as exc:
        v.check("badge", False, str(exc))
        return v
    issues = "; ".join(i.get("message", "") for i in badge.get("issues", []))
    if not v.check("badge", bool(badge.get("badge_valid")),
                   "valid, card hash matches the chain" if badge.get("badge_valid")
                   else issues or "invalid"):
        return v

    record = registry.call("agent_by_token_address", token_address=token_address) or {}
    v.owner = record.get("owner_account")
    key = ((record.get("external_reference") or {}).get("key") or {})
    if not v.check("agent record", record.get("status") == "Active" and bool(key),
                   f"token {record.get('token_id')}, owner {v.owner}"):
        return v
    v.agent_key = compress(key["public_key_hex"])

    binding = registry.owner_of_key(key)
    bound_to = (binding or {}).get("owner")
    if not v.check("key binding (CIS-8)",
                   bool(binding) and binding.get("status") == "Active" and bound_to == v.owner,
                   f"bound to {bound_to}" if binding else "no active binding: key revoked?"):
        return v

    challenge = new_challenge(token_address)
    try:
        signature = answer(challenge)
        signer = compress(recover_public_key(challenge_bytes(challenge), signature))
    except IdentityError as exc:
        v.check("challenge", False, str(exc))
        return v
    if not v.check("challenge", signer == v.agent_key,
                   "signed by the bound key" if signer == v.agent_key
                   else f"signed by another key ({signer[:12]}…)"):
        return v

    v.granted = True
    return v


def render(v: Verdict) -> str:
    lines = [f"Agent {v.token_address}"]
    for name, ok, detail in v.checks:
        lines.append(f"  [{'ok' if ok else 'FAIL'}] {name}: {detail}")
    if v.granted:
        lines.append(f"ACCESS GRANTED: a verified human ({v.owner}) answers for this agent.")
    else:
        lines.append("ACCESS REFUSED.")
    return "\n".join(lines)


def to_json(v: Verdict) -> str:
    return json.dumps(v.as_dict(), indent=2)
