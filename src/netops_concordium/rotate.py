"""Replacing the agent's key, for instance after a leak.

Order matters, and it puts the old key out of trust first:

1. revoke   the old key's CIS-8 binding: from this transaction on, nothing it signs passes
            `verify` (the agent is unavailable until step 3, which is the point after a leak);
2. bind     the new key to the same verified account (CIS-8, proven by the new key);
3. point    the agent (CIS-8004 setExternalReference) at the new key;
4. promote  the new key file locally, rebuild the Agent Card, push it and pin its hash.

The old key file is kept, renamed and private, for audit; destroying it is the operator's call.
Each step is a separate sign-ready payload, so a failure leaves a clear point to resume from.
"""

import datetime
import json
import os
from pathlib import Path

from netops_concordium.identity import AgentKey, IdentityError, compress, key_file
from netops_concordium.registry import Registry, RegistryError


def next_key_path(current: Path) -> Path:
    return current.with_name(current.name + ".next")


def prepare(account: str, token_id: int, registry: Registry, bind, out_dir: Path) -> dict:
    """Writes 1-revoke.json, 2-bind.json and 3-reference.json; creates (or resumes) the new key."""
    current = key_file()
    old = AgentKey.load(current)
    binding = registry.owner_of_key(old.external_key())
    if not binding or binding.get("owner") != account or binding.get("status") != "Active":
        raise RegistryError(f"the current key is not actively bound to {account}: "
                            "nothing to rotate (or the revoke already went through)")
    agent = registry.agent_by_reference(registry.cis8_reference(old.compressed_public_key_hex))
    if not agent or str(agent.get("token_id")) != str(token_id):
        raise RegistryError(f"agent {token_id} does not reference the current key")
    if agent.get("owner_account") != account:
        raise RegistryError(f"agent {token_id} is owned by {agent.get('owner_account')}, "
                            f"not {account}")

    path = next_key_path(current)
    new = AgentKey.load(path) if path.exists() else AgentKey.create(path)
    if compress(new.public_key_hex) == old.compressed_public_key_hex:
        raise IdentityError("the new key is the current key")

    out_dir.mkdir(parents=True, exist_ok=True)
    revoke = registry.call("build_cis8_revoke", sender=account,
                           identifier=binding.get("external_key") or old.external_key())
    files = {
        "1-revoke.json": revoke,
        "2-bind.json": bind(new, account, registry),
        "3-reference.json": registry.call(
            "build_set_external_reference", sender=account, token_id=token_id,
            external_reference=registry.cis8_reference(new.compressed_public_key_hex)),
    }
    for name, payload in files.items():
        (out_dir / name).write_text(json.dumps(payload, indent=2) + "\n")
    return {"old": old.address, "new": new.address, "new_key_file": str(path),
            "files": [str(out_dir / n) for n in files]}


def promote(now: datetime.datetime | None = None) -> tuple[Path, Path]:
    """Makes the new key the agent key; keeps the old one, renamed, for audit."""
    current = key_file()
    path = next_key_path(current)
    if not path.exists():
        raise IdentityError(f"no new key at {path}: run key rotate first")
    AgentKey.load(path)  # refuses a malformed or world-readable file
    stamp = (now or datetime.datetime.now(datetime.UTC)).strftime("%Y%m%dT%H%M%SZ")
    retired = current.with_name(f"{current.name}.retired-{stamp}")
    os.replace(current, retired)
    os.replace(path, current)
    return current, retired
