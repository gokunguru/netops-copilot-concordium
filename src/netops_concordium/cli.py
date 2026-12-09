"""netops-concordium: the agent's identity on the Concordium Agent Registry.

  key init                 create the agent key (once)
  key show                 its Ethereum address and public key
  key rotate --account ACCOUNT --token-id N
                           new key + the 3 sign-ready payloads: revoke old, bind new, point agent
  key promote              after the 3 transactions: the new key becomes the agent key
  bind --account ACCOUNT   prove the key to CIS-8 and print the sign-ready registration
  whois [--public-key HEX] the Concordium account a key is bound to (default: this agent)
  card --account ACCOUNT [--token-id N]
                           build the Agent Card from agent/spec.json (with the token id once minted)
  register --account ACCOUNT
                           check the card is pushed, then print the sign-ready CIS-8004 registration
  agent                    the registry record of this agent (found by its CIS-8 bound key)
  pin --account ACCOUNT --token-id N
                           check the new card is pushed, then print the sign-ready setAgentURI
  serve [--port 8731]      agent side: answer clients' challenges with the agent key
  verify BADGE --agent URL client side: check badge, key binding and a live challenge, then
                           grant or refuse access (exit 0 granted, 4 refused)
  anchor --account ACCOUNT --badge BADGE
                           the agent signs the journal head; print the sign-ready RegisterData
                           that writes it on chain from the owner's account
  audit FILE|-             check the journal today against an anchor read from chain
                           (node scripts/read-anchor.mjs TX | netops-concordium audit -)
  incident FILE|- --badge BADGE [--revocation FILE]
                           after an incident: who answers for the agent, who approved the change
                           (exit 0 attributed, 5 not)
  badge ID                 check a Verified by Concordium badge (token address or account)
  info                     registry contracts on the selected network
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from netops_copilot import changes
from netops_copilot.changes import ChangeError

from netops_concordium.anchor import AnchorError
from netops_concordium.identity import (
    KEY_TYPE,
    NAMESPACE,
    PROOF_SCHEME,
    AgentKey,
    IdentityError,
    compress,
    describe,
    key_file,
    recover_public_key,
)
from netops_concordium.registry import Registry, RegistryError


def _print(data) -> None:
    print(json.dumps(data, indent=2) if not isinstance(data, str) else data)


def bind(key: AgentKey, account: str, registry: Registry) -> dict:
    """Signs the CIS-8 canonical bytes with the agent key and returns the sign-ready payload.

    The signature is checked locally before anything is returned: a proof that would not
    recover to this key is never handed to the wallet.
    """
    data = registry.canonical_bytes(account, key.external_key(), PROOF_SCHEME)
    if not data.startswith(b"CIS-8/v1/canonical"):
        raise RegistryError("the canonical bytes do not carry the CIS-8 prefix: refusing to sign")
    if key.public_key_hex not in data.hex():
        raise RegistryError("the canonical bytes do not name this agent's key: refusing to sign")
    signature = key.personal_sign(data)
    if recover_public_key(data, signature) != key.public_key_hex:
        raise IdentityError("the CIS-8 proof does not recover to the agent key")
    return registry.cis8_register(account, key.external_key(), PROOF_SCHEME, signature)


DEFAULT_SPEC = Path("agent/spec.json")
DEFAULT_CARD = Path("agent/agent-card.json")


def _write(payload: dict, out: Path | None, what: str, registry: Registry) -> None:
    text = json.dumps(payload, indent=2)
    if out:
        out.write_text(text + "\n")
        print(f"Sign-ready {what} written to {out} ({registry.network}). "
              f"Submit it with: node scripts/submit.mjs {out}")
    else:
        print(text)


def build_card(key: AgentKey, account: str, registry: Registry, spec_path: Path,
               card_path: Path, token_id: int | None) -> str:
    """Writes the Agent Card byte for byte as the registry built it; returns its SHA-256."""
    spec = json.loads(spec_path.read_text())
    out = registry.agent_card(spec, account, key.address, token_id)
    data = out["agent_card_json"].encode()
    digest = hashlib.sha256(data).hexdigest()
    if digest != out["metadata_hash_hex"]:
        raise RegistryError("the card hash the registry reports does not match its bytes")
    card_path.parent.mkdir(parents=True, exist_ok=True)
    card_path.write_bytes(data)
    return digest


def pushed_card(card_path: Path, registry: Registry) -> tuple[str, str]:
    """(agent_uri, hash) once the card served at its URL is exactly the local one."""
    data = card_path.read_bytes()
    uri = json.loads(data)["url"]
    local = hashlib.sha256(data).hexdigest()
    served = registry.served_hash(uri)
    if served != local:
        raise RegistryError(f"{uri} does not serve {card_path} yet (hash {served[:12]}… vs "
                            f"{local[:12]}…): commit and push the card, wait a minute, retry")
    return uri, local


def check_bound(key: AgentKey, account: str, registry: Registry) -> None:
    owner = registry.owner_of_key(key.external_key())
    if not owner or owner.get("owner") != account or owner.get("status") != "Active":
        raise RegistryError(f"the agent key is not actively bound to {account}: run bind first")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="netops-concordium", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", choices=["devnet", "testnet", "mainnet"], default=None,
                   help="default: $NETOPS_CONCORDIUM_NETWORK or testnet")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("key").add_subparsers(dest="action", required=True)
    k.add_parser("init")
    k.add_parser("show")
    kr = k.add_parser("rotate")
    kr.add_argument("--account", required=True)
    kr.add_argument("--token-id", type=int, required=True)
    kr.add_argument("--out-dir", type=Path, default=Path("rotation"))
    k.add_parser("promote")
    b = sub.add_parser("bind")
    b.add_argument("--account", required=True, help="your verified Concordium account")
    b.add_argument("--out", type=Path, help="write the sign-ready payload to this file")
    w = sub.add_parser("whois")
    w.add_argument("--public-key", help="uncompressed key (04...); default: this agent's key")
    c = sub.add_parser("card")
    c.add_argument("--account", required=True)
    c.add_argument("--token-id", type=int, default=None)
    c.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    c.add_argument("--out", type=Path, default=DEFAULT_CARD)
    r = sub.add_parser("register")
    r.add_argument("--account", required=True)
    r.add_argument("--card", type=Path, default=DEFAULT_CARD)
    r.add_argument("--out", type=Path)
    sub.add_parser("agent")
    n = sub.add_parser("pin")
    n.add_argument("--account", required=True)
    n.add_argument("--token-id", type=int, required=True)
    n.add_argument("--card", type=Path, default=DEFAULT_CARD)
    n.add_argument("--out", type=Path)
    s_ = sub.add_parser("serve")
    s_.add_argument("--host", default="127.0.0.1")
    s_.add_argument("--port", type=int, default=8731)
    v = sub.add_parser("verify")
    v.add_argument("badge", help="the agent's badge (CIS-2 token address)")
    v.add_argument("--agent", required=True, help="where the agent answers, e.g. http://127.0.0.1:8731")
    v.add_argument("--json", action="store_true")
    a = sub.add_parser("anchor")
    a.add_argument("--account", required=True)
    a.add_argument("--badge", required=True)
    a.add_argument("--out", type=Path)
    u = sub.add_parser("audit")
    u.add_argument("anchor", help="JSON from scripts/read-anchor.mjs, or - for stdin")
    u.add_argument("--badge", help="also check the anchor was written by this agent's owner")
    i = sub.add_parser("incident")
    i.add_argument("anchor", help="JSON from scripts/read-anchor.mjs, or - for stdin")
    i.add_argument("--badge", required=True, help="the agent's badge (CIS-2 token address)")
    i.add_argument("--revocation", type=Path,
                   help="JSON from scripts/read-revocation.mjs, if the signing key was revoked")
    i.add_argument("--json", action="store_true")
    g = sub.add_parser("badge")
    g.add_argument("id", help="badge token address or Concordium account")
    sub.add_parser("info")
    args = p.parse_args(argv)

    try:
        if args.cmd == "key" and args.action == "rotate":
            from netops_concordium.rotate import prepare
            registry = Registry(args.network)
            done = prepare(args.account, args.token_id, registry, bind, args.out_dir)
            print(f"New agent key {done['new']} at {done['new_key_file']} (mode 600); "
                  f"the current key {done['old']} stays in use until promote.\n"
                  "Submit in this order, then promote:")
            for f in done["files"]:
                print(f"  node scripts/submit.mjs {f}")
            print("  netops-concordium key promote\n"
                  f"  netops-concordium card --account {args.account} --token-id {args.token_id}"
                  "  # then commit, push, pin and submit the pin")
            return 0
        if args.cmd == "key" and args.action == "promote":
            from netops_concordium.rotate import promote
            current, retired = promote()
            print(f"{current} is now the new key; the old one is kept at {retired} for audit.")
            _print(describe(AgentKey.load()))
            return 0
        if args.cmd == "key":
            if args.action == "init":
                key = AgentKey.create(key_file(), changes.Store().root)
                print(f"Agent key created at {key_file()} (mode 600). Keep it out of the repo.")
            else:
                key = AgentKey.load()
            _print(describe(key))
            return 0
        if args.cmd == "serve":
            from netops_concordium.serve import serve
            serve(AgentKey.load(), args.host, args.port)
            return 0
        if args.cmd == "anchor":
            from netops_concordium.anchor import payload
            network = args.network or Registry().network
            p = payload(changes.Store(), args.badge, args.account, network, AgentKey.load())
            print(f"Journal entry {p['commitment']['seq']}, head {p['commitment']['head'][:16]}…, "
                  f"signed by the agent key {p['signer'][:12]}…")
            _write(p, args.out, "RegisterData", Registry(network))
            return 0
        registry = Registry(args.network)
        if args.cmd == "audit":
            from netops_concordium.anchor import audit
            text = sys.stdin.read() if args.anchor == "-" else Path(args.anchor).read_text()
            read = json.loads(text)
            owner = None
            if args.badge:
                owner = (registry.call("agent_by_token_address", token_address=args.badge)
                         or {}).get("owner_account")
            result = audit(changes.Store(), read["data_hex"], read.get("sender"), owner)
            if read.get("time"):
                result["anchored_at"] = read["time"]
            _print(result)
            return 0 if result["ok"] else 5
        if args.cmd == "incident":
            from netops_concordium.incident import investigate, render
            text = sys.stdin.read() if args.anchor == "-" else Path(args.anchor).read_text()
            revocation = json.loads(args.revocation.read_text()) if args.revocation else None
            report = investigate(registry, changes.Store(), json.loads(text), args.badge,
                                 revocation)
            print(json.dumps(report.as_dict(), indent=2) if args.json else render(report))
            return 0 if report.answers else 5
        if args.cmd == "verify":
            from netops_concordium.verify import ask_agent, render, to_json, verify_agent
            verdict = verify_agent(registry, args.badge, lambda c: ask_agent(args.agent, c))
            print(to_json(verdict) if args.json else render(verdict))
            return 0 if verdict.granted else 4
        if args.cmd == "bind":
            payload = bind(AgentKey.load(), args.account, registry)
            text = json.dumps(payload, indent=2)
            if args.out:
                args.out.write_text(text + "\n")
                print(f"Sign-ready CIS-8 registration written to {args.out} "
                      f"({registry.network}). Sign and submit it from {args.account}.")
            else:
                print(text)
            return 0
        if args.cmd == "whois":
            ext = ({"namespace": NAMESPACE, "key_type": KEY_TYPE,
                    "public_key_hex": args.public_key.removeprefix("0x").lower()}
                   if args.public_key else AgentKey.load().external_key())
            owner = registry.owner_of_key(ext)
            _print(owner if owner is not None
                   else f"No active CIS-8 binding for this key on {registry.network}.")
            return 0 if owner is not None else 3
        if args.cmd == "card":
            digest = build_card(AgentKey.load(), args.account, registry, args.spec, args.out,
                                args.token_id)
            print(f"Agent Card written to {args.out} (sha256 {digest}). Commit and push it.")
            return 0
        if args.cmd == "register":
            key = AgentKey.load()
            check_bound(key, args.account, registry)
            reference = registry.cis8_reference(key.compressed_public_key_hex)
            if registry.agent_by_reference(reference) is not None:
                raise RegistryError("this agent is already registered: see netops-concordium agent")
            uri, digest = pushed_card(args.card, registry)
            _write(registry.register(args.account, uri, digest, reference), args.out,
                   "CIS-8004 registration", registry)
            return 0
        if args.cmd == "agent":
            key = AgentKey.load()
            found = registry.agent_by_reference(registry.cis8_reference(
                compress(key.public_key_hex)))
            _print(found if found is not None
                   else f"This agent is not registered on {registry.network} yet.")
            return 0 if found is not None else 3
        if args.cmd == "pin":
            uri, digest = pushed_card(args.card, registry)
            _write(registry.set_agent_uri(args.account, args.token_id, uri, digest), args.out,
                   "setAgentURI", registry)
            return 0
        if args.cmd == "badge":
            _print(registry.check_badge(args.id))
            return 0
        _print(registry.contract_info())
        return 0
    except (IdentityError, RegistryError, AnchorError, ChangeError) as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
