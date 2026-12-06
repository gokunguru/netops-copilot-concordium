"""netops-concordium: the agent's identity on the Concordium Agent Registry.

  key init                 create the agent key (once)
  key show                 its Ethereum address and public key
  bind --account ACCOUNT   prove the key to CIS-8 and print the sign-ready registration
  whois [--public-key HEX] the Concordium account a key is bound to (default: this agent)
  badge ID                 check a Verified by Concordium badge (token address or account)
  info                     registry contracts on the selected network
"""

import argparse
import json
import sys
from pathlib import Path

from netops_copilot import changes

from netops_concordium.identity import (
    KEY_TYPE,
    NAMESPACE,
    PROOF_SCHEME,
    AgentKey,
    IdentityError,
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="netops-concordium", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--network", choices=["devnet", "testnet", "mainnet"], default=None,
                   help="default: $NETOPS_CONCORDIUM_NETWORK or testnet")
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("key").add_subparsers(dest="action", required=True)
    k.add_parser("init")
    k.add_parser("show")
    b = sub.add_parser("bind")
    b.add_argument("--account", required=True, help="your verified Concordium account")
    b.add_argument("--out", type=Path, help="write the sign-ready payload to this file")
    w = sub.add_parser("whois")
    w.add_argument("--public-key", help="uncompressed key (04...); default: this agent's key")
    g = sub.add_parser("badge")
    g.add_argument("id", help="badge token address or Concordium account")
    sub.add_parser("info")
    args = p.parse_args(argv)

    try:
        if args.cmd == "key":
            if args.action == "init":
                key = AgentKey.create(key_file(), changes.Store().root)
                print(f"Agent key created at {key_file()} (mode 600). Keep it out of the repo.")
            else:
                key = AgentKey.load()
            _print(describe(key))
            return 0
        registry = Registry(args.network)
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
        if args.cmd == "badge":
            _print(registry.check_badge(args.id))
            return 0
        _print(registry.contract_info())
        return 0
    except (IdentityError, RegistryError) as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
