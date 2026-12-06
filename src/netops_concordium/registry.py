"""Client for the Concordium Agent Registry, through its hosted MCP server.

Only builders and lookups: the server holds no key. Builders return sign-ready payloads that the
operator's Concordium wallet signs and submits. The server defaults to mainnet, so every call
here names the network explicitly (testnet unless NETOPS_CONCORDIUM_NETWORK says otherwise).
"""

import json
import os

import httpx

DEFAULT_URL = "https://agent-registry-mcp.concordium.com/mcp"
NETWORKS = ("devnet", "testnet", "mainnet")


class RegistryError(Exception):
    pass


class Registry:
    def __init__(self, network: str | None = None, url: str | None = None,
                 client: httpx.Client | None = None) -> None:
        self.network = network or os.getenv("NETOPS_CONCORDIUM_NETWORK", "testnet")
        if self.network not in NETWORKS:
            raise RegistryError(f"unknown network '{self.network}', use one of {NETWORKS}")
        self.url = url or os.getenv("NETOPS_REGISTRY_MCP_URL", DEFAULT_URL)
        self.client = client or httpx.Client(timeout=30)
        self._id = 0

    def call(self, tool: str, **arguments):
        """Calls one MCP tool and returns its decoded JSON result (None for a null result)."""
        self._id += 1
        body = {"jsonrpc": "2.0", "id": self._id, "method": "tools/call",
                "params": {"name": tool, "arguments": {"network": self.network, **arguments}}}
        try:
            resp = self.client.post(self.url, json=body, headers={
                "accept": "application/json, text/event-stream"})
            resp.raise_for_status()
            reply = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise RegistryError(f"{tool}: the registry did not answer ({exc})") from exc
        if "error" in reply:
            raise RegistryError(f"{tool}: {reply['error'].get('message', reply['error'])}")
        result = reply.get("result", {})
        text = "".join(c.get("text", "") for c in result.get("content", [])
                       if c.get("type") == "text")
        if result.get("isError"):
            raise RegistryError(f"{tool}: {text or 'refused'}")
        try:
            return json.loads(text) if text else None
        except ValueError:
            return text

    # CIS-8: bind the agent's external key to the operator's Concordium account
    def canonical_bytes(self, account: str, external_key: dict, proof_scheme: str) -> bytes:
        out = self.call("build_cis8_canonical_bytes", concordium_account=account,
                        external_namespace=external_key["namespace"],
                        external_key_namespace=external_key["namespace"],
                        external_key_type=external_key["key_type"],
                        external_public_key_hex=external_key["public_key_hex"],
                        proof_scheme=proof_scheme)
        try:
            return bytes.fromhex(out["bytes_hex"])
        except (TypeError, KeyError, ValueError) as exc:
            raise RegistryError(f"build_cis8_canonical_bytes: unexpected answer {out!r}") from exc

    def cis8_register(self, account: str, external_key: dict, scheme: str,
                      signature_hex: str) -> dict:
        return self.call("build_cis8_register", sender=account, external_key=external_key,
                         proof={"scheme": scheme, "signature_hex": signature_hex})

    def owner_of_key(self, external_key: dict) -> dict | None:
        return self.call("owner_of_key", external_key=external_key)

    def check_badge(self, badge_or_account: str) -> dict:
        return self.call("check_badge", id=badge_or_account)

    def contract_info(self) -> dict:
        return self.call("contract_info")
