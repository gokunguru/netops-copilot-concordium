"""Agent key, CIS-8 proof and registry client, against a fake Agent Registry MCP server."""

import json
import os

import httpx
import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from netops_concordium import cli as concordium
from netops_concordium.identity import (
    AgentKey,
    IdentityError,
    challenge_bytes,
    recover_public_key,
    verify_challenge,
)
from netops_concordium.registry import Registry, RegistryError

ACCOUNT = "39mXb6yXvWkhm39ZnoAnzt3VEEdpezuPkyQxMhkUuarDUJNjd1"
PREFIX = b"CIS-8/v1/canonical"


class FakeRegistry:
    """Answers like the hosted server: JSON-RPC, tool result as JSON text in content[0]."""

    def __init__(self, bytes_for=None, error_tool=None) -> None:
        self.calls = []
        self.bytes_for = bytes_for
        self.error_tool = error_tool
        self.bindings = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name, args = body["params"]["name"], body["params"]["arguments"]
        self.calls.append((name, args))
        if name == self.error_tool:
            return self._reply(body, "unknown account", error=True)
        if name == "build_cis8_canonical_bytes":
            data = (self.bytes_for(args) if self.bytes_for else
                    PREFIX + args["concordium_account"].encode()
                    + bytes.fromhex(args["external_public_key_hex"]))
            out = {"network": args["network"], "bytes_hex": data.hex()}
        elif name == "build_cis8_register":
            self.bindings[args["external_key"]["public_key_hex"]] = args["sender"]
            out = {"payload": "sign-ready", "sender": args["sender"], "proof": args["proof"]}
        elif name == "owner_of_key":
            owner = self.bindings.get(args["external_key"]["public_key_hex"])
            out = {"account": owner, "active": True} if owner else None
        elif name == "check_badge":
            out = {"id": args["id"], "verified": True}
        else:
            out = {"network": args["network"], "cis8004_contract": {"index": 12802}}
        return self._reply(body, json.dumps(out))

    @staticmethod
    def _reply(body, text, error=False):
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {
            "content": [{"type": "text", "text": text}], "isError": error}})

    def registry(self, network="testnet") -> Registry:
        return Registry(network, client=httpx.Client(transport=httpx.MockTransport(self.handler)))


@pytest.fixture
def keypath(tmp_path, monkeypatch):
    path = tmp_path / "secrets" / "agent.key"
    monkeypatch.setenv("NETOPS_AGENT_KEY_FILE", str(path))
    monkeypatch.setenv("NETOPS_STATE_DIR", str(tmp_path / "state"))
    return path


@pytest.fixture
def fake(monkeypatch):
    server = FakeRegistry()
    monkeypatch.setattr(concordium, "Registry", lambda network=None: server.registry(
        network or "testnet"))
    return server


# --- the key -------------------------------------------------------------------------------

def test_key_is_created_once_private_and_reloads(keypath):
    key = AgentKey.create(keypath)
    assert oct(keypath.stat().st_mode & 0o777) == "0o600"
    assert AgentKey.load().address == key.address
    assert key.public_key_hex.startswith("04") and len(key.public_key_hex) == 130
    with pytest.raises(IdentityError, match="already exists"):
        AgentKey.create(keypath)


def test_key_refused_inside_state_dir_or_readable_by_others(tmp_path, keypath):
    with pytest.raises(IdentityError, match="inside the state directory"):
        AgentKey.create(tmp_path / "state" / "agent.key", tmp_path / "state")
    AgentKey.create(keypath)
    os.chmod(keypath, 0o644)
    with pytest.raises(IdentityError, match="readable by other users"):
        AgentKey.load()


def test_key_missing_or_malformed_or_unset(tmp_path, keypath, monkeypatch):
    with pytest.raises(IdentityError, match="no agent key"):
        AgentKey.load()
    keypath.parent.mkdir(parents=True)
    keypath.write_text("not hex")
    os.chmod(keypath, 0o600)
    with pytest.raises(IdentityError, match="not a hex private key"):
        AgentKey.load()
    with pytest.raises(IdentityError, match="32 bytes"):
        AgentKey(b"short")
    monkeypatch.delenv("NETOPS_AGENT_KEY_FILE")
    with pytest.raises(IdentityError, match="NETOPS_AGENT_KEY_FILE"):
        AgentKey.load()


def test_personal_sign_is_standard_eip191(keypath):
    """Any Ethereum tool must recover the agent's address from its signature."""
    key = AgentKey.create(keypath)
    sig = key.personal_sign(b"hello")
    assert Account.recover_message(encode_defunct(primitive=b"hello"),
                                   signature=bytes.fromhex(sig)) == key.address
    assert recover_public_key(b"hello", sig) == key.public_key_hex


def test_challenge_proves_the_key_and_only_for_that_nonce(keypath):
    key = AgentKey.create(keypath)
    sig = key.sign_challenge("nonce-42")
    assert verify_challenge("nonce-42", sig, key.public_key_hex)
    assert not verify_challenge("nonce-43", sig, key.public_key_hex)
    assert not verify_challenge("nonce-42", "00" * 65, key.public_key_hex)
    assert not verify_challenge("nonce-42", "zz", key.public_key_hex)
    # A challenge signature is not a signature over the bare nonce (no cross-protocol replay)
    assert recover_public_key(b"nonce-42", sig) != key.public_key_hex
    with pytest.raises(IdentityError):
        challenge_bytes("")


# --- CIS-8 binding -------------------------------------------------------------------------

def test_bind_signs_canonical_bytes_and_returns_payload(keypath):
    key = AgentKey.create(keypath)
    server = FakeRegistry()
    payload = concordium.bind(key, ACCOUNT, server.registry())
    assert payload["sender"] == ACCOUNT
    canon = PREFIX + ACCOUNT.encode() + bytes.fromhex(key.public_key_hex)
    assert recover_public_key(canon, payload["proof"]["signature_hex"]) == key.public_key_hex
    assert payload["proof"]["scheme"] == "ethereum-personal-sign"
    # Every call names the network: the hosted server defaults to mainnet
    assert {args["network"] for _, args in server.calls} == {"testnet"}


@pytest.mark.parametrize("forged", [
    lambda a: b"not-cis8" + bytes.fromhex(a["external_public_key_hex"]),
    lambda a: PREFIX + b"some other key",
])
def test_bind_refuses_bytes_that_are_not_this_keys_cis8_proof(keypath, forged):
    key = AgentKey.create(keypath)
    server = FakeRegistry(bytes_for=forged)
    with pytest.raises(RegistryError, match="refusing to sign"):
        concordium.bind(key, ACCOUNT, server.registry())
    assert [name for name, _ in server.calls] == ["build_cis8_canonical_bytes"]


def test_registry_errors_are_reported(monkeypatch):
    with pytest.raises(RegistryError, match="unknown account"):
        FakeRegistry(error_tool="check_badge").registry().check_badge("x")
    with pytest.raises(RegistryError, match="unknown network"):
        Registry("moonnet")

    def down(request):
        raise httpx.ConnectError("no route")
    with pytest.raises(RegistryError, match="did not answer"):
        Registry(client=httpx.Client(transport=httpx.MockTransport(down))).contract_info()

    def rpc_error(request):
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                         "error": {"message": "no such tool"}})
    with pytest.raises(RegistryError, match="no such tool"):
        Registry(client=httpx.Client(transport=httpx.MockTransport(rpc_error))).contract_info()
    null = Registry(client=httpx.Client(transport=httpx.MockTransport(
        lambda r: FakeRegistry._reply(json.loads(r.content), "null"))))
    with pytest.raises(RegistryError, match="unexpected answer"):
        null.canonical_bytes(ACCOUNT, {"namespace": "n", "key_type": "t", "public_key_hex": "04"},
                             "s")


# --- CLI ------------------------------------------------------------------------------------

def test_cli_key_bind_whois_badge_info(keypath, fake, tmp_path, capsys):
    assert concordium.main(["key", "init"]) == 0
    assert "mode 600" in capsys.readouterr().out
    assert concordium.main(["key", "show"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["key_type"] == "secp256k1-uncompressed"

    assert concordium.main(["whois"]) == 3  # not bound yet
    assert "No active CIS-8 binding" in capsys.readouterr().out

    out = tmp_path / "cis8.json"
    assert concordium.main(["bind", "--account", ACCOUNT, "--out", str(out)]) == 0
    assert json.loads(out.read_text())["sender"] == ACCOUNT
    capsys.readouterr()

    assert concordium.main(["whois"]) == 0
    assert json.loads(capsys.readouterr().out)["account"] == ACCOUNT
    assert concordium.main(["whois", "--public-key", "0x" + shown["public_key_hex"]]) == 0
    capsys.readouterr()

    assert concordium.main(["bind", "--account", ACCOUNT]) == 0
    assert json.loads(capsys.readouterr().out)["sender"] == ACCOUNT
    assert concordium.main(["badge", "abc"]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True
    assert concordium.main(["--network", "testnet", "info"]) == 0
    assert json.loads(capsys.readouterr().out)["cis8004_contract"]["index"] == 12802


def test_cli_refusals_exit_2(keypath, fake, capsys):
    assert concordium.main(["key", "show"]) == 2
    assert "Refused: no agent key" in capsys.readouterr().err
    assert concordium.main(["key", "init"]) == 0
    assert concordium.main(["key", "init"]) == 2
    assert "already exists" in capsys.readouterr().err
