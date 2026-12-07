"""Agent key, CIS-8 proof and registry client, against a fake Agent Registry MCP server."""

import hashlib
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
    compress,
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
        self.agents = {}
        self.served = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":  # the served Agent Card
            if self.served is None:
                return httpx.Response(404)
            return httpx.Response(200, content=self.served)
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
            out = {"owner": owner, "account": owner, "status": "Active"} if owner else None
        elif name == "build_agent_card":
            card = json.dumps({"name": args["name"], "url": args["agent_uri"],
                               "owner": args["owner_account"], "token": args["token_id"],
                               "ref": args["external_reference"]}, indent=2)
            out = {"agent_card_json": card,
                   "metadata_hash_hex": hashlib.sha256(card.encode()).hexdigest()}
        elif name == "build_register":
            key = args["external_reference"]["key"]["public_key_hex"]
            self.agents[key] = {"token_id": 7, "owner": args["sender"]}
            out = {"receive_name": "CIS-8004.register", "sender": args["sender"],
                   "uri": args["agent_uri"], "hash": args["metadata_hash_hex"],
                   "ref": args["external_reference"]}
        elif name == "agent_by_external_reference":
            out = self.agents.get(args["external_reference"]["key"]["public_key_hex"])
        elif name == "build_set_agent_uri":
            out = {"receive_name": "CIS-8004.setAgentURI", "token_id": args["token_id"],
                   "hash": args["metadata_hash_hex"], "sender": args["sender"]}
        elif name == "check_badge":
            out = {"id": args["id"], "verified": True}
        else:
            out = {"network": args["network"], "cis8004_contract": {"index": 12802},
                   "cis8_contract": {"index": 12801, "subindex": 0}}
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


# --- compressed keys ------------------------------------------------------------------------

def test_compress_matches_the_form_cis8_stores(keypath):
    key = AgentKey.create(keypath)
    assert compress(key.public_key_hex) == key.compressed_public_key_hex
    assert compress("0x" + key.compressed_public_key_hex.upper()) == key.compressed_public_key_hex
    # The binding returned on testnet for Kamil's agent key, from its uncompressed form
    assert compress("0478c854512bc9048fca809d7b17d8e1d872a5b67e4fca3e003751b22fe2815c9f"
                    "c04f21f1ee55501243dbe16bf015f438bb861f2bb3f987b5e0a34d79af8a2008") == (
        "0278c854512bc9048fca809d7b17d8e1d872a5b67e4fca3e003751b22fe2815c9f")
    with pytest.raises(IdentityError, match="not a secp256k1 public key"):
        compress("04abcd")


# --- Agent Card, registration, pin -----------------------------------------------------------

SPEC = {"name": "NetOps Copilot", "description": "d", "version": "1.0.0", "skills": [],
        "agent_uri": "https://example.org/agent-card.json"}


def test_card_register_agent_pin(keypath, fake, tmp_path, capsys):
    spec, card = tmp_path / "spec.json", tmp_path / "agent" / "card.json"
    spec.write_text(json.dumps(SPEC))
    assert concordium.main(["key", "init"]) == 0
    key = AgentKey.load()
    capsys.readouterr()

    # The card is written byte for byte, with the hash the registry reported
    assert concordium.main(["card", "--account", ACCOUNT, "--spec", str(spec),
                            "--out", str(card)]) == 0
    assert hashlib.sha256(card.read_bytes()).hexdigest() in capsys.readouterr().out
    assert json.loads(card.read_bytes())["ref"]["identifier"] == key.address

    # Registration refused until the key is bound, then until the card is served
    assert concordium.main(["register", "--account", ACCOUNT, "--card", str(card)]) == 2
    assert "not actively bound" in capsys.readouterr().err
    assert concordium.main(["bind", "--account", ACCOUNT]) == 0
    assert concordium.main(["register", "--account", ACCOUNT, "--card", str(card)]) == 2
    assert "cannot fetch" in capsys.readouterr().err
    fake.served = b"an older card"
    assert concordium.main(["register", "--account", ACCOUNT, "--card", str(card)]) == 2
    assert "does not serve" in capsys.readouterr().err

    fake.served = card.read_bytes()
    assert concordium.main(["agent"]) == 3
    out = tmp_path / "register.json"
    assert concordium.main(["register", "--account", ACCOUNT, "--card", str(card),
                            "--out", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload["hash"] == hashlib.sha256(card.read_bytes()).hexdigest()
    assert payload["ref"]["key"] == {"namespace": "eip155:1", "key_type": "secp256k1-compressed",
                                     "public_key_hex": key.compressed_public_key_hex}
    assert payload["ref"]["contract_address"] == {"index": 12801, "subindex": 0}
    capsys.readouterr()

    # Found by its bound key; a second registration is refused
    assert concordium.main(["agent"]) == 0
    assert json.loads(capsys.readouterr().out)["token_id"] == 7
    assert concordium.main(["register", "--account", ACCOUNT, "--card", str(card)]) == 2
    assert "already registered" in capsys.readouterr().err

    # The card rebuilt with the token id must be pushed before it is pinned
    assert concordium.main(["card", "--account", ACCOUNT, "--token-id", "7", "--spec", str(spec),
                            "--out", str(card)]) == 0
    assert json.loads(card.read_bytes())["token"] == 7
    assert concordium.main(["pin", "--account", ACCOUNT, "--token-id", "7",
                            "--card", str(card)]) == 2
    fake.served = card.read_bytes()
    capsys.readouterr()
    assert concordium.main(["pin", "--account", ACCOUNT, "--token-id", "7",
                            "--card", str(card)]) == 0
    pinned = json.loads(capsys.readouterr().out)
    assert pinned["token_id"] == 7
    assert pinned["hash"] == hashlib.sha256(card.read_bytes()).hexdigest()


def test_card_refuses_a_hash_that_does_not_match_its_bytes(keypath, monkeypatch, tmp_path):
    key = AgentKey.create(keypath)
    server = FakeRegistry()
    registry = server.registry()
    monkeypatch.setattr(registry, "agent_card",
                        lambda *a, **k: {"agent_card_json": "{}", "metadata_hash_hex": "00" * 32})
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    with pytest.raises(RegistryError, match="does not match"):
        concordium.build_card(key, ACCOUNT, registry, spec, tmp_path / "c.json", None)
