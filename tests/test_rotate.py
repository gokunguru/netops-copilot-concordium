"""Key rotation: the old key loses trust first, the agent keeps its identity."""

import json
import os
import stat

import httpx
import pytest

from netops_concordium import cli
from netops_concordium.identity import AgentKey, IdentityError, compress
from netops_concordium.registry import Registry, RegistryError
from netops_concordium.rotate import next_key_path, prepare, promote
from netops_concordium.verify import verify_agent

OWNER = "39mXb6yXvWkhm39ZnoAnzt3VEEdpezuPkyQxMhkUuarDUJNjd1"
OTHER = "3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8"
BADGE = "JyP9WKd3svhjFakV8S1pG"


class Chain:
    """A registry whose state changes only when a payload is 'submitted' with apply()."""

    def __init__(self, key: AgentKey) -> None:
        self.bindings = {key.compressed_public_key_hex: {"owner": OWNER, "status": "Active"}}
        self.agent_key = key.compressed_public_key_hex
        self.agent_owner = OWNER

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name, a = body["params"]["name"], body["params"]["arguments"]
        if name == "contract_info":
            out = {"cis8_contract": {"index": 12801, "subindex": 0}}
        elif name == "owner_of_key":
            k = compress(a["external_key"]["public_key_hex"])
            b = self.bindings.get(k)
            out = dict(b, external_key={"namespace": "eip155:1", "key_type":
                                        "secp256k1-compressed", "public_key_hex": k}) \
                if b and b["status"] == "Active" else None
        elif name == "agent_by_external_reference":
            k = a["external_reference"]["key"]["public_key_hex"]
            out = self._record() if k == self.agent_key else None
        elif name == "agent_by_token_address":
            out = self._record()
        elif name == "check_badge":
            out = {"badge_valid": True}
        elif name == "build_cis8_canonical_bytes":
            out = {"bytes_hex": (b"CIS-8/v1/canonical" + bytes.fromhex(
                a["external_public_key_hex"])).hex()}
        elif name == "build_cis8_register":
            out = {"op": "bind", "key": compress(a["external_key"]["public_key_hex"]),
                   "sender": a["sender"]}
        elif name == "build_cis8_revoke":
            out = {"op": "revoke", "key": compress(a["identifier"]["public_key_hex"]),
                   "sender": a["sender"]}
        elif name == "build_set_external_reference":
            out = {"op": "reference", "key": a["external_reference"]["key"]["public_key_hex"],
                   "token_id": a["token_id"], "sender": a["sender"]}
        else:
            raise AssertionError(name)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {
            "content": [{"type": "text", "text": json.dumps(out)}], "isError": False}})

    def _record(self):
        return {"token_id": "1921", "status": "Active", "owner_account": self.agent_owner,
                "external_reference": {"kind": "Cis8", "key": {
                    "namespace": "eip155:1", "key_type": "secp256k1-compressed",
                    "public_key_hex": self.agent_key}}}

    def apply(self, payload: dict) -> None:
        """What the chain does once the payload is signed and finalized."""
        if payload["op"] == "revoke":
            self.bindings[payload["key"]]["status"] = "Revoked"
        elif payload["op"] == "bind":
            self.bindings[payload["key"]] = {"owner": payload["sender"], "status": "Active"}
        else:
            self.agent_key = payload["key"]

    def registry(self) -> Registry:
        return Registry("testnet", client=httpx.Client(transport=httpx.MockTransport(self.handler)))


@pytest.fixture
def setup(tmp_path, monkeypatch):
    path = tmp_path / "agent.key"
    monkeypatch.setenv("NETOPS_AGENT_KEY_FILE", str(path))
    old = AgentKey.create(path)
    return old, Chain(old), tmp_path


def test_full_rotation_old_key_out_first_then_new_key_in(setup):
    old, chain, tmp = setup
    done = prepare(OWNER, 1921, chain.registry(), cli.bind, tmp / "rotation")
    payloads = [json.loads((tmp / "rotation" / n).read_text())
                for n in ("1-revoke.json", "2-bind.json", "3-reference.json")]
    assert [p["op"] for p in payloads] == ["revoke", "bind", "reference"]
    assert payloads[0]["key"] == old.compressed_public_key_hex
    new = AgentKey.load(next_key_path(tmp / "agent.key"))
    assert payloads[1]["key"] == payloads[2]["key"] == new.compressed_public_key_hex
    assert done["new"] == new.address and done["old"] == old.address

    registry = chain.registry()
    assert verify_agent(registry, BADGE, old.sign_challenge).granted
    chain.apply(payloads[0])  # revoked: the old key is no longer trusted, nothing is
    assert not verify_agent(registry, BADGE, old.sign_challenge).granted
    assert not verify_agent(registry, BADGE, new.sign_challenge).granted
    chain.apply(payloads[1])
    chain.apply(payloads[2])
    assert verify_agent(registry, BADGE, new.sign_challenge).granted
    assert not verify_agent(registry, BADGE, old.sign_challenge).granted

    current, retired = promote()
    assert AgentKey.load().address == new.address
    assert AgentKey.load(retired).address == old.address
    assert stat.S_IMODE(os.stat(retired).st_mode) == 0o600
    assert not next_key_path(current).exists()


def test_rotate_resumes_with_the_same_new_key(setup):
    _, chain, tmp = setup
    first = prepare(OWNER, 1921, chain.registry(), cli.bind, tmp / "r")
    again = prepare(OWNER, 1921, chain.registry(), cli.bind, tmp / "r")
    assert first["new"] == again["new"]


def test_rotate_refuses_when_nothing_to_rotate(setup):
    old, chain, tmp = setup
    with pytest.raises(RegistryError, match="not actively bound"):
        prepare(OTHER, 1921, chain.registry(), cli.bind, tmp / "r")
    with pytest.raises(RegistryError, match="does not reference"):
        prepare(OWNER, 7, chain.registry(), cli.bind, tmp / "r")
    chain.agent_owner = OTHER
    with pytest.raises(RegistryError, match="owned by"):
        prepare(OWNER, 1921, chain.registry(), cli.bind, tmp / "r")
    chain.agent_owner = OWNER
    chain.bindings[old.compressed_public_key_hex]["status"] = "Revoked"
    with pytest.raises(RegistryError, match="not actively bound"):
        prepare(OWNER, 1921, chain.registry(), cli.bind, tmp / "r")
    assert not next_key_path(tmp / "agent.key").exists()


def test_promote_needs_a_prepared_key(setup):
    with pytest.raises(IdentityError, match="run key rotate first"):
        promote()


def test_cli_rotate_and_promote(setup, monkeypatch, capsys):
    old, chain, tmp = setup
    monkeypatch.setattr(cli, "Registry", lambda network=None: chain.registry())
    out = tmp / "rot"
    assert cli.main(["key", "rotate", "--account", OWNER, "--token-id", "1921",
                     "--out-dir", str(out)]) == 0
    text = capsys.readouterr().out
    assert text.index("1-revoke") < text.index("2-bind") < text.index("3-reference")
    assert cli.main(["key", "promote"]) == 0
    assert json.loads(capsys.readouterr().out.split("\n", 1)[1])["address"] != old.address
    assert cli.main(["key", "promote"]) == 2
