"""After an incident: the chain of responsibility, from the journal entry to the owner."""

import json
import os

import httpx
import pytest
from netops_copilot.changes import Store

from netops_concordium import cli
from netops_concordium.anchor import TAG_V1, encode, payload
from netops_concordium.identity import AgentKey, compress
from netops_concordium.incident import investigate, render, revoked_at
from netops_concordium.registry import Registry

BADGE = "JyP9WKd3svhjFakV8S1pG"
OWNER = "39mXb6yXvWkhm39ZnoAnzt3VEEdpezuPkyQxMhkUuarDUJNjd1"
OTHER = "3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8"
CIS8 = {"index": 12801, "subindex": 0}
ANCHORED = "2026-12-09T10:00:00.000Z"


class Chain:
    def __init__(self, key: AgentKey) -> None:
        self.agent_key = key.compressed_public_key_hex
        self.bindings = {self.agent_key: OWNER}  # active bindings only, as ownerOfKey answers
        self.owner = OWNER

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name, a = body["params"]["name"], body["params"]["arguments"]
        if name == "agent_by_token_address":
            out = {"token_id": "1921", "status": "Active", "owner_account": self.owner,
                   "external_reference": {"kind": "Cis8", "key": {
                       "namespace": "eip155:1", "key_type": "secp256k1-compressed",
                       "public_key_hex": self.agent_key}}} if self.owner else None
        elif name == "owner_of_key":
            k = compress(a["external_key"]["public_key_hex"])
            out = {"owner": self.bindings[k], "status": "Active"} if k in self.bindings else None
        elif name == "contract_info":
            out = {"cis8_contract": CIS8}
        else:
            raise AssertionError(name)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {
            "content": [{"type": "text", "text": json.dumps(out)}], "isError": False}})

    def registry(self) -> Registry:
        return Registry("testnet", client=httpx.Client(transport=httpx.MockTransport(self.handler)))


@pytest.fixture
def key(tmp_path):
    return AgentKey.create(tmp_path / "agent.key")


@pytest.fixture
def store(tmp_path):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "journal.key").write_text(os.urandom(32).hex())
    s = Store(tmp_path / "state", key_file=secrets / "journal.key",
              anchor_dir=secrets / "anchors")
    s.append({"type": "apply", "change": "7c7c80b1a9", "operator": "kams"})
    return s


def anchor(store, key, sender=OWNER, time=ANCHORED) -> dict:
    data = payload(store, BADGE, OWNER, "testnet", key)["data_hex"]
    return {"tx": "65" * 32, "time": time, "sender": sender, "data_hex": data}


def revocation(key: AgentKey, time="2026-12-09T12:00:00.000Z", sender=OWNER, contract=CIS8):
    # ExternalKeyRevoked: tag 232, owner (32 bytes), then the key id; the key appears in the log
    log = "e8" + "11" * 32 + "0800" + key.compressed_public_key_hex
    return {"tx": "cd" * 32, "time": time, "sender": sender, "updates": [
        {"contract": {"index": str(contract["index"]), "subindex": str(contract["subindex"])},
         "entrypoint": "cis8.revoke", "logs": [log]}]}


def names(r):
    return [(n, ok) for n, ok, _ in r.checks]


def test_the_owner_answers_and_the_operator_is_named(store, key):
    r = investigate(Chain(key).registry(), store, anchor(store, key), BADGE)
    assert r.answers == OWNER and r.signer == key.compressed_public_key_hex
    assert names(r) == [("agent", True), ("journal and anchor", True),
                        ("anchored by the owner", True), ("signed by the agent", True),
                        ("key binding (CIS-8)", True)]
    assert r.operators[0]["operator"] == "kams"
    text = render(r)
    assert "ANSWERS FOR THE AGENT: " + OWNER in text and "approved by: kams" in text
    assert "anonymity revokers" in text


def test_a_rewritten_journal_disputes_the_record(store, key):
    read = anchor(store, key)
    store.journal_path.write_text(store.journal_path.read_text().replace("kams", "intern"))
    r = investigate(Chain(key).registry(), store, read, BADGE)
    assert r.answers is None and names(r)[-1] == ("journal and anchor", False)


def test_an_anchor_from_someone_else_is_not_the_owners(store, key):
    r = investigate(Chain(key).registry(), store, anchor(store, key, sender=OTHER), BADGE)
    assert r.answers is None and "not by the agent's owner" in r.checks[-1][2]


def test_a_key_of_another_account_is_not_this_owners_agent(store, key, tmp_path):
    chain = Chain(key)
    chain.bindings = {key.compressed_public_key_hex: OTHER}
    r = investigate(chain.registry(), store, anchor(store, key), BADGE)
    assert r.answers is None and names(r)[-1] == ("key binding (CIS-8)", False)


def test_an_unsigned_v1_anchor_names_the_owner_but_not_the_agent(store, key):
    head = store.journal()[-1]["hash"]
    v1 = {"t": TAG_V1, "agent": BADGE, "store": store.store_id[:16], "seq": 1, "head": head,
          "alg": "hmac-sha256"}
    read = {"time": ANCHORED, "sender": OWNER, "data_hex": encode(v1).hex()}
    r = investigate(Chain(key).registry(), store, read, BADGE)
    assert r.answers == OWNER and "unsigned" in r.why
    assert names(r)[-1] == ("signed by the agent", False)


def test_a_revoked_key_needs_its_revocation(store, key):
    chain = Chain(key)
    chain.bindings = {}
    r = investigate(chain.registry(), store, anchor(store, key), BADGE)
    assert r.answers is None and "undetermined" in r.why


def test_signed_before_the_revocation_the_owner_still_answers(store, key):
    chain = Chain(key)
    chain.bindings = {}
    r = investigate(chain.registry(), store, anchor(store, key), BADGE, revocation(key))
    assert r.answers == OWNER and names(r)[-1] == ("key revocation", True)


def test_signed_after_the_revocation_nobody_answers(store, key):
    """The leaked key case: whoever stole it signs; the owner had already disowned it."""
    chain = Chain(key)
    chain.bindings = {}
    late = anchor(store, key, time="2026-12-09T13:00:00.000Z")
    r = investigate(chain.registry(), store, late, BADGE, revocation(key))
    assert r.answers is None and "leaked" in r.why
    assert "NOBODY ATTRIBUTED" in render(r)


def test_a_revocation_of_another_key_or_by_someone_else_proves_nothing(store, key, tmp_path):
    chain = Chain(key)
    chain.bindings = {}
    other = AgentKey.create(tmp_path / "other.key")
    for rev in (revocation(other), revocation(key, sender=OTHER),
                revocation(key, contract={"index": 1, "subindex": 0})):
        r = investigate(chain.registry(), store, anchor(store, key), BADGE, rev)
        assert r.answers is None and names(r)[-1] == ("key revocation", False)


def test_revoked_at_finds_the_key_in_either_form(key):
    rev = revocation(key)
    assert revoked_at(rev, key.compressed_public_key_hex, OWNER, CIS8) == rev["time"]
    rev["updates"][0]["logs"] = ["e8" + "11" * 32 + key.public_key_hex[2:]]
    assert revoked_at(rev, key.compressed_public_key_hex, OWNER, CIS8) == rev["time"]


def test_an_unknown_badge_or_an_anchor_about_another_agent(store, key):
    chain = Chain(key)
    chain.owner = None
    assert investigate(chain.registry(), store, anchor(store, key), BADGE).answers is None
    r = investigate(Chain(key).registry(), store, anchor(store, key), "AnotherBadge123")
    assert r.answers is None and "another agent" in r.why


def test_cli_incident(store, key, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("NETOPS_STATE_DIR", str(store.root))
    monkeypatch.setenv("NETOPS_JOURNAL_KEY_FILE", str(store.key_file))
    monkeypatch.setenv("NETOPS_JOURNAL_ANCHOR_DIR", str(store.anchor_dir))
    chain = Chain(key)
    monkeypatch.setattr(cli, "Registry", lambda network=None: chain.registry())
    read = tmp_path / "read.json"
    read.write_text(json.dumps(anchor(store, key)))
    assert cli.main(["incident", str(read), "--badge", BADGE]) == 0
    assert "ANSWERS FOR THE AGENT" in capsys.readouterr().out
    chain.bindings = {}
    rev = tmp_path / "revocation.json"
    rev.write_text(json.dumps(revocation(key, time="2026-12-09T09:00:00.000Z")))
    assert cli.main(["incident", str(read), "--badge", BADGE, "--revocation", str(rev),
                     "--json"]) == 5
    assert json.loads(capsys.readouterr().out)["answers"] is None
