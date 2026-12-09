"""Journal head anchored on chain: what the operator can no longer rewrite."""

import json
import os

import pytest
from netops_copilot.changes import Store

from netops_concordium import cli
from netops_concordium.anchor import (
    TAG,
    TAG_V1,
    AnchorError,
    audit,
    commitment,
    decode,
    encode,
    payload,
    sign,
)
from netops_concordium.identity import AgentKey

BADGE = "JyP9WKd3svhjFakV8S1pG"
OWNER = "39mXb6yXvWkhm39ZnoAnzt3VEEdpezuPkyQxMhkUuarDUJNjd1"
OTHER = "3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8"


def keyed_store(tmp_path, name="state") -> Store:
    secrets = tmp_path / "secrets"
    secrets.mkdir(exist_ok=True)
    key = secrets / "journal.key"
    if not key.exists():
        key.write_text(os.urandom(32).hex())  # text: the store strips whitespace from the key
    return Store(tmp_path / name, key_file=key, anchor_dir=secrets / "anchors")


@pytest.fixture
def key(tmp_path):
    return AgentKey.create(tmp_path / "agent.key")


def change(n: int) -> dict:
    return {"action": "apply", "change": f"change-{n}", "devices": ["edge-router"]}


def test_nothing_to_anchor_on_an_empty_journal(tmp_path):
    with pytest.raises(AnchorError, match="empty"):
        commitment(keyed_store(tmp_path), BADGE)


@pytest.mark.parametrize("keyed", [True, False])
def test_commitment_fits_register_data_and_reveals_no_config(tmp_path, keyed, monkeypatch,
                                                            key):
    # An operator's shell often exports the journal key: an unkeyed store must not pick it up.
    monkeypatch.delenv("NETOPS_JOURNAL_KEY_FILE", raising=False)
    monkeypatch.delenv("NETOPS_JOURNAL_ANCHOR_DIR", raising=False)
    store = keyed_store(tmp_path) if keyed else Store(tmp_path / "plain")
    store.append(change(1))
    head = store.append(change(2))
    p = payload(store, BADGE, OWNER, "testnet", key)
    data = bytes.fromhex(p["data_hex"])
    assert len(data) <= 256 and p["kind"] == "register_data" and p["sender"] == OWNER
    c = json.loads(data)
    assert c["t"] == TAG and set(c) == {"t", "agent", "store", "seq", "head", "sig"}
    assert decode(p["data_hex"]) == {"t": TAG, "agent": BADGE, "store": store.store_id[:16],
                                     "seq": 2, "head": head["hash"],
                                     "signer": key.compressed_public_key_hex}
    assert b"edge-router" not in data and b"change-" not in data


def test_a_large_journal_still_fits(tmp_path, key):
    store = keyed_store(tmp_path)
    store.append(change(1))
    c = commitment(store, BADGE) | {"seq": 9_999_999}
    assert len(encode(sign(c, key))) <= 256


def test_a_forged_or_altered_signature_is_refused(tmp_path, key):
    store = keyed_store(tmp_path)
    store.append(change(1))
    c = json.loads(bytes.fromhex(payload(store, BADGE, OWNER, "testnet", key)["data_hex"]))
    other = AgentKey.create(tmp_path / "other.key")
    altered = c | {"seq": 2}  # the owner bumps the entry number after the agent signed
    assert decode(encode(altered).hex())["signer"] != key.compressed_public_key_hex
    assert decode(encode(sign(c, other)).hex())["signer"] == other.compressed_public_key_hex
    with pytest.raises(AnchorError, match="not validly signed"):
        decode(encode(c | {"sig": "AAAA"}).hex())
    with pytest.raises(AnchorError, match="not validly signed"):
        decode(encode(c | {"head": "AAAA"}).hex())


def test_v1_anchors_still_audit_but_carry_no_signer(tmp_path):
    """The first testnet anchor (tx 65f6fdb1…) predates the agent's signature."""
    store = keyed_store(tmp_path)
    head = store.append(change(1))
    v1 = {"t": TAG_V1, "agent": BADGE, "store": store.store_id[:16], "seq": 1,
          "head": head["hash"], "alg": "hmac-sha256"}
    data = encode(v1).hex()
    assert decode(data)["signer"] is None
    assert audit(store, data, OWNER, OWNER)["ok"]
    with pytest.raises(AnchorError):
        decode(encode(v1 | {"head": "zz"}).hex())


def test_audit_passes_while_the_journal_only_grows(tmp_path, key):
    store = keyed_store(tmp_path)
    store.append(change(1))
    anchored = payload(store, BADGE, OWNER, "testnet", key)["data_hex"]
    assert audit(store, anchored, OWNER, OWNER)["ok"]
    store.append(change(2))
    result = audit(store, anchored, OWNER, OWNER)
    assert result["ok"] and "1 entries since" in result["reason"]


def test_audit_catches_the_key_holder_rewriting_history(tmp_path, key):
    """The case the local anchor cannot catch: the operator, who holds the key, starts the
    journal over with a different past. It verifies locally; it contradicts the chain."""
    store = keyed_store(tmp_path)
    store.append(change(1))
    store.append(change(2))
    anchored = payload(store, BADGE, OWNER, "testnet", key)["data_hex"]
    store.reset()
    for anchor in store.anchor_dir.glob("*.json"):
        anchor.unlink()
    store.append(change(1))
    store.append({"action": "apply", "change": "change-2-edited", "devices": ["edge-router"]})
    assert store.verify_journal()  # locally consistent
    result = audit(store, anchored, OWNER, OWNER)
    assert not result["ok"] and "rewritten" in result["reason"]


def test_audit_catches_truncation_and_tampering(tmp_path, key):
    store = keyed_store(tmp_path)
    for n in (1, 2, 3):
        store.append(change(n))
    anchored = payload(store, BADGE, OWNER, "testnet", key)["data_hex"]
    lines = store.journal_path.read_text().splitlines()
    store.journal_path.write_text("\n".join(lines[:2]) + "\n")
    assert not audit(store, anchored)["ok"]
    store.journal_path.write_text("\n".join(lines).replace('"change-2"', '"change-X"') + "\n")
    result = audit(store, anchored)
    assert not result["ok"] and "no longer verifies" in result["reason"]


def test_audit_refuses_anchors_from_someone_else_or_another_journal(tmp_path, key):
    store = keyed_store(tmp_path)
    store.append(change(1))
    anchored = payload(store, BADGE, OWNER, "testnet", key)["data_hex"]
    result = audit(store, anchored, sender=OTHER, owner=OWNER)
    assert not result["ok"] and "not by the agent's owner" in result["reason"]
    other = keyed_store(tmp_path, "other-lab")
    other.append(change(1))
    assert "another journal" in audit(other, anchored)["reason"]
    with pytest.raises(AnchorError):
        audit(store, b'{"hello":1}'.hex())
    with pytest.raises(AnchorError):
        audit(store, "zz")
    with pytest.raises(AnchorError, match="256"):
        encode({"t": TAG, "pad": "x" * 300})


def test_cli_anchor_and_audit(tmp_path, monkeypatch, capsys):
    store = keyed_store(tmp_path)
    AgentKey.create(tmp_path / "agent.key")
    monkeypatch.setenv("NETOPS_AGENT_KEY_FILE", str(tmp_path / "agent.key"))
    monkeypatch.setenv("NETOPS_STATE_DIR", str(store.root))
    monkeypatch.setenv("NETOPS_JOURNAL_KEY_FILE", str(store.key_file))
    monkeypatch.setenv("NETOPS_JOURNAL_ANCHOR_DIR", str(store.anchor_dir))
    assert cli.main(["anchor", "--account", OWNER, "--badge", BADGE]) == 2
    assert "empty" in capsys.readouterr().err
    store.append(change(1))
    out = tmp_path / "anchor.json"
    assert cli.main(["anchor", "--account", OWNER, "--badge", BADGE, "--out", str(out)]) == 0
    p = json.loads(out.read_text())
    read = tmp_path / "read.json"
    read.write_text(json.dumps({"data_hex": p["data_hex"], "sender": OWNER,
                                "time": "2026-12-07T18:00:00Z"}))
    capsys.readouterr()
    assert cli.main(["audit", str(read)]) == 0
    assert json.loads(capsys.readouterr().out)["anchored_at"] == "2026-12-07T18:00:00Z"
    store.journal_path.write_text(store.journal_path.read_text().replace('"change-1"', '"change-X"'))
    assert cli.main(["audit", str(read)]) == 5
