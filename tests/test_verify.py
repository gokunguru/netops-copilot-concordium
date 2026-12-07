"""Client-side verification and the agent's challenge endpoint."""

import json
import threading
from http.server import ThreadingHTTPServer

import httpx
import pytest

from netops_concordium import cli
from netops_concordium.identity import AgentKey, IdentityError
from netops_concordium.registry import Registry
from netops_concordium.serve import make_handler
from netops_concordium.verify import ask_agent, new_challenge, render, verify_agent

BADGE = "JyP9WKd3svhjFakV8S1pG"
OWNER = "39mXb6yXvWkhm39ZnoAnzt3VEEdpezuPkyQxMhkUuarDUJNjd1"
OTHER = "3whdieGHx43KKRwQYbC5pAUdmWZ61B7yreNRU9i36MtdCvajR8"


@pytest.fixture
def key(tmp_path, monkeypatch):
    monkeypatch.setenv("NETOPS_AGENT_KEY_FILE", str(tmp_path / "agent.key"))
    return AgentKey.create(tmp_path / "agent.key")


class Chain:
    """What the registry would answer for a registered, bound agent; tests break one piece."""

    def __init__(self, key: AgentKey) -> None:
        self.badge = {"badge_valid": True, "issues": []}
        self.record = {"token_id": "1921", "status": "Active", "owner_account": OWNER,
                       "external_reference": {"kind": "Cis8", "key": {
                           "namespace": "eip155:1", "key_type": "secp256k1-compressed",
                           "public_key_hex": key.compressed_public_key_hex}}}
        self.binding = {"owner": OWNER, "status": "Active"}

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name = body["params"]["name"]
        out = {"check_badge": self.badge, "agent_by_token_address": self.record,
               "owner_of_key": self.binding}[name]
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {
            "content": [{"type": "text", "text": json.dumps(out)}], "isError": False}})

    def registry(self) -> Registry:
        return Registry("testnet", client=httpx.Client(transport=httpx.MockTransport(self.handler)))


def names(v):
    return [(n, ok) for n, ok, _ in v.checks]


def test_granted_when_badge_binding_and_challenge_hold(key):
    v = verify_agent(Chain(key).registry(), BADGE, key.sign_challenge)
    assert v.granted and v.owner == OWNER
    assert names(v) == [("badge", True), ("agent record", True),
                        ("key binding (CIS-8)", True), ("challenge", True)]
    assert "ACCESS GRANTED" in render(v)


def test_refused_on_invalid_badge(key):
    chain = Chain(key)
    chain.badge = {"badge_valid": False, "issues": [{"message": "hash does not match"}]}
    v = verify_agent(chain.registry(), BADGE, key.sign_challenge)
    assert not v.granted and names(v) == [("badge", False)]
    assert "hash does not match" in render(v) and "ACCESS REFUSED" in render(v)


def test_refused_when_agent_not_active(key):
    chain = Chain(key)
    chain.record["status"] = "Revoked"
    assert not verify_agent(chain.registry(), BADGE, key.sign_challenge).granted


@pytest.mark.parametrize("binding", [None, {"owner": OWNER, "status": "Revoked"},
                                     {"owner": OTHER, "status": "Active"}])
def test_refused_when_key_no_longer_bound_to_the_owner(key, binding):
    chain = Chain(key)
    chain.binding = binding
    v = verify_agent(chain.registry(), BADGE, key.sign_challenge)
    assert not v.granted and names(v)[-1] == ("key binding (CIS-8)", False)


def test_refused_when_another_key_answers(key, tmp_path):
    impostor = AgentKey.create(tmp_path / "impostor.key")
    v = verify_agent(Chain(key).registry(), BADGE, impostor.sign_challenge)
    assert not v.granted and names(v)[-1] == ("challenge", False)
    assert "another key" in v.checks[-1][2]


def test_refused_when_answer_replays_an_old_challenge(key):
    old = key.sign_challenge(new_challenge(BADGE))
    v = verify_agent(Chain(key).registry(), BADGE, lambda challenge: old)
    assert not v.granted and names(v)[-1] == ("challenge", False)


def test_refused_when_agent_unreachable_or_garbled(key):
    def down(challenge):
        raise IdentityError("the agent did not answer the challenge (refused)")
    assert not verify_agent(Chain(key).registry(), BADGE, down).granted
    v = verify_agent(Chain(key).registry(), BADGE, lambda c: "zz")
    assert not v.granted and "invalid signature" in v.checks[-1][2]


def test_refused_when_registry_down(key):
    def boom(request):
        raise httpx.ConnectError("down")
    registry = Registry("testnet", client=httpx.Client(transport=httpx.MockTransport(boom)))
    v = verify_agent(registry, BADGE, key.sign_challenge)
    assert not v.granted and names(v) == [("badge", False)]


# --- the agent's endpoint ------------------------------------------------------------------

@pytest.fixture
def agent_url(key):
    logged = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(key, log=logged.append))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", logged
    server.shutdown()
    server.server_close()


def test_end_to_end_over_http(key, agent_url):
    url, logged = agent_url
    v = verify_agent(Chain(key).registry(), BADGE, lambda c: ask_agent(url, c))
    assert v.granted and len(logged) == 1 and BADGE in logged[0]


@pytest.mark.parametrize("path,body,status", [
    ("/challenge", {"challenge": "sign this transfer"}, 400),
    ("/challenge", {"challenge": BADGE + ":" + "ab" * 16 + "x"}, 400),
    ("/challenge", {"nope": 1}, 400),
    ("/challenge", "x" * 2000, 400),
    ("/other", {"challenge": new_challenge(BADGE)}, 404),
])
def test_endpoint_signs_only_well_formed_challenges(agent_url, path, body, status):
    url, logged = agent_url
    content = body if isinstance(body, str) else json.dumps(body)
    assert httpx.post(url + path, content=content).status_code == status
    assert logged == []


def test_ask_agent_reports_unreachable_agent():
    with pytest.raises(IdentityError, match="did not answer"):
        ask_agent("http://127.0.0.1:9", new_challenge(BADGE),
                  client=httpx.Client(timeout=1))


def test_cli_verify_exit_codes(key, monkeypatch, capsys):
    chain = Chain(key)
    monkeypatch.setattr(cli, "Registry", lambda network=None: chain.registry())
    monkeypatch.setattr("netops_concordium.verify.ask_agent", lambda url, c: key.sign_challenge(c))
    assert cli.main(["verify", BADGE, "--agent", "http://agent"]) == 0
    assert "ACCESS GRANTED" in capsys.readouterr().out
    chain.binding = None
    assert cli.main(["verify", BADGE, "--agent", "http://agent", "--json"]) == 4
    assert json.loads(capsys.readouterr().out)["granted"] is False
