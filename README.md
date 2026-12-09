# NetOps Copilot — Accountable Agent

Concordium Trusted Agents Hackathon (Encode Club, 2026).

[NetOps Copilot](https://github.com/gokunguru/netops-copilot) changes the configuration of a
client's network: Muse Spark proposes, deterministic checks decide, a human approves, and every
change goes into an HMAC-keyed, hash-chained journal. This repository makes that agent
**accountable on Concordium**, without moving it onto a chain:

1. **A verified human behind the agent.** The agent holds its own secp256k1 key. The operator
   binds it to their verified Concordium account through the CIS-8 external key registry, and
   registers the agent in the Agent Registry (CIS-8004) with a Verified by Concordium badge.
2. **The client checks before granting access.** The client's agent reads the badge over the
   hosted Agent Registry MCP server and sends a challenge that only the bound key can answer.
3. **Every approved change leaves a record.** The head of the change journal is anchored on
   Concordium testnet, for EU AI Act Article 12 record keeping, by the owner's verified account.

## Status

| Step | State |
|---|---|
| Agent key + CIS-8 proof + registry client | done |
| CIS-8 binding of the agent key on testnet ([tx](https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=a59ffd98386582fba0811700c4784c857ac7d6a42adfb93acd53fd7442e533b6)) | done |
| CIS-8004 registration (token 1921), Agent Card and badge, [verdict: valid](https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9WKd3svhjFakV8S1pG) | done |
| Client-side check over MCP (badge + key binding + signed challenge) | done |
| Journal head anchored on testnet, audit against the chain | done |
| Key rotation: old key out of trust first, new key bound, agent repointed | done |
| Journal head signed by the agent key (anchor v2) | done |
| Incident review: owner, operator, key revoked before or after the action | done |

## Quick start

```bash
pip install -e ".[dev]"
export NETOPS_AGENT_KEY_FILE=~/.config/netops-copilot/agent.key   # outside any repo
netops-concordium info                       # registry contracts on testnet
netops-concordium key init                   # the agent's key, created once, mode 600
netops-concordium bind --account <your testnet account> --out cis8.json
netops-concordium whois                      # which Concordium account answers for this key
```

`bind` only prepares the transaction. It is signed and submitted with the operator's key,
exported from the Concordium wallet and kept outside any repo:

```bash
(cd scripts && npm install)
export CONCORDIUM_WALLET_EXPORT=~/.config/netops-copilot/operator.export
node scripts/submit.mjs cis8.json --dry-run   # checks the sender and signs, sends nothing
node scripts/submit.mjs cis8.json             # submits, waits for finalization, prints the explorer link
```

`NETOPS_CONCORDIUM_NETWORK` selects `testnet` (default), `devnet` or `mainnet`. The hosted MCP
server defaults to mainnet, so every call here names the network explicitly.

## Registering the agent (CIS-8004)

The Agent Card is generated from `agent/spec.json` and served from this repository at the
`agent_uri` it names. The registry pins the SHA-256 of the served bytes, so every command that
pins a hash first checks that the URL serves exactly the local card.

```bash
netops-concordium card --account <account>                  # writes agent/agent-card.json
git add agent && git commit -m "Agent Card" && git push      # the card must be served before it is pinned
netops-concordium register --account <account> --out register.json
node scripts/submit.mjs register.json                        # mints the agent NFT
netops-concordium agent                                      # its record, found by the bound key: note token_id
netops-concordium card --account <account> --token-id <id>  # the card with its badge address
git commit -am "Agent Card with token id" && git push
netops-concordium pin --account <account> --token-id <id> --out pin.json
node scripts/submit.mjs pin.json
netops-concordium badge <account>                            # the Verified by Concordium verdict
```

## The client checks before granting access

The agent answers challenges with its key; a client checks it before letting it near its network:

```bash
netops-concordium serve                                     # agent side, http://127.0.0.1:8731
netops-concordium verify JyP9WKd3svhjFakV8S1pG --agent http://127.0.0.1:8731   # client side
```

`verify` grants access (exit 0) only when all four checks pass, each against the chain or the
agent itself, never against what the agent says about itself:

1. **badge**: registered (CIS-8004), Active, and the card served is the one whose hash is pinned;
2. **agent record**: the key named in the agent's on-chain external reference;
3. **key binding (CIS-8)**: that key is still bound to the owner's verified account, not revoked;
4. **challenge**: a fresh nonce, bound to the badge, signed by that key.

Anything else is refused (exit 4) with the failing check named. The agent's endpoint signs only
well-formed challenges, prefixed, so it cannot be used to sign a CIS-8 proof or anything else.

## Every approved change leaves a record the operator cannot rewrite

NetOps Copilot's keyed journal already refuses an edited, truncated or forged history, but only
against an anchor the operator keeps: whoever holds the journal key can start the past over.
Anchoring the head on chain after each approved change takes that power away from the operator
too, which is the point when the operator is the one answering to the client.

```bash
export NETOPS_JOURNAL_KEY_FILE=~/.netops-secrets/journal.key NETOPS_JOURNAL_ANCHOR_DIR=~/.netops-secrets/anchors
netops-copilot "Create VLAN 30 named users on site-a and site-b" --mock --yes   # an approved change
netops-concordium anchor --account <owner account> --badge <badge> --out anchor.json
node scripts/submit.mjs anchor.json                    # RegisterData from the owner's verified account
node scripts/read-anchor.mjs <tx hash> | netops-concordium audit - --badge <badge>
```

What goes on chain is a commitment of at most 256 bytes, not the journal: the badge, the store,
the entry number and its head, **signed by the agent key**. No configuration, no device name.
The owner's account sends it and the agent signs it, so the anchor proves both who wrote the
record and that the agent produced it. The first anchor, v1, predates the signature; it still
audits, and proves only the first. `audit` passes while the
journal only grows; it fails, naming why, if the anchored entry was rewritten, the journal was
truncated or no longer verifies, the commitment is for another journal, or it was not written
by the agent's owner. A test shows the case only the chain catches: the key holder starts the
journal over with a different past that verifies locally.

## After an incident: who answers for the agent?

An agent cannot answer for its acts. `incident` walks the chain of responsibility from a
journal entry to the account that answers for it, and says at each link what proves it:

```bash
node scripts/read-anchor.mjs <tx hash> | netops-concordium incident - --badge <badge>
```

```
Incident review: journal entry 1, anchored 2026-12-09T…
  [ok] agent: badge JyP9WKd3svhjFakV8S1pG, token 1921, owner 39mXb6…
  [ok] journal and anchor: entry 1 matches the anchor; 0 entries since
  [ok] anchored by the owner: sender 39mXb6…
  [ok] signed by the agent: key 03…
  [ok] key binding (CIS-8): bound to 39mXb6…
Change approved by: kams (apply 7c7c80b1a9, 2026-12-07T…)
ANSWERS FOR THE AGENT: 39mXb6…
```

- **Owner and operator are two roles.** The owner (a company) answers for the agent; the
  operator (one of its engineers) approved the change. The report gives both.
- **A leaked key is not the owner's act.** If the signing key is no longer bound, give its
  revocation (`node scripts/read-revocation.mjs <tx> > revocation.json`, then
  `--revocation revocation.json`). Signed before the revocation: the owner answers. Signed
  after it: nobody is attributed, the owner had already disowned the key.
- **Accountable, not exposed.** The owner is a verified Concordium account. The holder's
  identity is not on chain; it can be disclosed only to an authority, under a legal procedure,
  through the identity provider and the anonymity revokers.

## Replacing a leaked key

If the agent key leaks, whoever holds it can speak as the agent, and the operator still answers
for it. Rotation therefore takes the old key out of trust first:

```bash
netops-concordium key rotate --account <owner account> --token-id <id>   # new key + 3 payloads
node scripts/submit.mjs rotation/1-revoke.json      # old key revoked: verify now refuses the agent
node scripts/submit.mjs rotation/2-bind.json        # new key bound to the same verified account
node scripts/submit.mjs rotation/3-reference.json   # the agent points at the new key
netops-concordium key promote                       # new key in use, old one kept for audit
netops-concordium card --account <owner account> --token-id <id>        # then push, pin, submit
```

Between the first and the third transaction, `verify` refuses the agent: an agent that is briefly
unavailable is better than an impostor accepted. The revoked binding stays on chain for audit.

## License

MIT
