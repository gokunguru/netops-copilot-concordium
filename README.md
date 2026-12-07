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
   Concordium testnet, for EU AI Act Article 12 record keeping. *(in progress)*

## Status

| Step | State |
|---|---|
| Agent key + CIS-8 proof + registry client | done |
| CIS-8 binding of the agent key on testnet ([tx](https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=a59ffd98386582fba0811700c4784c857ac7d6a42adfb93acd53fd7442e533b6)) | done |
| CIS-8004 registration with Agent Card and badge | in progress |
| Client-side check over MCP (badge + signed challenge) | to do |
| Journal head anchored on testnet | to do |
| Key rotation (`key rotate`: revoke the old CIS-8 binding with `build_cis8_revoke`, bind a new key, update the Agent Card) | planned |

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

## License

MIT
