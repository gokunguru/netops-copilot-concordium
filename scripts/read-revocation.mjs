// Reads a CIS-8 revoke transaction back from chain: who sent it, when, and what the contract
// logged. netops-concordium incident checks it names the key and compares the time.
//
//   node scripts/read-revocation.mjs <tx hash> > revocation.json
//
// CONCORDIUM_NODE: host:port of a gRPC node, default grpc.testnet.concordium.com:20000 (TLS).
import { TransactionHash } from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { withRetry } from './submit.mjs';

const hex = (e) => (typeof e === 'string' ? e : e.toJSON());

export async function readRevocation(client, txHash) {
  const status = await withRetry('status', () =>
    client.getBlockItemStatus(TransactionHash.fromHexString(txHash)));
  if (status.status !== 'finalized') throw new Error(`transaction ${txHash} is ${status.status}, not finalized`);
  const { summary, blockHash } = status.outcome;
  if (summary.transactionType !== 'update' || !Array.isArray(summary.events)) {
    throw new Error(`transaction ${txHash} is not a contract update`);
  }
  const updates = summary.events.filter((e) => e && e.address && Array.isArray(e.events)).map((e) => ({
    contract: { index: e.address.index.toString(), subindex: e.address.subindex.toString() },
    entrypoint: e.receiveName ? e.receiveName.toString() : null,
    logs: e.events.map(hex),
  }));
  const info = await withRetry('block', () => client.getBlockInfo(blockHash));
  return { tx: txHash, block: blockHash.toString(), time: info.blockSlotTime.toISOString(),
           sender: summary.sender.toString(), updates };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [tx] = process.argv.slice(2);
  if (!/^[0-9a-f]{64}$/i.test(tx ?? '')) {
    console.error('usage: node scripts/read-revocation.mjs <tx hash>');
    process.exit(2);
  }
  const [host, port] = (process.env.CONCORDIUM_NODE ?? 'grpc.testnet.concordium.com:20000').split(':');
  const client = new ConcordiumGRPCNodeClient(host, Number(port), credentials.createSsl());
  readRevocation(client, tx.toLowerCase())
    .then((r) => console.log(JSON.stringify(r, null, 2)))
    .catch((e) => { console.error(`Refused: ${e.message}`); process.exit(2); });
}
