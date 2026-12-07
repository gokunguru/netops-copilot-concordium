// Reads a journal commitment back from chain: who registered it, when, and the data.
//
//   node scripts/read-anchor.mjs <tx hash> | netops-concordium audit -
//
// CONCORDIUM_NODE: host:port of a gRPC node, default grpc.testnet.concordium.com:20000 (TLS).
import { TransactionHash } from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { withRetry } from './submit.mjs';

export async function readAnchor(client, txHash) {
  const status = await withRetry('status', () =>
    client.getBlockItemStatus(TransactionHash.fromHexString(txHash)));
  if (status.status !== 'finalized') throw new Error(`transaction ${txHash} is ${status.status}, not finalized`);
  const { summary, blockHash } = status.outcome;
  if (!summary.dataRegistered) throw new Error(`transaction ${txHash} registered no data`);
  const info = await withRetry('block', () => client.getBlockInfo(blockHash));
  return { tx: txHash, block: blockHash.toString(), time: info.blockSlotTime.toISOString(),
           sender: summary.sender.toString(), data_hex: summary.dataRegistered.data };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [tx] = process.argv.slice(2);
  if (!/^[0-9a-f]{64}$/i.test(tx ?? '')) {
    console.error('usage: node scripts/read-anchor.mjs <tx hash>');
    process.exit(2);
  }
  const [host, port] = (process.env.CONCORDIUM_NODE ?? 'grpc.testnet.concordium.com:20000').split(':');
  const client = new ConcordiumGRPCNodeClient(host, Number(port), credentials.createSsl());
  readAnchor(client, tx.toLowerCase())
    .then((a) => console.log(JSON.stringify(a, null, 2)))
    .catch((e) => { console.error(`Refused: ${e.message}`); process.exit(2); });
}
