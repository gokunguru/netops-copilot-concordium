// Signs a sign-ready payload from the Agent Registry MCP tools (build_cis8_register,
// build_register, ...) with the operator's exported Concordium key, submits it, and waits for
// finalization.
//
//   node scripts/submit.mjs cis8.json            sign, submit, wait, print the explorer link
//   node scripts/submit.mjs cis8.json --dry-run  check and sign only, nothing is sent
//
// CONCORDIUM_WALLET_EXPORT: the key file exported from the wallet (outside any repo).
// CONCORDIUM_NODE: host:port of a gRPC node, default grpc.testnet.concordium.com:20000 (TLS).
import { readFileSync } from 'node:fs';
import {
  AccountAddress, AccountTransactionType, CcdAmount, ContractAddress, DataBlob, Energy, Parameter,
  ReceiveName, SequenceNumber, TransactionExpiry, TransactionHash, buildAccountSigner,
  getAccountTransactionHash, parseSimpleWallet, parseWallet, signTransaction,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';

const EXPLORERS = { testnet: 'https://testnet.ccdscan.io', mainnet: 'https://ccdscan.io' };

function fail(message) {
  console.error(`Refused: ${message}`);
  process.exit(2);
}

// Two kinds: a contract update built by the Agent Registry MCP tools, or `register_data`
// (netops-concordium anchor) that writes a journal commitment on chain.
export function loadPayload(text) {
  const p = JSON.parse(text);
  const fields = p.kind === 'register_data'
    ? ['network', 'data_hex', 'sender']
    : ['network', 'contract_address', 'receive_name', 'parameter_hex', 'sender'];
  for (const field of fields) {
    if (p[field] === undefined) throw new Error(`the payload has no ${field}`);
  }
  const hex = p.kind === 'register_data' ? p.data_hex : p.parameter_hex;
  if (!/^[0-9a-f]*$/i.test(hex) || hex.length % 2) throw new Error('the payload data is not hex');
  if (p.kind === 'register_data' && (hex.length === 0 || hex.length > 512)) {
    throw new Error('RegisterData takes 1 to 256 bytes');
  }
  return p;
}

// Wallet exports come in two shapes: { type, v, environment, value: {...} } or the bare
// { address, accountKeys, credentials }. The SDK signs with either.
export function loadWallet(text) {
  try {
    return parseWallet(text);
  } catch {
    return parseSimpleWallet(text);
  }
}

export function buildTransaction(p, nonce, expiryMinutes = 10) {
  const header = {
    sender: AccountAddress.fromBase58(p.sender),
    nonce: SequenceNumber.create(nonce),
    expiry: TransactionExpiry.futureMinutes(expiryMinutes),
  };
  if (p.kind === 'register_data') {
    const bytes = Buffer.from(p.data_hex, 'hex');
    return { type: AccountTransactionType.RegisterData, header,
             payload: { data: new DataBlob(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length)) } };
  }
  return {
    type: AccountTransactionType.Update,
    header,
    payload: {
      amount: CcdAmount.zero(),
      address: ContractAddress.create(p.contract_address.index, p.contract_address.subindex),
      receiveName: ReceiveName.fromString(p.receive_name),
      message: Parameter.fromHexString(p.parameter_hex),
      maxContractExecutionEnergy: Energy.create(p.suggested_energy ?? 30000),
    },
  };
}

// Connection drops (school or café networks) are retried; anything else fails at once.
export const TRANSIENT =
  /No connection established|UNAVAILABLE|DEADLINE_EXCEEDED|ETIMEDOUT|ECONNRESET|ECONNREFUSED|EAI_AGAIN|TLS|socket/i;

export async function withRetry(what, fn, { attempts = 4, delayMs = 2000, log = console.error } = {}) {
  for (let i = 1; ; i += 1) {
    try {
      return await fn();
    } catch (e) {
      if (i >= attempts || !TRANSIENT.test(e?.message ?? String(e))) throw e;
      log(`${what}: network error (${e.message}), retry ${i}/${attempts - 1}`);
      await new Promise((r) => setTimeout(r, delayMs * i));
    }
  }
}

// Signs once and sends the same signed transaction on every retry: if a send went through but
// its answer was lost, the node already knows the hash, and nothing is sent twice.
export async function submit(client, payload, signer, opts = {}) {
  const sender = AccountAddress.fromBase58(payload.sender);
  const { nonce } = await withRetry('nonce', () => client.getNextAccountNonce(sender), opts);
  const tx = buildTransaction(payload, nonce.value);
  const signature = await signTransaction(tx, signer);
  const hash = TransactionHash.fromHexString(getAccountTransactionHash(tx, signature));
  const known = async () => {
    try {
      await client.getBlockItemStatus(hash);
      return true;
    } catch {
      return false;
    }
  };
  await withRetry('send', async () => {
    try {
      await client.sendAccountTransaction(tx, signature);
    } catch (e) {
      if (await known()) return; // the earlier attempt reached the node
      throw e;
    }
  }, opts);
  const outcome = await withRetry(
    'finalization', () => client.waitForTransactionFinalization(hash, 120000), opts);
  return { hash: hash.toString(), outcome };
}

async function main(argv) {
  const [file, ...flags] = argv;
  if (!file) fail('usage: node scripts/submit.mjs <payload.json> [--dry-run]');
  const dryRun = flags.includes('--dry-run');
  let payload;
  try {
    payload = loadPayload(readFileSync(file, 'utf8'));
  } catch (e) {
    fail(`${file}: ${e.message}`);
  }
  const keyFile = process.env.CONCORDIUM_WALLET_EXPORT;
  if (!keyFile) fail('set CONCORDIUM_WALLET_EXPORT to the key file exported from your wallet');
  let wallet;
  try {
    wallet = loadWallet(readFileSync(keyFile, 'utf8'));
  } catch (e) {
    fail(`${keyFile} is not a wallet key export: ${e.message}`);
  }
  // The payload names its sender: only that account may sign it.
  const owner = wallet.value?.address ?? wallet.address;
  if (owner !== payload.sender) {
    fail(`the payload is for ${payload.sender}, the key file is for ${owner}`);
  }
  const signer = buildAccountSigner(wallet);
  console.log(payload.kind === 'register_data'
    ? `RegisterData (${payload.data_hex.length / 2} bytes) on ${payload.network}, from ${payload.sender}`
    : `${payload.receive_name} on ${payload.network}, contract ` +
      `<${payload.contract_address.index},${payload.contract_address.subindex}>, ` +
      `from ${payload.sender}`);

  if (dryRun) {
    const signature = await signTransaction(buildTransaction(payload, 1), signer);
    console.log(`Dry run: signed with nonce 1 (${Object.keys(signature[0]).length} key), not sent.`);
    return;
  }
  const [host, port] = (process.env.CONCORDIUM_NODE ?? 'grpc.testnet.concordium.com:20000')
    .split(':');
  const client = new ConcordiumGRPCNodeClient(host, Number(port), credentials.createSsl());
  const { hash: hex, outcome } = await submit(client, payload, signer);
  const explorer = EXPLORERS[payload.network];
  console.log(`Sent: ${hex}`);
  if (explorer) console.log(`${explorer}/?dcount=1&dentity=transaction&dhash=${hex}`);
  const summary = outcome.summary;
  if (summary.transactionType === 'failed' || summary.type === 'failed' ||
      summary.rejectReason) {
    console.error(`Rejected on chain: ${JSON.stringify(summary.rejectReason ?? summary)}`);
    process.exit(3);
  }
  console.log(`Finalized in block ${outcome.blockHash}.`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).catch((e) => fail(e.message ?? String(e)));
}
