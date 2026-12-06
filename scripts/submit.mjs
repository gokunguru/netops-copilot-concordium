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
  AccountAddress, AccountTransactionType, CcdAmount, ContractAddress, Energy, Parameter,
  ReceiveName, SequenceNumber, TransactionExpiry, buildAccountSigner, parseSimpleWallet,
  parseWallet, signTransaction,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';

const EXPLORERS = { testnet: 'https://testnet.ccdscan.io', mainnet: 'https://ccdscan.io' };

function fail(message) {
  console.error(`Refused: ${message}`);
  process.exit(2);
}

export function loadPayload(text) {
  const p = JSON.parse(text);
  for (const field of ['network', 'contract_address', 'receive_name', 'parameter_hex', 'sender']) {
    if (p[field] === undefined) throw new Error(`the payload has no ${field}`);
  }
  if (!/^[0-9a-f]*$/i.test(p.parameter_hex)) throw new Error('parameter_hex is not hex');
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
  return {
    type: AccountTransactionType.Update,
    header: {
      sender: AccountAddress.fromBase58(p.sender),
      nonce: SequenceNumber.create(nonce),
      expiry: TransactionExpiry.futureMinutes(expiryMinutes),
    },
    payload: {
      amount: CcdAmount.zero(),
      address: ContractAddress.create(p.contract_address.index, p.contract_address.subindex),
      receiveName: ReceiveName.fromString(p.receive_name),
      message: Parameter.fromHexString(p.parameter_hex),
      maxContractExecutionEnergy: Energy.create(p.suggested_energy ?? 30000),
    },
  };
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
  console.log(`${payload.receive_name} on ${payload.network}, contract ` +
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
  const { nonce } = await client.getNextAccountNonce(AccountAddress.fromBase58(payload.sender));
  const tx = buildTransaction(payload, nonce.value);
  const hash = await client.sendAccountTransaction(tx, await signTransaction(tx, signer));
  const hex = hash.toString();
  const explorer = EXPLORERS[payload.network];
  console.log(`Sent: ${hex}`);
  if (explorer) console.log(`${explorer}/?dcount=1&dentity=transaction&dhash=${hex}`);
  const outcome = await client.waitForTransactionFinalization(hash, 120000);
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
