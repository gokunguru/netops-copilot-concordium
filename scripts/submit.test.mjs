// node --test scripts/ : retries and the no-double-send guarantee, against a fake node.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { buildAccountSigner } from '@concordium/web-sdk';
import { loadPayload, loadWallet, submit, withRetry } from './submit.mjs';

const SENDER = '39mXb6yXvWkhm39ZnoAnzt3VEEdpezuPkyQxMhkUuarDUJNjd1';
const PAYLOAD = loadPayload(JSON.stringify({
  network: 'testnet', contract_address: { index: 12802, subindex: 0 },
  receive_name: 'CIS-8004.setAgentURI', parameter_hex: '00', sender: SENDER,
}));

function signer() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const sk = privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32).toString('hex');
  const vk = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
  return buildAccountSigner(loadWallet(JSON.stringify({
    address: SENDER, credentials: { 0: 'x' },
    accountKeys: { keys: { 0: { keys: { 0: { signKey: sk, verifyKey: vk } }, threshold: 1 } },
                   threshold: 1 },
  })));
}

const quiet = { delayMs: 1, log: () => {} };
const drop = () => { throw new Error('No connection established. ETIMEDOUT'); };

function fakeNode({ sendFailures = 0, lostAnswer = false, nonceFailures = 0 } = {}) {
  const node = { sent: [], known: new Set() };
  node.getNextAccountNonce = async () => {
    if (nonceFailures-- > 0) drop();
    return { nonce: { value: 7n } };
  };
  node.sendAccountTransaction = async (tx, sig) => {
    node.sent.push(tx.header.nonce.value);
    if (sendFailures-- > 0) {
      if (lostAnswer) node.known.add('any'); // reached the node, answer lost
      drop();
    }
    node.known.add('any');
  };
  node.getBlockItemStatus = async () => {
    if (!node.known.has('any')) throw new Error('NOT_FOUND');
    return { status: 'received' };
  };
  node.waitForTransactionFinalization = async () => ({ summary: {}, blockHash: 'b' });
  return node;
}

test('a clean submit sends once', async () => {
  const node = fakeNode();
  const { hash } = await submit(node, PAYLOAD, signer(), quiet);
  assert.equal(node.sent.length, 1);
  assert.match(hash, /^[0-9a-f]{64}$/);
});

test('connection drops are retried with the same signed transaction', async () => {
  const node = fakeNode({ nonceFailures: 1, sendFailures: 2 });
  await submit(node, PAYLOAD, signer(), quiet);
  assert.deepEqual(node.sent, [7n, 7n, 7n]); // same nonce every time, never a new transaction
});

test('a send whose answer was lost is not sent again', async () => {
  const node = fakeNode({ sendFailures: 1, lostAnswer: true });
  await submit(node, PAYLOAD, signer(), quiet);
  assert.equal(node.sent.length, 1);
});

test('other errors are not retried, and retries are bounded', async () => {
  let calls = 0;
  await assert.rejects(withRetry('x', async () => { calls += 1; throw new Error('invalid parameter'); }, quiet));
  assert.equal(calls, 1);
  calls = 0;
  await assert.rejects(withRetry('x', async () => { calls += 1; drop(); }, quiet));
  assert.equal(calls, 4);
});

test('register_data payloads build a RegisterData transaction', async () => {
  const p = loadPayload(JSON.stringify({ network: 'testnet', kind: 'register_data',
                                         sender: SENDER, data_hex: '7b7d' }));
  const node = fakeNode();
  await submit(node, p, signer(), quiet);
  assert.equal(node.sent.length, 1);
  assert.throws(() => loadPayload(JSON.stringify({ network: 'testnet', kind: 'register_data',
                                                   sender: SENDER, data_hex: 'ab'.repeat(257) })), /256/);
  assert.throws(() => loadPayload(JSON.stringify({ network: 'testnet', kind: 'register_data',
                                                   sender: SENDER, data_hex: 'xyz' })), /hex/);
});
