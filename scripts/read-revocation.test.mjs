import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readRevocation } from './read-revocation.mjs';

const TX = 'cd'.repeat(32);

function node(status) {
  return {
    getBlockItemStatus: async () => status,
    getBlockInfo: async () => ({ blockSlotTime: new Date('2026-12-08T09:00:00Z') }),
  };
}

test('reads the sender, the time and the logs of each contract touched', async () => {
  const r = await readRevocation(node({ status: 'finalized', outcome: {
    blockHash: { toString: () => 'b2' },
    summary: { transactionType: 'update', sender: { toString: () => 'acct' }, events: [
      { tag: 'Updated', address: { index: 12801n, subindex: 0n },
        receiveName: { toString: () => 'cis8.revoke' }, events: [{ toJSON: () => 'e8aa' }] },
      { tag: 'Resumed', address: { index: 1n, subindex: 0n }, success: true },
    ] } } }), TX);
  assert.deepEqual(r, { tx: TX, block: 'b2', time: '2026-12-08T09:00:00.000Z', sender: 'acct',
    updates: [{ contract: { index: '12801', subindex: '0' }, entrypoint: 'cis8.revoke',
                logs: ['e8aa'] }] });
});

test('refuses what is not a finalized contract update', async () => {
  await assert.rejects(readRevocation(node({ status: 'committed' }), TX), /not finalized/);
  await assert.rejects(readRevocation(node({ status: 'finalized', outcome: {
    blockHash: 'b', summary: { transactionType: 'registerData', sender: 'a' } } }), TX),
    /not a contract update/);
});
