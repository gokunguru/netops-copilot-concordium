import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readAnchor } from './read-anchor.mjs';

const TX = 'ab'.repeat(32);

function node(status) {
  return {
    getBlockItemStatus: async () => status,
    getBlockInfo: async () => ({ blockSlotTime: new Date('2026-12-07T18:00:00Z') }),
  };
}

test('reads who registered which data, and when', async () => {
  const a = await readAnchor(node({ status: 'finalized', outcome: {
    blockHash: { toString: () => 'b1' },
    summary: { sender: { toString: () => 'acct' }, dataRegistered: { data: '7b7d' } } } }), TX);
  assert.deepEqual(a, { tx: TX, block: 'b1', time: '2026-12-07T18:00:00.000Z',
                        sender: 'acct', data_hex: '7b7d' });
});

test('refuses a transaction that is not finalized or registered no data', async () => {
  await assert.rejects(readAnchor(node({ status: 'committed' }), TX), /not finalized/);
  await assert.rejects(readAnchor(node({ status: 'finalized', outcome: {
    blockHash: 'b', summary: { sender: 'a' } } }), TX), /no data/);
});
