import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApiError } from '../src/types.ts';
import { MAX_SAVE_BYTES, readBody, savePayload } from '../src/validation.ts';

function errorCode(code: string, status: number) {
  return (error: unknown) => error instanceof ApiError && error.code === code && error.status === status;
}

test('save parser preserves spacing, ordering and UTF-8 characters consumed by the Godot hash', () => {
  const original = '{"settings":{"language":"português"},"profile": {"version": 10}}\n';
  assert.deepEqual(savePayload({ version: 17, save: original }), { version: 17, save: original });
});

test('save parser enforces byte count and bounded structures', () => {
  assert.throws(() => savePayload({
    version: 0, save: '{"profile":{"version":10},"settings":{"language":"' + 'ç'.repeat(MAX_SAVE_BYTES / 2) + '"}}',
  }), errorCode('invalid_save', 400));

  const deepObject = Array.from({ length: 15 }).reduce<unknown>((nested, _) => ({ wrap: nested }), true);
  assert.throws(() => savePayload({ version: 0, save: JSON.stringify({
    profile: { version: 10 }, progress: { unlocked: deepObject },
  }) }), errorCode('invalid_save', 400));

  const tooManyNodes = [
    Array.from({ length: 10_000 }, () => true),
    Array.from({ length: 2_010 }, () => true),
  ];
  assert.throws(() => savePayload({ version: 0, save: JSON.stringify({
    profile: { version: 10 }, boosters: { selected: tooManyNodes },
  }) }), errorCode('invalid_save', 400));
});

test('save rejects prototype keys and raw purchase tokens inside otherwise allowed sections', () => {
  const digest = 'd'.repeat(64);
  assert.throws(() => savePayload({
    version: 0, save: '{"profile":{"version":10},"progress":{"unlocked":{"__proto__":{}}}}',
  }), errorCode('invalid_save', 400));
  for (const billing of [
    { local_receipts: { 'actual-order-token': 'coins_500' } },
    { local_receipts: { [digest]: 'coins_fake' } },
  ]) {
    assert.throws(() => savePayload({
      version: 0, save: JSON.stringify({ profile: { version: 10 }, billing }),
    }), errorCode('invalid_save', 400));
  }
  const save = JSON.stringify({ profile: { version: 10 }, billing: { local_receipts: { [digest]: 'coins_500' } } });
  assert.deepEqual(savePayload({ version: 1, save }), { version: 1, save });
});

test('body reader rejects malformed UTF-8 rather than normalizing bytes used by signatures', async () => {
  const request = new Request('https://example.test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: Uint8Array.from([0x7b, 0xc3, 0x28, 0x7d]),
  });
  await assert.rejects(readBody(request, 32), errorCode('invalid_request', 400));
});
