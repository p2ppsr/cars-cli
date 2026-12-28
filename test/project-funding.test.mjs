import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertProjectBalanceAtLeast, ensureProjectBalance, projectFunding } from '../dist/index.js';

const config = { projectID: 'aa'.repeat(16) };
const response = billing => ({ id: config.projectID, billing });

test('exempt and subscription projects bypass cash checks, retain balances and never request payment', async t => {
  const log = t.mock.method(console, 'log', () => {});
  for (const billing of [
    { balance: -108, disabled: true }, { balance: 0, fundingExempt: true, discountBps: 10000 },
    { balance: 50, fundingExempt: true, serviceCreditSats: 1 },
  ]) {
    const info = response(billing);
    const read = async () => info;
    assert.equal(await assertProjectBalanceAtLeast(config, 1, read), info);
    await ensureProjectBalance(config, 100, 500, read, () => assert.fail('no payment allowed'));
    assert.equal(log.mock.calls.at(-1).arguments[0], 'CARS_BALANCE_READY balance=' + billing.balance + ' fundingExempt=true');
  }
});

test('legacy responses and partial discounts still require real funding', async () => {
  for (const extra of [{}, { discountBps: 9000 }, { fundingExempt: 'true', disabled: 1 }, { fundingExempt: false }]) {
    const read = async () => response({ balance: 0, ...extra });
    await assert.rejects(assertProjectBalanceAtLeast(config, 1, read), /at least 1/);
    await assert.rejects(ensureProjectBalance(config, 50, undefined, read), /at least 50/);
  }
  let balance = 3;
  const read = async () => response({ balance });
  const paid = [];
  const pay = async (cfg, amount, target) => { paid.push([cfg, amount, target]); balance += amount };
  await ensureProjectBalance(config, 50, 100, read, pay);
  await ensureProjectBalance(config, 50, 100, read, pay);
  assert.deepEqual(paid, [[config, 97, 100]]);
  assert.equal((await assertProjectBalanceAtLeast(config, 1, read)).billing.balance, 100);
});

test('post-payment reconciliation stops on policy changes and still rejects insufficient funding', async () => {
  let exempt = false;
  const read = async () => response({ balance: 0, fundingExempt: exempt });
  await assert.rejects(ensureProjectBalance(config, 1, 100, read, () => {}), /still 0/);
  await ensureProjectBalance(config, 1, 100, read, () => { exempt = true });
  await assert.rejects(ensureProjectBalance(config, 10, 9, read), /--topup-to/);
});

test('wrong-project or malformed responses cannot authorize a release or cause automatic payment', async () => {
  for (const info of [
    { id: 'different', billing: { balance: 1, disabled: true } },
    ...[undefined, '', ' ', null, false, NaN, {}, 'NaN'].map(balance => response({ balance })),
  ]) {
    assert.throws(() => projectFunding(info, config.projectID));
    await assert.rejects(ensureProjectBalance(config, 1, 10, () => info, () => assert.fail('no payment allowed')), /balance|match/);
  }
  assert.equal(projectFunding(response({ balance: '17' }), config.projectID).balance, 17);
});
