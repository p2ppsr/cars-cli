import assert from 'node:assert/strict';
import test from 'node:test';
import { AuthFetch, PaymentTransportError, PrivateKey, ProtoWallet } from '@bsv/sdk';
import { getProjectInfoWithClient, StorageAuthWallet, topUpProjectBalanceWithClient } from '../dist/index.js';

const config = { CARSCloudURL: 'https://cars.invalid/', projectID: 'ab'.repeat(16) };
const project = config.CARSCloudURL + 'api/v1/project/' + config.projectID;
const info = billing => Response.json({ id: config.projectID, billing });

test('storage authenticates as the configured wallet without forwarding a payment action', async t => {
  const wallet = new ProtoWallet(PrivateKey.fromRandom());
  wallet.createAction = t.mock.fn(() => assert.fail('storage requested a payment'));
  const storageWallet = new StorageAuthWallet(wallet);
  const identity = await wallet.getPublicKey({ identityKey: true });
  assert.deepEqual(await storageWallet.getPublicKey({ identityKey: true }), identity);
  await assert.rejects(storageWallet.createAction({ options: { noSend: true } }), /does not authorize/);
  assert.equal(wallet.createAction.mock.callCount(), 0);
});

test('project policy cannot fall back to an unauthenticated response', async () => {
  const requests = [];
  const transport = async url => {
    requests.push(url);
    if (url.endsWith('/.well-known/auth')) return new Response('Not found', { status: 404 });
    return info({ balance: -2, fundingExempt: true });
  };
  const wallet = new ProtoWallet(PrivateKey.fromRandom());
  const client = new AuthFetch(wallet, undefined, undefined, undefined, {}, transport);
  await assert.rejects(getProjectInfoWithClient(client, config), /auth/i);
  assert.deepEqual(requests, [config.CARSCloudURL + '.well-known/auth']);
});

test('a newly exempt project stops before the quote or payment', async () => {
  const requests = [];
  const client = { fetch: async (url, options) => {
    requests.push(url);
    assert.equal(options.requireMutualAuth, true);
    assert.equal(options.allowPayments, false);
    return info({ balance: -2, fundingExempt: true });
  }};
  await topUpProjectBalanceWithClient(client, config, 5, 3);
  assert.deepEqual(requests, [project + '/info']);
});

test('a payment challenge on project info or a missing or malformed quote stops the top-up', async () => {
  for (const response of [
    { info: new Response('challenge', { status: 402 }) },
    { quote: new Response('challenge', { status: 402 }) },
    { quote: new Response('not found', { status: 404 }) },
    ...[{}, { maxAmount: -1 }, { maxAmount: '5abc' }, { maxAmount: 7, currency: 'USD' }]
      .map(value => ({ quote: Response.json(value) })),
  ]) {
    const requests = [];
    const client = { fetch: async (url, options) => {
      requests.push(url);
      assert.equal(options.requireMutualAuth, true);
      assert.equal(options.allowPayments, false);
      if (url === project + '/info') return response.info ?? info({ balance: 0 });
      assert.equal(url, project + '/pay/quote');
      return response.quote;
    }};
    await assert.rejects(topUpProjectBalanceWithClient(client, config, 7), /Project info failed|Top-up quote failed|Invalid project top-up quote/);
    assert.deepEqual(requests, response.info ? [project + '/info'] : [project + '/info', project + '/pay/quote']);
  }
});

test('only explicit top-up chunks opt in to payment and each gets one delivery attempt', async t => {
  t.mock.method(console, 'log', () => {});
  const payments = [];
  const client = { fetch: async (url, options) => {
    assert.equal(options.method, 'POST');
    assert.equal(options.requireMutualAuth, true);
    assert.equal(options.allowPayments, url === project + '/pay');
    if (url === project + '/info') return info({ balance: 0, fundingExempt: true });
    if (url === project + '/pay/quote') return Response.json({ data: { maxAmount: 2, currency: 'satoshis' } });
    assert.equal(url, project + '/pay');
    assert.equal(options.paymentRetryAttempts, 1);
    const body = JSON.parse(options.body);
    payments.push(body);
    return Response.json({ data: body });
  }};
  await topUpProjectBalanceWithClient(client, config, 3);
  assert.deepEqual(payments, [{ amount: 2 }, { amount: 1 }]);
});

test('an uncertain SDK payment is reconciled without issuing a replacement', async t => {
  t.mock.method(console, 'log', () => {});
  t.mock.method(console, 'error', () => {});
  for (const credit of [0, 1, 2]) {
    let reads = 0;
    let attempts = 0;
    const client = { fetch: async (url, options) => {
      if (url === project + '/info') {
        assert.equal(options.allowPayments, false);
        return info({ balance: reads++ === 0 ? 0 : credit });
      }
      if (url === project + '/pay/quote') return Response.json({ maxAmount: 2 });
      assert.equal(url, project + '/pay');
      assert.equal(++attempts, 1);
      throw new PaymentTransportError('ERR_PAYMENT_OUTCOME_UNKNOWN', 'Submission not confirmed');
    }};
    const result = topUpProjectBalanceWithClient(client, config, 2);
    if (credit === 2) await result;
    else await assert.rejects(result, /Check the wallet and project ledger/);
    assert.equal(reads, 2);
    assert.equal(attempts, 1);
  }
});
