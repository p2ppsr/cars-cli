import assert from 'node:assert/strict';
import test from 'node:test';
import { AuthFetch, LockingScript, PaymentTransportError, PrivateKey, ProtoWallet, Transaction, UnlockingScript } from '@bsv/sdk';
import { getProjectInfoWithClient, StorageAuthWallet, TopUpWallet, topUpProjectBalanceWithClient } from '../dist/index.js';

const config = { CARSCloudURL: 'https://cars.invalid/', projectID: 'ab'.repeat(16) };
const project = config.CARSCloudURL + 'api/v1/project/' + config.projectID;
const info = billing => Response.json({ id: config.projectID, billing });
const recipient = PrivateKey.fromRandom().toPublicKey().toString();
const quote = data => Response.json(data, { headers: { 'x-bsv-auth-identity-key': recipient } });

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
    { quote: Response.json({ maxAmount: 2 }) },
    ...[{}, { maxAmount: -1 }, { maxAmount: '5abc' }, { maxAmount: 7, currency: 'USD' }]
      .map(value => ({ quote: quote(value) })),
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
    if (url === project + '/pay/quote') return quote({ data: { maxAmount: 2, currency: 'satoshis' } });
    assert.equal(url, project + '/pay');
    assert.equal(options.paymentRetryAttempts, 1);
    assert.equal(options.expectedIdentityKey, recipient);
    const body = JSON.parse(options.body);
    payments.push(body);
    return Response.json({ data: { ...body, projectId: config.projectID.toUpperCase() } });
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
      if (url === project + '/pay/quote') return quote({ maxAmount: 2 });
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

test('the wallet accepts one exact preparation and one matching submission', async () => {
  // An unsigned, synthetic transaction satisfies the SDK result checks.
  // No signing service or broadcaster is involved.
  const source = new Transaction();
  source.addOutput({ lockingScript: LockingScript.fromHex('51'), satoshis: 6 });
  const tx = new Transaction();
  tx.addInput({ sourceTransaction: source, sourceOutputIndex: 0, unlockingScript: new UnlockingScript() });
  tx.addOutput({ lockingScript: LockingScript.fromHex('51'), satoshis: 5 });
  const txid = tx.id('hex');
  const actions = [];
  const wallet = new TopUpWallet({
    createAction: async args => {
      actions.push(args);
      if (args.options.noSend) return { txid, tx: tx.toAtomicBEEF() };
      return { sendWithResults: [{ txid, status: 'unproven' }] };
    },
  }, 5);
  const prepare = (...amounts) => wallet.createAction({
    description: 'Synthetic payment',
    outputs: amounts.map(satoshis => ({ lockingScript: '51', satoshis, outputDescription: 'Test output' })),
    options: { noSend: true, randomizeOutputs: false, acceptDelayedBroadcast: false },
  });
  const deliver = (...sendWith) => wallet.createAction({
    description: 'Synthetic delivery', options: { sendWith, acceptDelayedBroadcast: false },
  });
  for (const amounts of [[5000], [3], [5, 1], [3, 2]]) {
    await assert.rejects(prepare(...amounts), /authorized top-up/);
  }
  await assert.rejects(deliver(txid), /authorized top-up/);
  assert.equal(actions.length, 0);
  assert.equal((await prepare(5)).txid, txid);
  await assert.rejects(prepare(5), /authorized top-up/);
  await assert.rejects(deliver('ff'.repeat(32)), /authorized top-up/);
  await assert.rejects(deliver(txid, txid), /authorized top-up/);
  await deliver(txid);
  await assert.rejects(deliver(txid), /authorized top-up/);
  assert.equal(actions.length, 2);
});

test('HTTP failures and partial or malformed credits never authorize a second payment', async t => {
  t.mock.method(console, 'log', () => {});
  for (const response of [
    new Response('gateway timeout', { status: 504 }),
    new Response('server error', { status: 500 }),
    ...[{}, { amount: 0 }, { amount: 2 }, { amount: 6 }, { amount: '5' },
      { amount: 5, projectId: 'ff'.repeat(16) }].map(body => Response.json(body)),
  ]) {
    const attempts = [];
    const client = { fetch: async (url, options) => {
      if (url === project + '/info') return info({ balance: 0 });
      if (url === project + '/pay/quote') return quote({ maxAmount: 100 });
      assert.equal(url, project + '/pay');
      attempts.push(JSON.parse(options.body).amount);
      return response;
    }};
    await assert.rejects(topUpProjectBalanceWithClient(client, config, 5), /Check the wallet and project ledger/);
    assert.deepEqual(attempts, [5]);
  }
});

test('a late response after the outer deadline cannot cause another payment', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const started = Promise.withResolvers();
  const late = Promise.withResolvers();
  const attempts = [];
  const client = { fetch: async (url, options) => {
    if (url === project + '/info') return info({ balance: 0 });
    if (url === project + '/pay/quote') return quote({ maxAmount: 100 });
    attempts.push(JSON.parse(options.body).amount);
    started.resolve(options.signal);
    return late.promise;
  }};
  const result = topUpProjectBalanceWithClient(client, config, 5);
  const signal = await started.promise;
  t.mock.timers.tick(2 ** 31 - 1);
  await assert.rejects(result, /Check the wallet and project ledger/);
  assert.equal(signal.aborted, true);
  late.resolve(Response.json({ amount: 5 }));
  await late.promise;
  assert.deepEqual(attempts, [5]);
});

test('a balance change cannot expand the initial authorization', async () => {
  const requests = [];
  const client = { fetch: async url => {
    requests.push(url);
    return info({ balance: -1 });
  }};
  await assert.rejects(topUpProjectBalanceWithClient(client, config, 5, 5), /beyond the authorized/);
  for (const amount of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity]) {
    await assert.rejects(topUpProjectBalanceWithClient(client, config, amount), /positive whole/);
  }
  assert.deepEqual(requests, [project + '/info']);
});
