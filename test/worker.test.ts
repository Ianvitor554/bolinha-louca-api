import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { test, type TestContext } from 'node:test';
import worker from '../src/index.ts';

const PROJECT = 'https://testref.supabase.co';
const ORIGIN = 'https://bolinha.example';
const PLAYER = '830cb1ea-354a-458c-b9da-54a3f561abfa';
const OTHER = 'b8df5df8-3651-43e6-96e6-eaa6dc05f7e9';
const JWT = ['eyJhbGciOiJSUzI1NiJ9', 'eyJzdWIiOiJ0ZXN0In0', 'signature-only-test-fixture'].join('.');
const TEST_EMAIL = 'jogador@example.test';
const PASSWORD = 'fixture-local-only-24086';
const PUBLIC_KEY = 'sb_publishable_fixture_local_only';
const PRIVATE_KEY = 'sb_secret_fixture_never_return_this';
const HMAC_KEY = Buffer.alloc(32, 19);
const REWARD_SECRET = HMAC_KEY.toString('base64url');

type Dispatch = Parameters<typeof worker.fetch>;
type Env = Dispatch[1];
type Upstream = (call: Request, url: URL) => Response | Promise<Response>;
type Binding = { limit(input: { key: string }): Promise<{ success: boolean }> };

function allowance(success = true): Binding {
  return { async limit() { return { success }; } };
}

function environment(overrides: Partial<Env> = {}): Env {
  return {
    SUPABASE_URL: PROJECT,
    SUPABASE_PUBLISHABLE_KEY: PUBLIC_KEY,
    SUPABASE_SECRET_KEY: PRIVATE_KEY,
    ALLOWED_ORIGINS: ORIGIN,
    REWARD_SIGNING_SECRET: REWARD_SECRET,
    PUBLIC_RATE_LIMIT: allowance(),
    AUTH_RATE_LIMIT: allowance(),
    USER_RATE_LIMIT: allowance(),
    ...overrides,
  } as Env;
}

function upstream(t: TestContext, handler: Upstream) {
  return t.mock.method(globalThis, 'fetch', async (input: Request | URL | string, init?: RequestInit) => {
    const request = new Request(input, init);
    assert.equal(new URL(request.url).origin, PROJECT, 'no real HTTP provider is used in these route tests');
    return handler(request, new URL(request.url));
  });
}

function request(path: string, init: RequestInit = {}): Request {
  return new Request('https://api.example' + path, init);
}

function send(path: string, init: RequestInit = {}, env = environment()) {
  return (worker.fetch as (request: Request, env: Env, ctx?: unknown) => Promise<Response> | Response)(request(path, init), env, {});
}

function credentials(extra: Record<string, string> = {}) {
  return { Authorization: 'Bearer ' + JWT, ...extra };
}

function jsonRequest(method: string, value: unknown, headers = credentials()): RequestInit {
  return { method, headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(value) };
}

function captureProbeLogs(t: TestContext) {
  const lines: string[] = [];
  const capture = (...items: unknown[]) => { lines.push(items.map(String).join(' ')); };
  t.mock.method(console, 'info', capture);
  t.mock.method(console, 'warn', capture);
  return {
    lines,
    events: () => lines.filter(line => line.includes('"event":"supabase_probes"')).map(line => JSON.parse(line)),
    operatorFailures: () => lines.filter(line => line.includes('"event":"operator_auth_failed"')).map(line => JSON.parse(line)),
  };
}

test('remote plaintext transport and unauthenticated reconciliation are rejected before external requests', async t => {
  const network = upstream(t, () => assert.fail('rejected requests must not call providers'));
  const insecure = await worker.fetch(new Request('http://api.example/v1/account/login',
    jsonRequest('POST', { email: TEST_EMAIL, password: PASSWORD }, {})), environment());
  assert.equal(insecure.status, 400);
  assert.equal((await insecure.json()).error, 'https_required');
  const operation = await send('/v1/internal/billing/refunds',
    jsonRequest('POST', {}, { Authorization: 'Bearer ' + 'x'.repeat(43) }),
    environment({ OPS_TOKEN: 'y'.repeat(43) }));
  assert.equal(operation.status, 403);
  assert.equal(network.mock.callCount(), 0);
});

test('Supabase diagnostics reject unauthorized and browser callers without contacting Supabase', async t => {
  const network = upstream(t, () => assert.fail('diagnostics must authorize before probing'));
  const logs = captureProbeLogs(t);
  const ops = 'x'.repeat(43);
  const env = environment({ OPS_TOKEN: ops });
  const route = '/v1/internal/diagnostics/supabase';
  assert.equal((await send(route, {}, env)).status, 403);
  assert.equal((await send(route, {}, environment())).status, 503);
  assert.equal((await send(route, { headers: credentials() }, env)).status, 403);
  assert.equal((await send(route, {
    headers: { Authorization: 'Bearer ' + ops, Origin: ORIGIN },
  }, env)).status, 403);
  assert.equal(network.mock.callCount(), 0);
  assert.deepEqual(logs.events(), []);
});

test('operator accepts RFC Bearer spacing and case while preserving exact opaque token bytes', async t => {
  const logs = captureProbeLogs(t);
  const network = upstream(t, () => new Response(null, { status: 200 }));
  const route = '/v1/internal/diagnostics/supabase';
  const minimum = 'aB_-'.repeat(11).slice(0, 43);
  const maximum = 'Z4-_'.repeat(22).slice(0, 86);
  const cases = [
    { token: minimum, authorization: 'Bearer ' + minimum },
    { token: minimum, authorization: 'bEaReR   ' + minimum },
    { token: maximum, authorization: 'BEARER ' + maximum },
  ];
  for (const { token, authorization } of cases) {
    const response = await send(route, { headers: { Authorization: authorization } }, environment({ OPS_TOKEN: token }));
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: 'ok', auth: 'ok', data_api: 'ok' });
  }
  assert.equal(network.mock.callCount(), 2 * cases.length);
  assert.deepEqual(logs.operatorFailures(), []);
});

test('invalid operator presentations stay unauthorized and only log a fixed internal reason', async t => {
  const logs = captureProbeLogs(t);
  const network = upstream(t, () => assert.fail('rejected operator token must not run either upstream probe'));
  const route = '/v1/internal/diagnostics/supabase';
  const ops = 'aB_-'.repeat(11).slice(0, 43);
  const cases = [
    [undefined, 'authorization_missing'],
    ['Basic ' + ops, 'authorization_malformed'],
    ['Bearer\t' + ops, 'authorization_malformed'],
    ['Bearer\u00a0' + ops, 'authorization_malformed'],
    ['Bearer Bearer ' + ops, 'authorization_malformed'],
    ['Bearer "' + ops + '"', 'authorization_malformed'],
    ['Bearer ' + ops.slice(1), 'authorization_malformed'],
    ['Bearer ' + ops.repeat(3), 'authorization_malformed'],
    ['Bearer ' + ops + '=', 'authorization_malformed'],
    ['Bearer ' + ops + '+', 'authorization_malformed'],
    ['Bearer ' + ops + ', Bearer ' + ops, 'authorization_malformed'],
    ['Bearer ' + ops.toUpperCase(), 'token_mismatch'],
    ['Bearer ' + ops.slice(0, -1) + 'q', 'token_mismatch'],
  ] as const;
  const expectedLogs = [];
  for (const [authorization, reason] of cases) {
    const headers = authorization === undefined ? {} : { Authorization: authorization };
    const response = await send(route, { headers }, environment({ OPS_TOKEN: ops }));
    assert.equal(response.status, 403);
    assert.deepEqual(await response.json(), { error: 'not_authorized' });
    expectedLogs.push({
      event: 'operator_auth_failed',
      requestId: response.headers.get('x-request-id'),
      route: 'supabase_diagnostics',
      status: 403,
      reason,
    });
  }
  assert.equal(network.mock.callCount(), 0);
  assert.deepEqual(logs.events(), []);
  assert.deepEqual(logs.operatorFailures(), expectedLogs);
  const logged = logs.lines.join(' ');
  for (const sensitive of [ops, ops.toUpperCase(), createHash('sha256').update(ops).digest('hex')]) {
    assert.equal(logged.includes(sensitive), false);
  }
});

test('missing or malformed operator bindings return 503 and do not query Supabase', async t => {
  const logs = captureProbeLogs(t);
  const network = upstream(t, () => assert.fail('invalid operator binding must not contact Supabase'));
  const route = '/v1/internal/diagnostics/supabase';
  const ops = 'aB_-'.repeat(11).slice(0, 43);
  const cases = [
    [undefined, 'binding_missing'],
    ['', 'binding_missing'],
    [' ' + ops, 'binding_invalid'],
    [ops + '\n', 'binding_invalid'],
    [ops + '=', 'binding_invalid'],
    [ops.slice(1), 'binding_invalid'],
  ] as const;
  const expectedLogs = [];
  for (const [binding, reason] of cases) {
    const response = await send(route, { headers: { Authorization: 'Bearer ' + ops } },
      environment({ OPS_TOKEN: binding }));
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'operations_unavailable' });
    expectedLogs.push({
      event: 'operator_auth_failed',
      requestId: response.headers.get('x-request-id'),
      route: 'supabase_diagnostics',
      status: 503,
      reason,
    });
  }
  assert.equal(network.mock.callCount(), 0);
  assert.deepEqual(logs.events(), []);
  assert.deepEqual(logs.operatorFailures(), expectedLogs);
  assert.equal(logs.lines.join(' ').includes(ops), false);
});

test('protected diagnostics only make two read-only requests and discard upstream bodies', async t => {
  const logs = captureProbeLogs(t);
  const calls = new Set<string>();
  upstream(t, (call, url) => {
    calls.add(url.pathname);
    assert.equal(url.search, '');
    assert.equal(call.method, 'GET');
    assert.equal(call.redirect, 'manual');
    assert.equal(call.signal.aborted, false);
    assert.equal(call.headers.get('authorization'), null);
    if (url.pathname === '/auth/v1/health') {
      assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
      assert.equal(call.headers.get('accept'), 'application/json');
    } else {
      assert.equal(url.pathname, '/rest/v1/');
      assert.equal(call.headers.get('apikey'), PRIVATE_KEY);
      assert.equal(call.headers.get('accept'), 'application/openapi+json');
    }
    return new Response('private fixture and intentionally non-JSON body: ' + PRIVATE_KEY);
  });
  const ops = 'x'.repeat(43);
  const result = await send('/v1/internal/diagnostics/supabase', {
    headers: { Authorization: 'Bearer ' + ops },
  }, environment({ OPS_TOKEN: ops }));
  assert.equal(result.status, 200);
  assert.equal(result.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await result.json(), { status: 'ok', auth: 'ok', data_api: 'ok' });
  assert.deepEqual(calls, new Set(['/auth/v1/health', '/rest/v1/']));
  assert.deepEqual(logs.events(), [{
    event: 'supabase_probes',
    requestId: result.headers.get('x-request-id'),
    auth: { category: 'ok', http_status: 200 },
    data_api: { category: 'ok', http_status: 200 },
  }]);
  assert.equal(logs.lines.join(' ').includes(PRIVATE_KEY), false);
});

test('Supabase diagnostics reduce failures to fixed statuses without disclosing details', async t => {
  const logs = captureProbeLogs(t);
  const network = upstream(t, (_call, url) => {
    const status = url.pathname === '/auth/v1/health' ? 200 : 401;
    return new Response(PRIVATE_KEY, { status });
  });
  const ops = 'x'.repeat(43);
  const headers = { Authorization: 'Bearer ' + ops };
  const route = '/v1/internal/diagnostics/supabase';
  const rejected = await send(route, { headers }, environment({ OPS_TOKEN: ops }));
  assert.equal(rejected.status, 503);
  assert.deepEqual(await rejected.json(), { status: 'degraded', auth: 'ok', data_api: 'unavailable' });
  const unconfigured = await send(route, { headers }, environment({ OPS_TOKEN: ops, SUPABASE_SECRET_KEY: undefined }));
  assert.equal(unconfigured.status, 503);
  assert.deepEqual(await unconfigured.json(), { status: 'degraded', auth: 'ok', data_api: 'unavailable' });
  assert.equal(network.mock.callCount(), 3);
  assert.deepEqual(logs.events(), [
    {
      event: 'supabase_probes',
      requestId: rejected.headers.get('x-request-id'),
      auth: { category: 'ok', http_status: 200 },
      data_api: { category: 'authentication', http_status: 401 },
    },
    {
      event: 'supabase_probes',
      requestId: unconfigured.headers.get('x-request-id'),
      auth: { category: 'ok', http_status: 200 },
      data_api: { category: 'configuration', http_status: null, reason: 'missing_key' },
    },
  ]);
  assert.equal(logs.lines.join(' ').includes(PRIVATE_KEY), false);
});

test('Supabase diagnostics report invalid URL and malformed keys without attempting requests', async t => {
  const logs = captureProbeLogs(t);
  const network = upstream(t, () => assert.fail('a configuration error must not contact Supabase'));
  const ops = 'x'.repeat(43);
  const headers = { Authorization: 'Bearer ' + ops };
  const route = '/v1/internal/diagnostics/supabase';
  const invalidOrigin = await send(route, { headers }, environment({ OPS_TOKEN: ops, SUPABASE_URL: PROJECT + '/auth/v1' }));
  const missingOrigin = await send(route, { headers }, environment({ OPS_TOKEN: ops, SUPABASE_URL: undefined }));
  const invalidKeys = await send(route, { headers }, environment({
    OPS_TOKEN: ops, SUPABASE_PUBLISHABLE_KEY: PRIVATE_KEY, SUPABASE_SECRET_KEY: PUBLIC_KEY,
  }));
  const responses = [invalidOrigin, missingOrigin, invalidKeys];
  for (const result of responses) {
    assert.equal(result.status, 503);
    assert.deepEqual(await result.json(), { status: 'degraded', auth: 'unavailable', data_api: 'unavailable' });
  }
  assert.equal(network.mock.callCount(), 0);
  assert.deepEqual(logs.events(), ['invalid_url', 'missing_url', 'invalid_key'].map((reason, index) => ({
    event: 'supabase_probes',
    requestId: responses[index].headers.get('x-request-id'),
    auth: { category: 'configuration', http_status: null, reason },
    data_api: { category: 'configuration', http_status: null, reason },
  })));
  const log = logs.lines.join(' ');
  for (const sensitive of [ops, PROJECT, PUBLIC_KEY, PRIVATE_KEY]) assert.equal(log.includes(sensitive), false);
});

test('Supabase diagnostic logs distinguish upstream HTTP outcomes without forwarding redirects', async t => {
  const scenarios = [
    { status: 403, category: 'authentication' },
    { status: 302, category: 'redirect', headers: { Location: 'https://do-not-follow.example/' } },
    { status: 404, category: 'configuration' },
    { status: 406, category: 'configuration' },
    { status: 429, category: 'rate_limited' },
    { status: 525, category: 'tls' },
    { status: 526, category: 'tls' },
    { status: 530, category: 'dns', headers: { 'cf-error-type': '1016' } },
    { status: 530, category: 'service_unavailable' },
    { status: 503, category: 'service_unavailable' },
    { status: 540, category: 'service_unavailable' },
    { status: 400, category: 'http_error' },
  ];
  for (const scenario of scenarios) {
    await t.test(String(scenario.status) + ' ' + scenario.category, async current => {
      const logs = captureProbeLogs(current);
      const network = upstream(current, (call, url) => {
        assert.equal(call.redirect, 'manual');
        if (url.pathname === '/auth/v1/health') return new Response(null, { status: 200 });
        return new Response(TEST_EMAIL, { status: scenario.status, headers: scenario.headers as HeadersInit });
      });
      const ops = 'x'.repeat(43);
      const result = await send('/v1/internal/diagnostics/supabase', {
        headers: { Authorization: 'Bearer ' + ops },
      }, environment({ OPS_TOKEN: ops }));
      assert.equal(result.status, 503);
      assert.deepEqual(await result.json(), { status: 'degraded', auth: 'ok', data_api: 'unavailable' });
      assert.equal(network.mock.callCount(), 2);
      assert.deepEqual(logs.events()[0].data_api, { category: scenario.category, http_status: scenario.status });
      assert.equal(logs.lines.join(' ').includes(TEST_EMAIL), false);
      assert.equal(logs.lines.join(' ').includes('do-not-follow.example'), false);
    });
  }
});

test('Supabase diagnostic logs classify known transport errors and leave generic failures unspecified', async t => {
  const scenarios = [
    { category: 'dns', error: new TypeError(TEST_EMAIL, { cause: Object.assign(new Error(PRIVATE_KEY), { code: 'ENOTFOUND' }) }) },
    { category: 'tls', error: new TypeError(TEST_EMAIL, { cause: Object.assign(new Error(PRIVATE_KEY), { code: 'ERR_TLS_CERT_ALTNAME_INVALID' }) }) },
    { category: 'timeout', error: new DOMException(PRIVATE_KEY, 'TimeoutError') },
    { category: 'transport', error: new TypeError(TEST_EMAIL) },
  ];
  for (const { category, error } of scenarios) {
    await t.test(category, async current => {
      const logs = captureProbeLogs(current);
      upstream(current, (_call, url) => {
        if (url.pathname === '/auth/v1/health') throw error;
        return new Response(null, { status: 200 });
      });
      const ops = 'x'.repeat(43);
      const result = await send('/v1/internal/diagnostics/supabase', {
        headers: { Authorization: 'Bearer ' + ops },
      }, environment({ OPS_TOKEN: ops }));
      assert.equal(result.status, 503);
      assert.deepEqual(await result.json(), { status: 'degraded', auth: 'unavailable', data_api: 'ok' });
      assert.deepEqual(logs.events()[0].auth, { category, http_status: null });
      const log = logs.lines.join(' ');
      for (const sensitive of [ops, PROJECT, TEST_EMAIL, PRIVATE_KEY]) assert.equal(log.includes(sensitive), false);
    });
  }
});

function testUser(call: Request) {
  assert.equal(call.method, 'GET');
  assert.equal(call.headers.get('Authorization'), 'Bearer ' + JWT);
  assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
  return Response.json({
    id: PLAYER, email: TEST_EMAIL, email_confirmed_at: '2026-12-07T00:00:00Z',
    user_metadata: { display_name: 'Jogadora' },
  });
}

function serviceHeaders(call: Request) {
  assert.equal(call.headers.get('apikey'), PRIVATE_KEY);
  assert.notEqual(call.headers.get('Authorization'), 'Bearer ' + JWT);
}

test('health works without provider credentials and carries no deployment secrets', async t => {
  const network = upstream(t, () => assert.fail('health must not query a provider'));
  const result = await send('/health', {}, {
    PUBLIC_RATE_LIMIT: allowance(), ALLOWED_ORIGINS: '',
  } as Env);
  assert.equal(result.status, 200);
  assert.equal((await result.json()).status, 'ok');
  assert.equal(network.mock.callCount(), 0);
});

test('CORS preflight authorizes only exact allowlisted origins and routes without upstream access', async t => {
  const network = upstream(t, () => assert.fail('preflight must never call upstream'));
  const preflight = async (origin: string) => send('/v1/account/save', {
    method: 'OPTIONS', headers: {
      Origin: origin, 'Access-Control-Request-Method': 'PUT',
      'Access-Control-Request-Headers': 'authorization, content-type',
    },
  });
  const allowed = await preflight(ORIGIN);
  assert.ok([200, 204].includes(allowed.status));
  assert.equal(allowed.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  assert.match(allowed.headers.get('Vary') ?? '', /origin/i);
  assert.notEqual(allowed.headers.get('Access-Control-Allow-Credentials'), 'true');
  assert.match(allowed.headers.get('Access-Control-Allow-Methods') ?? '', /PUT/);
  for (const origin of ['https://bolinha.example.attacker.test', 'http://bolinha.example', 'null', 'https://bolinha.example:444']) {
    const denied = await preflight(origin);
    assert.ok(denied.status >= 400, origin);
    assert.equal(denied.headers.get('Access-Control-Allow-Origin'), null);
  }
  assert.equal(network.mock.callCount(), 0);
});

test('session rejects missing and failed tokens, invoking only Supabase Auth for a JWT-shaped token', async t => {
  const network = upstream(t, (call, url) => {
    assert.equal(url.pathname, '/auth/v1/user');
    assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
    assert.equal(call.headers.get('Authorization'), 'Bearer ' + JWT);
    return Response.json({ message: PRIVATE_KEY, reason: 'invalid JWT' }, { status: 401 });
  });
  const missing = await send('/v1/account/session');
  assert.equal(missing.status, 401);
  assert.equal(network.mock.callCount(), 0);
  const malformed = await send('/v1/account/session', { headers: { Authorization: 'Bearer not-a-jwt' } });
  assert.equal(malformed.status, 401);
  assert.equal(network.mock.callCount(), 0);
  const forged = await send('/v1/account/session', { headers: credentials() });
  assert.equal(forged.status, 401);
  assert.doesNotMatch(await forged.text(), /never_return_this|invalid JWT/);
  assert.equal(network.mock.callCount(), 1);
});

test('failed provider password exchange exposes no message, credential or submitted password', async t => {
  const network = upstream(t, async (call, url) => {
    assert.equal(url.pathname, '/auth/v1/token');
    assert.equal(url.searchParams.get('grant_type'), 'password');
    assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
    const input = await call.json();
    assert.equal(input.email, TEST_EMAIL);
    assert.equal(input.password, PASSWORD);
    return Response.json({ error_description: 'provider-internal-detail ' + PASSWORD }, { status: 400 });
  });
  const result = await send('/v1/account/login', jsonRequest('POST', {
    email: TEST_EMAIL, password: PASSWORD,
  }, {}));
  assert.ok([400, 401].includes(result.status));
  assert.doesNotMatch(await result.text(), /provider-internal-detail|fixture-local-only-24086/);
  assert.equal(network.mock.callCount(), 1);
});

test('login delegates to Supabase and returns its tokens without third-party data', async t => {
  const refreshToken = 'local-refresh-token-fixture-123456';
  upstream(t, async (call, url) => {
    assert.equal(url.pathname, '/auth/v1/token');
    assert.equal(url.searchParams.get('grant_type'), 'password');
    assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
    const input = await call.json();
    assert.deepEqual(input, { email: TEST_EMAIL, password: PASSWORD });
    return Response.json({
      access_token: JWT, refresh_token: refreshToken, expires_in: 3600, token_type: 'bearer',
      user: { id: PLAYER, email: TEST_EMAIL, email_confirmed_at: '2026-12-07T00:00:00Z',
        app_metadata: { ignored_provider_field: 'private-fixture-provider-data' } },
    });
  });
  const result = await send('/v1/account/login', jsonRequest('POST', {
    email: TEST_EMAIL, password: PASSWORD,
  }, {}));
  assert.equal(result.status, 200);
  const plain = await result.text();
  assert.ok(plain.includes(JWT));
  assert.ok(plain.includes(refreshToken));
  assert.doesNotMatch(plain, /private-fixture-provider-data|fixture-local-only-24086|never_return_this/);
  assert.match(result.headers.get('Cache-Control') ?? '', /no-store/);
});

test('auth rate limit returns 429 before reading credentials or calling Supabase', async t => {
  const network = upstream(t, () => assert.fail('rate limit must avoid requests to upstream'));
  let calls = 0;
  const result = await send('/v1/account/login', jsonRequest('POST', {
    email: TEST_EMAIL, password: PASSWORD,
  }, { 'CF-Connecting-IP': '203.0.113.12' }), environment({
    PUBLIC_RATE_LIMIT: { async limit() { calls++; return { success: false }; } },
    AUTH_RATE_LIMIT: { async limit() { calls++; return { success: false }; } },
  }));
  assert.equal(result.status, 429);
  assert.ok(calls > 0);
  assert.equal(network.mock.callCount(), 0);
});

test('progress reads and writes derive account UUID from verified JWT and preserve the exact save text', async t => {
  const save = '{ "profile": { "version": 10 }, "settings": { "language": "pt_BR" } }\n';
  let reads = 0;
  let writes = 0;
  upstream(t, async (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    if (url.pathname === '/rest/v1/player_progress') {
      reads++;
      assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
      assert.equal(call.headers.get('Authorization'), 'Bearer ' + JWT);
      assert.equal(call.method, 'GET');
      assert.equal(url.searchParams.get('user_id'), 'eq.' + PLAYER);
      assert.ok(!call.url.includes(OTHER));
      return Response.json([{ version: 7, save }]);
    }
    assert.equal(url.pathname, '/rest/v1/rpc/bl_save_progress');
    writes++;
    serviceHeaders(call);
    assert.equal(call.method, 'POST');
    assert.deepEqual(await call.json(), { p_user_id: PLAYER, p_expected_version: 7, p_save: save });
    return Response.json({ version: 8 });
  });
  const read = await send('/v1/account/save', { headers: credentials() });
  assert.equal(read.status, 200);
  assert.deepEqual(await read.json(), { version: 7, save });
  const write = await send('/v1/account/save', jsonRequest('PUT', { version: 7, save }));
  assert.equal(write.status, 200);
  assert.deepEqual(await write.json(), { version: 8 });
  assert.equal(reads, 1);
  assert.equal(writes, 1);
});

test('injected user_id and noncanonical save payloads are rejected before any privileged write', async t => {
  upstream(t, (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    assert.fail('no invalid save may call a privileged endpoint');
  });
  const save = JSON.stringify({ profile: { version: 10 } });
  for (const input of [
    { version: 0, save, user_id: OTHER },
    { version: -1, save },
    { version: 0, save: { profile: { version: 10 } } },
    { version: 0, save: '{"profile":{"version":10},"ad_rewards":{"account":"installation-secret"}}' },
  ]) {
    const result = await send('/v1/account/save', jsonRequest('PUT', input));
    assert.equal(result.status, 400);
  }
});

test('stale saves keep the compare-and-swap conflict status without exposing service credentials', async t => {
  upstream(t, (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    serviceHeaders(call);
    assert.equal(url.pathname, '/rest/v1/rpc/bl_save_progress');
    return Response.json({ error: 'save_conflict', version: 4 });
  });
  const result = await send('/v1/account/save', jsonRequest('PUT', {
    version: 3, save: '{"profile":{"version":10}}',
  }));
  assert.equal(result.status, 409);
  assert.deepEqual(await result.json(), { error: 'save_conflict', version: 4 });
});

test('request body is bounded both by declared size and by stream bytes', async t => {
  upstream(t, (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    assert.fail('oversized request must never write upstream');
  });
  const declared = await send('/v1/account/save', {
    ...jsonRequest('PUT', { version: 0, save: '{}' }),
    headers: { ...credentials(), 'Content-Type': 'application/json', 'Content-Length': '4194304' },
  });
  assert.equal(declared.status, 413);
  const actual = await send('/v1/account/save', jsonRequest('PUT', { version: 0, save: 'a'.repeat(2_100_000) }));
  assert.equal(actual.status, 413);
});

test('only ordinary eligible skins are sold through the public purchase route', async t => {
  let purchases = 0;
  upstream(t, async (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    serviceHeaders(call);
    assert.equal(url.pathname, '/rest/v1/rpc/bl_buy_skin');
    purchases++;
    assert.deepEqual(await call.json(), { p_user_id: PLAYER, p_skin_id: 'red' });
    return Response.json('purchased');
  });
  for (const value of [
    { skin_id: 'red', user_id: OTHER },
    { skin_id: 'red', price: 1 },
    { skin_id: 'legendary' },
    { skin_id: 'galactic_bonus' },
  ]) {
    const result = await send('/v1/skins/purchase', jsonRequest('POST', value));
    assert.ok(result.status >= 400);
  }
  const accepted = await send('/v1/skins/purchase', jsonRequest('POST', { skin_id: 'red' }));
  assert.equal(accepted.status, 200);
  assert.equal(purchases, 1);
});

test('the reward route rejects unsigned, stale and modified messages without calling Supabase', async t => {
  const network = upstream(t, () => assert.fail('unsigned or invalid reward must not get to the database'));
  const timestamp = String(Math.floor(Date.now() / 1000));
  const raw = JSON.stringify({ user_id: PLAYER, source: 'admob', event_ref: 'verified-fixture-1544', amount: 10 });
  const sign = (value: string, seconds: string) => createHmac('sha256', HMAC_KEY).update(seconds + '.' + value).digest('hex');
  const sendReward = (text: string, second: string, signature: string) => send('/v1/internal/rewards/crystals', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Reward-Timestamp': second, 'X-Reward-Signature': signature,
    },
    body: text,
  });
  const expired = String(Number(timestamp) - 3600);
  for (const denied of [
    await sendReward(raw, timestamp, '0'.repeat(64)),
    await sendReward(raw, expired, sign(raw, expired)),
    await sendReward(raw.replace('"amount":10', '"amount":1000'), timestamp, sign(raw, timestamp)),
  ]) {
    assert.ok([401, 403].includes(denied.status));
  }
  assert.equal(network.mock.callCount(), 0);
});

test('signup preserves the Supabase confirmation flow instead of creating a synthetic session', async t => {
  const network = upstream(t, async (call, url) => {
    assert.equal(url.pathname, '/auth/v1/signup');
    assert.equal(call.method, 'POST');
    assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
    const input = await call.json();
    assert.equal(input.email, TEST_EMAIL);
    assert.equal(input.password, PASSWORD);
    return Response.json({
      id: PLAYER, email: TEST_EMAIL, confirmation_sent_at: '2026-12-07T00:00:00Z', identities: [],
    });
  });
  const result = await send('/v1/account/register', jsonRequest('POST', {
    email: TEST_EMAIL, password: PASSWORD,
  }, {}));
  assert.ok([200, 201, 202].includes(result.status));
  const payload = await result.text();
  assert.doesNotMatch(payload, /"access_token":"[^"]+"|"session_token":"[^"]+"|fixture-local-only-24086/);
  assert.equal(network.mock.callCount(), 1);
});

test('installation linking derives both the owner and the hash before calling the restricted SQL function', async t => {
  const installation_id = '7a877350064448ec83d7e5073895c00a';
  const sha256 = createHash('sha256').update(installation_id, 'utf8').digest('hex');
  let executions = 0;
  upstream(t, async (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    serviceHeaders(call);
    assert.equal(url.pathname, '/rest/v1/rpc/bl_link_installation');
    assert.deepEqual(await call.json(), { p_user_id: PLAYER, p_installation_sha256: sha256 });
    executions++;
    return Response.json(true);
  });
  const invalid = await send('/v1/billing/installation', jsonRequest('POST', { installation_id: sha256 }));
  assert.equal(invalid.status, 400);
  assert.equal(executions, 0);
  const accepted = await send('/v1/billing/installation', jsonRequest('POST', { installation_id }));
  assert.ok([200, 201, 204].includes(accepted.status));
  assert.equal(executions, 1);
  assert.doesNotMatch(await accepted.text(), new RegExp(installation_id));
});

test('verified internal reward messages forward an unchanged idempotency key and keep duplicate grants idempotent', async t => {
  const timestamp = String(Math.floor(Date.now() / 1000));
  const event = { user_id: PLAYER, source: 'admob', event_ref: 'test-signed-verified-201', amount: 10 };
  const raw = JSON.stringify(event);
  const signature = createHmac('sha256', HMAC_KEY).update(timestamp + '.' + raw).digest('hex');
  let writes = 0;
  const idempotentProvider = (call: Request) => call.json().then(input => {
    assert.deepEqual(input, {
      p_user_id: event.user_id, p_source: event.source, p_event_ref: event.event_ref, p_amount: 10,
    });
    return Response.json(writes === 1 ? 'credited' : 'already_credited');
  });
  upstream(t, (call, url) => {
    serviceHeaders(call);
    assert.equal(url.pathname, '/rest/v1/rpc/bl_award_crystals');
    writes++;
    return idempotentProvider(call);
  });
  for (const expected of ['credited', 'already_credited']) {
    const result = await send('/v1/internal/rewards/crystals', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json', 'X-Reward-Timestamp': timestamp, 'X-Reward-Signature': signature,
      },
      body: raw,
    });
    assert.ok([200, 201].includes(result.status));
    assert.match(await result.text(), new RegExp(expected));
  }
  assert.equal(writes, 2, 'the same bound event key always reaches the SQL deduplication check');
});

test('redacts provider errors from response and console diagnostics', async t => {
  const logs: unknown[][] = [];
  for (const level of ['log', 'error', 'warn', 'info'] as const) {
    t.mock.method(console, level, (...parts: unknown[]) => { logs.push(parts); });
  }
  upstream(t, () => {
    throw new Error('provider-raw-error includes ' + JWT + '|' + PRIVATE_KEY + '|' + PASSWORD);
  });
  const failed = await send('/v1/account/session', { headers: credentials() });
  assert.ok(failed.status >= 500);
  const emitted = (await failed.text()) + JSON.stringify(logs);
  for (const hidden of [JWT, PRIVATE_KEY, PASSWORD, 'provider-raw-error']) {
    assert.ok(!emitted.includes(hidden));
  }
});

test('authenticated routes reject a valid-shaped session when Supabase has no verified email', async t => {
  const network = upstream(t, (_call, url) => {
    assert.equal(url.pathname, '/auth/v1/user');
    return Response.json({ id: PLAYER, email: TEST_EMAIL, role: 'authenticated', email_confirmed_at: null });
  });
  const denied = await send('/v1/account/save', { headers: credentials() });
  assert.equal(denied.status, 403);
  assert.equal(network.mock.callCount(), 1, 'verification failed before the database read');
});

test('advanced skin proof binds purpose, verified account, product and expiration', async t => {
  const key = Buffer.alloc(32, 29);
  const env = environment({ SKIN_ELIGIBILITY_SECRET: key.toString('base64url') });
  const timestamp = String(Math.floor(Date.now() / 1000));
  const oldDate = String(Number(timestamp) - 3600);
  const sign = (purpose: string, seconds: string, user: string, sku: string) =>
    createHmac('sha256', key).update([purpose, seconds, user, sku].join('.')).digest('hex');
  let purchases = 0;
  upstream(t, async (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    serviceHeaders(call);
    assert.equal(url.pathname, '/rest/v1/rpc/bl_buy_skin');
    assert.deepEqual(await call.json(), { p_user_id: PLAYER, p_skin_id: 'legendary' });
    purchases++;
    return Response.json('purchased');
  });
  const buy = (seconds: string, signature: string) => send('/v1/skins/purchase', jsonRequest('POST', {
    skin_id: 'legendary',
    eligibility: { timestamp: seconds, signature },
  }), env);
  const invalid = [
    [timestamp, sign('BL-SKIN-1', timestamp, OTHER, 'legendary')],
    [timestamp, sign('BL-SKIN-1', timestamp, PLAYER, 'robô')],
    [timestamp, sign('BL-REWARDS-1', timestamp, PLAYER, 'legendary')],
    [oldDate, sign('BL-SKIN-1', oldDate, PLAYER, 'legendary')],
  ];
  for (const [seconds, signature] of invalid) {
    assert.equal((await buy(seconds, signature)).status, 403);
  }
  const valid = await buy(timestamp, sign('BL-SKIN-1', timestamp, PLAYER, 'legendary'));
  assert.equal(valid.status, 200);
  assert.deepEqual(await valid.json(), { state: 'purchased' });
  assert.equal(purchases, 1);
});

test('cross-device recovery returns its own RLS data, with authoritative wallet and skins separate from cloud save', async t => {
  const seen = new Set<string>();
  const save = JSON.stringify({
    profile: { version: 10 }, wallet: { crystals: 999_999 }, progress: { unlocked: ['legendary'] },
  });
  const tables: Record<string, unknown> = {
    profiles: [{ id: PLAYER, display_name: 'Jogadora', created_at: '2026-12-07', updated_at: '2026-12-07' }],
    player_progress: [{ version: 1, save }],
    player_wallets: [{ earned_crystals: 8, purchased_crystals: 3, purchase_debt: 0, billing_revision: 12, billing_total: 500 }],
    owned_skins: [{ skin_id: 'blue', source: 'default', acquired_at: '2026-12-07' }],
    player_records: [{ best_score: 2000, progression_score: 1700 }],
  };
  upstream(t, (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    const name = url.pathname.replace('/rest/v1/', '');
    assert.ok(Object.hasOwn(tables, name));
    assert.equal(call.headers.get('Authorization'), 'Bearer ' + JWT);
    assert.equal(call.headers.get('apikey'), PUBLIC_KEY);
    assert.equal(url.searchParams.get(name === 'profiles' ? 'id' : 'user_id'), 'eq.' + PLAYER);
    seen.add(name);
    return Response.json(tables[name]);
  });
  const result = await send('/v1/account/recovery', { headers: credentials() });
  assert.equal(result.status, 200);
  const output = await result.json();
  assert.equal(output.user.id, PLAYER);
  assert.equal(output.profile.id, PLAYER);
  assert.deepEqual(output.progress, { version: 1, save });
  assert.deepEqual(output.wallet, {
    earned_crystals: 8, purchased_crystals: 3, purchase_debt: 0, available_crystals: 11, revision: 12, total: 500,
  });
  assert.deepEqual(output.owned_skins.map((item: { skin_id: string }) => item.skin_id), ['blue']);
  assert.deepEqual(output.records, { best_score: 2000, progression_score: 1700 });
  assert.deepEqual(seen, new Set(Object.keys(tables)));
});

test('profile projection rejects a mismatched upstream UUID even after valid JWT verification', async t => {
  upstream(t, (call, url) => {
    if (url.pathname === '/auth/v1/user') return testUser(call);
    assert.equal(url.pathname, '/rest/v1/profiles');
    assert.equal(url.searchParams.get('id'), 'eq.' + PLAYER);
    assert.equal(call.headers.get('Authorization'), 'Bearer ' + JWT);
    return Response.json([{
      id: OTHER, display_name: 'never-return-this-profile', created_at: '', updated_at: '',
    }]);
  });
  const response = await send('/v1/account/profile', { headers: credentials() });
  assert.equal(response.status, 502);
  assert.doesNotMatch(await response.text(), /never-return-this-profile/);
});

test('Supabase credentials are never sent to an untrusted configured origin', async t => {
  const network = upstream(t, () => assert.fail('invalid configuration must not make an upstream request'));
  const result = await send('/v1/account/session', { headers: credentials() }, environment({
    SUPABASE_URL: PROJECT + '.attacker.test',
  }));
  assert.equal(result.status, 503);
  assert.equal(network.mock.callCount(), 0);
  assert.doesNotMatch(await result.text(), /attacker|never_return_this/);
});
