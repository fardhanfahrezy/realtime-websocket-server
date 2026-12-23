const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const http = require('http');
const WebSocket = require('ws');
const { createRealtimeServer } = require('./server');

const AUTH_SECRET = 'unit-test-auth-secret-12345';
const SHARED_SECRET = 'unit-test-realtime-secret-12345';

function signJwt(payload, secret = AUTH_SECRET) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function postPublish(port, body, secret = SHARED_SECRET) {
  return new Promise((resolve, reject) => {
    const raw = JSON.stringify(body);
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: '/publish',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(raw),
        ...(secret ? { 'X-Realtime-Secret': secret } : {}),
      },
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(data) }));
    });
    req.on('error', reject);
    req.end(raw);
  });
}

function connectWs(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    const messages = [];
    ws.on('message', (d) => messages.push(JSON.parse(d.toString())));
    ws.once('open', () => resolve({ ws, messages }));
    ws.once('error', reject);
  });
}

test('WebSocket auth, event validation, and role-based broadcast', async () => {
  const rt = createRealtimeServer({
    wsPort: 0,
    httpPort: 0,
    authSecret: AUTH_SECRET,
    sharedSecret: SHARED_SECRET,
  });

  await new Promise((r) => setTimeout(r, 50));
  const wsPort = rt.wss.address().port;
  const httpPort = rt.server.address().port;

  try {
    // 1. Unauthenticated connection is rejected with close code 4001.
    const unauthCode = await new Promise((resolve) => {
      const bad = new WebSocket(`ws://127.0.0.1:${wsPort}/`);
      bad.on('close', (code) => resolve(code));
    });
    assert.equal(unauthCode, 4001);

    // 2. Admin connects via Authorization header; Cashier connects via query token.
    const exp = Math.floor(Date.now() / 1000) + 300;
    const adminToken = signJwt({ sub: 1, username: 'admin', role: 'ADMIN', exp });
    const cashierToken = signJwt({ sub: 2, username: 'kasir1', role: 'CASHIER', exp });

    const admin = await connectWs(`ws://127.0.0.1:${wsPort}/`, { Authorization: `Bearer ${adminToken}` });
    const cashier = await connectWs(`ws://127.0.0.1:${wsPort}/?token=${encodeURIComponent(cashierToken)}`);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(admin.messages[0].event_type, 'CONNECTED');
    assert.equal(cashier.messages[0].event_type, 'CONNECTED');

    // 3. Wrong secret returns 403; unknown event_type returns 400.
    const badSecret = await postPublish(httpPort, { event_type: 'STOCK_UPDATED', payload: {} }, 'wrong');
    assert.equal(badSecret.status, 403);

    const badEvent = await postPublish(httpPort, { event_type: 'INVALID_EVENT', payload: {} });
    assert.equal(badEvent.status, 400);

    const tooBig = await postPublish(httpPort, { event_type: 'STOCK_UPDATED', payload: { blob: 'x'.repeat(70000) } });
    assert.equal(tooBig.status, 413);

    // 4. STOCK_UPDATED reaches both Admin and Cashier.
    const stockRes = await postPublish(httpPort, { event_type: 'STOCK_UPDATED', payload: { product_id: 1 } });
    assert.equal(stockRes.status, 200);
    assert.equal(stockRes.body.delivered, 2);

    // 5. DASHBOARD_UPDATED reaches ONLY Admin, not Cashier.
    const dashRes = await postPublish(httpPort, { event_type: 'DASHBOARD_UPDATED', payload: { transaction_id: 10 } });
    assert.equal(dashRes.status, 200);
    assert.equal(dashRes.body.delivered, 1);

    await new Promise((r) => setTimeout(r, 50));
    assert.equal(admin.messages.some((m) => m.event_type === 'DASHBOARD_UPDATED'), true);
    assert.equal(cashier.messages.some((m) => m.event_type === 'DASHBOARD_UPDATED'), false);

    admin.ws.close();
    cashier.ws.close();
  } finally {
    await rt.close();
  }
});
