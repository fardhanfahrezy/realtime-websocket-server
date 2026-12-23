const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');
const { WebSocketServer } = require('ws');

const ALLOWED_EVENTS = new Set([
  'STOCK_UPDATED',
  'LOW_STOCK_ALERT',
  'SALE_CREATED',
  'TRANSACTION_COMPLETED',
  'DASHBOARD_UPDATED',
]);

const ADMIN_ONLY_EVENTS = new Set([
  'DASHBOARD_UPDATED',
  'SALE_CREATED',
  'TRANSACTION_COMPLETED',
]);

function verifyJwt(token, authSecret) {
  if (!token || !authSecret) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [headerB64, payloadB64, sigB64] = parts;
  const expected = crypto
    .createHmac('sha256', authSecret)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');

  const expectedBuf = Buffer.from(expected);
  const actualBuf = Buffer.from(sigB64);
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    return null;
  }

  try {
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function extractToken(req, wsPort) {
  const authHeader = String(req.headers?.authorization || '');
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const url = new URL(req.url || '/', `http://localhost:${wsPort}`);
  return url.searchParams.get('token') || '';
}

function validateEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    return 'Event body must be a JSON object';
  }
  const eventType = String(event.event_type || '').toUpperCase();
  if (!ALLOWED_EVENTS.has(eventType)) {
    return `Unsupported event_type: ${event.event_type || '(empty)'}`;
  }
  if (event.payload !== undefined && (typeof event.payload !== 'object' || event.payload === null || Array.isArray(event.payload))) {
    return 'Event payload must be a JSON object';
  }
  return null;
}

function createRealtimeServer({
  wsPort = parseInt(process.env.WS_PORT || '8080', 10),
  httpPort = parseInt(process.env.HTTP_PORT || '8081', 10),
  authSecret = process.env.AUTH_SECRET || '',
  sharedSecret = process.env.REALTIME_SHARED_SECRET || '',
} = {}) {
  if (!authSecret || !sharedSecret) {
    throw new Error('AUTH_SECRET and REALTIME_SHARED_SECRET must be set in environment');
  }

  const wss = new WebSocketServer({ port: wsPort });

  wss.on('connection', (ws, req) => {
    const token = extractToken(req, wsPort);
    const user = verifyJwt(token, authSecret);

    if (!user) {
      ws.close(4001, 'Unauthorized');
      return;
    }

    ws.user = user;
    ws.send(JSON.stringify({
      event_type: 'CONNECTED',
      payload: { username: user.username, role: user.role },
    }));
  });

  function broadcast(event) {
    const eventType = String(event.event_type || '').toUpperCase();
    const message = JSON.stringify({ ...event, event_type: eventType });
    const adminOnly = ADMIN_ONLY_EVENTS.has(eventType);
    let sent = 0;
    for (const client of wss.clients) {
      if (client.readyState !== 1) {
        continue;
      }
      const role = String(client.user?.role || '').toUpperCase();
      if (adminOnly && role !== 'ADMIN') {
        continue;
      }
      client.send(message);
      sent++;
    }
    return sent;
  }

  const server = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', clients: wss.clients.size }));
      return;
    }

    if (req.method === 'POST' && req.url === '/publish') {
      const provided = Buffer.from(String(req.headers['x-realtime-secret'] || ''));
      const expected = Buffer.from(sharedSecret);
      if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }

      let body = '';
      let tooLarge = false;
      req.on('data', (chunk) => {
        if (tooLarge) return;
        body += chunk;
        if (body.length > 65536) {
          tooLarge = true;
          res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' });
          res.end(JSON.stringify({ error: 'Payload Too Large' }));
        }
      });
      req.on('end', () => {
        if (tooLarge) return;
        try {
          const event = JSON.parse(body);
          const validationError = validateEvent(event);
          if (validationError) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: validationError }));
            return;
          }
          const delivered = broadcast(event);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, delivered }));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not Found' }));
  });

  server.listen(httpPort, '127.0.0.1', () => {
    const actualWsPort = wss.address().port;
    const actualHttpPort = server.address().port;
    console.log(`[Realtime] WebSocket server listening on ws://127.0.0.1:${actualWsPort}`);
    console.log(`[Realtime] Internal publish endpoint listening on http://127.0.0.1:${actualHttpPort}/publish`);
  });

  return {
    wss,
    server,
    close: () => new Promise((resolve) => {
      wss.close(() => server.close(() => resolve()));
    }),
  };
}

if (require.main === module) {
  try {
    createRealtimeServer();
  } catch (err) {
    console.error(`[Realtime] ${err.message}`);
    process.exit(1);
  }
}

module.exports = {
  ALLOWED_EVENTS,
  ADMIN_ONLY_EVENTS,
  verifyJwt,
  validateEvent,
  createRealtimeServer,
};
