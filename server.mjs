import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function loadEnv(file) {
  const out = {};
  if (!fs.existsSync(file)) return out;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const i = trimmed.indexOf('=');
    if (i === -1) continue;
    out[trimmed.slice(0, i).trim()] = trimmed.slice(i + 1).trim();
  }
  return out;
}

const env = { ...loadEnv(path.join(ROOT, '.env')), ...process.env };
const PORT = Number(env.PORT || env.BACKEND_PORT || 3000);
const BASE_URL = (env.PUBLIC_BASE_URL || '').replace(/\/$/, '');
const STRIPE_KEY = env.STRIPE_SECRET_KEY || '';
const WEBHOOK_SECRET = env.STRIPE_WEBHOOK_SECRET || '';
const ADMIN_TOKEN = env.ADMIN_TOKEN || '';

const products = JSON.parse(fs.readFileSync(path.join(HERE, 'products.json'), 'utf8')).products;
const DATA_DIR = path.join(HERE, 'data');
const ORDERS_FILE = path.join(DATA_DIR, 'orders.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(ORDERS_FILE)) fs.writeFileSync(ORDERS_FILE, '[]', 'utf8');

function readOrders() {
  try {
    const value = JSON.parse(fs.readFileSync(ORDERS_FILE, 'utf8'));
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}

function writeOrders(orders) {
  const tmp = ORDERS_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(orders, null, 2), 'utf8');
  fs.renameSync(tmp, ORDERS_FILE);
}

function send(res, status, body, contentType = 'application/json; charset=utf-8') {
  res.writeHead(status, {
    'Content-Type': contentType,
    'Access-Control-Allow-Origin': '*',
    'Cache-Control': 'no-store'
  });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

function json(res, status, obj) {
  send(res, status, JSON.stringify(obj));
}

function parseQuery(req) {
  const raw = (req.url || '').split('?')[1] || '';
  return new URLSearchParams(raw);
}

async function stripeCreateCheckout(product, steam) {
  const params = new URLSearchParams();
  params.append('mode', 'payment');
  params.append('payment_method_types[]', 'card');
  params.append('client_reference_id', steam);
  params.append('metadata[steam]', steam);
  params.append('metadata[product]', product.id);
  params.append('line_items[0][quantity]', '1');
  params.append('line_items[0][price_data][currency]', product.currency || 'eur');
  params.append('line_items[0][price_data][unit_amount]', String(product.price));
  params.append('line_items[0][price_data][product_data][name]', product.name);
  params.append('line_items[0][price_data][product_data][description]', product.description || '');
  params.append('success_url', `${BASE_URL}/ok`);
  params.append('cancel_url', `${BASE_URL}/cancel`);

  const response = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${STRIPE_KEY}`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: params.toString()
  });

  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }

  if (!response.ok) {
    const message = data?.error?.message || `Stripe HTTP ${response.status}`;
    throw new Error(message);
  }
  return data;
}

// Stripe es la fuente de verdad: así el backend funciona aunque el disco sea efímero (Render).
async function stripeListPaidSessions(steam) {
  const query = new URLSearchParams();
  query.append('client_reference_id', steam);
  query.append('limit', '100');

  const response = await fetch(`https://api.stripe.com/v1/checkout/sessions?${query.toString()}`, {
    headers: { Authorization: `Bearer ${STRIPE_KEY}` }
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Stripe list HTTP ${response.status}: ${text.slice(0, 200)}`);
  }

  const data = await response.json();
  const orders = [];

  for (const session of data.data || []) {
    if (session.payment_status !== 'paid') continue;
    const product = products.find((p) => p.id === session.metadata?.product);
    if (!product) continue;
    orders.push({
      sessionId: session.id,
      steam: session.client_reference_id,
      product: product.id,
      amount: session.amount_total ?? product.price,
      currency: session.currency || product.currency || 'eur',
      status: 'paid',
      paidAt: session.created || 0,
      expiresAt: (session.created || 0) + product.days * 86400
    });
  }

  return orders;
}

function verifyStripeSignature(rawBody, header, secret) {
  if (!header || !secret) return false;

  const values = {};
  for (const part of header.split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    values[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }

  const timestamp = values.t;
  const signatures = typeof values.v1 === 'string' ? [values.v1] : (values.v1 || []);
  if (!timestamp || signatures.length === 0) return false;

  // Tolerancia de 5 minutos para evitar replay.
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 300) return false;

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody.toString('utf8')}`)
    .digest('hex');

  return signatures.some((sig) => {
    const a = Buffer.from(expected, 'hex');
    const b = Buffer.from(sig, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

function handleWebhook(rawBody, req, res) {
  if (!verifyStripeSignature(rawBody, req.headers['stripe-signature'], WEBHOOK_SECRET)) {
    json(res, 400, { error: 'Firma de Stripe no valida' });
    return;
  }

  let event;
  try { event = JSON.parse(rawBody.toString('utf8')); }
  catch { json(res, 400, { error: 'JSON no valido' }); return; }

  const paidEvents = new Set([
    'checkout.session.completed',
    'checkout.session.async_payment_succeeded'
  ]);

  if (!paidEvents.has(event.type)) {
    json(res, 200, { received: true, ignored: event.type });
    return;
  }

  const session = event.data?.object || {};
  const steam = session.client_reference_id || session.metadata?.steam;
  const productId = session.metadata?.product;
  const product = products.find((p) => p.id === productId);

  if (!/^\d{17}$/.test(String(steam || '')) || !product) {
    json(res, 200, { received: true, error: 'metadata incompleto' });
    return;
  }

  const orders = readOrders();
  const sessionId = session.id || event.id;
  const already = orders.find((o) => o.sessionId === sessionId && o.status === 'paid');

  if (!already) {
    const now = Math.floor(Date.now() / 1000);
    orders.push({
      sessionId,
      steam: String(steam),
      product: product.id,
      productName: product.name,
      amount: session.amount_total ?? product.price,
      currency: session.currency || product.currency || 'eur',
      status: 'paid',
      paidAt: now,
      expiresAt: now + product.days * 86400
    });
    writeOrders(orders);
    console.log(`[PAGO] VIP ${product.id} activado para Steam ${steam}`);
  }

  json(res, 200, { received: true });
}

function htmlPage(title, message) {
  return `<!doctype html><html lang="es"><head><meta charset="utf-8">
  <title>${title}</title><style>
  body{background:#111;color:#eee;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0;text-align:center}
  h1{color:#00ff88}</style></head><body><div><h1>${title}</h1><p>${message}</p>
  <p>Conectate al servidor y escribe <code>/vip</code>.</p></div></body></html>`;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  const route = url.pathname;

  try {
    if (route === '/health' && req.method === 'GET') {
      json(res, 200, {
        ok: true,
        products: products.length,
        stripeConfigured: !!STRIPE_KEY,
        stripePrefix: STRIPE_KEY ? STRIPE_KEY.slice(0, 4) : '',
        time: Date.now()
      });
      return;
    }

    if (route === '/products' && req.method === 'GET') {
      json(res, 200, {
        products: products.map((p) => ({
          id: p.id,
          name: p.name,
          price: p.price,
          currency: p.currency || 'eur',
          days: p.days,
          description: p.description || ''
        }))
      });
      return;
    }

    if (route === '/checkout' && req.method === 'GET') {
      const query = parseQuery(req);
      const steam = query.get('steam') || '';
      const productId = query.get('product') || '';
      const product = products.find((p) => p.id === productId);

      if (!/^\d{17}$/.test(steam)) {
        json(res, 400, { error: 'SteamID64 no valido' });
        return;
      }
      if (!product) {
        json(res, 404, { error: 'Producto no encontrado' });
        return;
      }
      if (!STRIPE_KEY || STRIPE_KEY.startsWith('sk_test_CAMBIAR')) {
        json(res, 500, { error: 'Stripe aun no esta configurado en el backend' });
        return;
      }
      if (!BASE_URL || BASE_URL.includes('CAMBIAR')) {
        json(res, 500, { error: 'PUBLIC_BASE_URL aun no esta configurado' });
        return;
      }

      const session = await stripeCreateCheckout(product, steam);
      json(res, 200, { url: session.url });
      return;
    }

    if (route.startsWith('/webhook') && req.method === 'POST') {
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 1024 * 1024) {
          json(res, 413, { error: 'Cuerpo demasiado grande' });
          return;
        }
        chunks.push(chunk);
      }
      handleWebhook(Buffer.concat(chunks), req, res);
      return;
    }

    const vipMatch = route.match(/^\/vip\/(\d{17})$/);
    if (vipMatch && req.method === 'GET') {
      const steam = vipMatch[1];
      const now = Math.floor(Date.now() / 1000);
      let allOrders = readOrders().filter((o) => o.steam === steam && o.status === 'paid');

      if (STRIPE_KEY && !STRIPE_KEY.startsWith('sk_test_CAMBIAR')) {
        try {
          allOrders = await stripeListPaidSessions(steam);
        } catch (error) {
          console.error('[WARN] No se pudo consultar Stripe, usando copia local:', error.message);
        }
      }

      const activeOrders = allOrders.filter((o) => o.expiresAt > now);
      activeOrders.sort((a, b) => b.expiresAt - a.expiresAt);

      if (activeOrders.length === 0) {
        json(res, 200, { active: false, product: null, expiresAt: 0 });
        return;
      }

      const best = activeOrders[0];
      json(res, 200, {
        active: true,
        product: best.product,
        expiresAt: best.expiresAt
      });
      return;
    }

    if (route === '/admin/orders' && req.method === 'GET') {
      if (!ADMIN_TOKEN || req.headers['x-admin-token'] !== ADMIN_TOKEN) {
        json(res, 401, { error: 'No autorizado' });
        return;
      }
      json(res, 200, { orders: readOrders() });
      return;
    }

    if (route === '/ok' && req.method === 'GET') {
      send(res, 200, htmlPage('Pago completado', 'Tu VIP se activara en unos segundos.'), 'text/html; charset=utf-8');
      return;
    }

    if (route === '/cancel' && req.method === 'GET') {
      send(res, 200, htmlPage('Pago cancelado', 'No se ha cobrado nada. Puedes volver a intentarlo.'), 'text/html; charset=utf-8');
      return;
    }

    json(res, 404, { error: 'Ruta no encontrada' });
  } catch (error) {
    console.error('[ERROR]', error?.message || error);
    json(res, 500, { error: error?.message || 'Error interno' });
  }
});

server.listen(PORT, () => {
  console.log(`Backend VIP escuchando en puerto ${PORT}`);
  console.log(`Webhook: ${BASE_URL || 'http://TU-IP:' + PORT}/webhook`);
});
