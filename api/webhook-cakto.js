const crypto = require('crypto');

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const MAX_CLOCK_SKEW_SEC = 300; // 5 minutes (per Cakto docs)
const TZ = 'America/Sao_Paulo';

const GRANT_EVENTS = new Set([
  'purchase_approved',
  'subscription_renewed',
  'subscription_resumed',
  'subscription_late_recovered'
]);

const REVOKE_EVENTS = new Set([
  'refund',
  'chargeback',
  'subscription_canceled'
]);

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    if (Buffer.isBuffer(req.rawBody)) return resolve(req.rawBody);
    if (typeof req.rawBody === 'string') return resolve(Buffer.from(req.rawBody, 'utf8'));
    if (typeof req.body === 'string') return resolve(Buffer.from(req.body, 'utf8'));
    if (Buffer.isBuffer(req.body)) return resolve(req.body);
    if (req.body && typeof req.body === 'object') {
      return resolve(Buffer.from(JSON.stringify(req.body), 'utf8'));
    }

    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function verifyOrigin(req, rawBody, payload, secret) {
  const signature = req.headers['x-cakto-signature'];
  const timestamp = req.headers['x-cakto-timestamp'];

  // Preferred verification: HMAC-SHA256 of "{timestamp}.{rawBody}"
  if (signature !== undefined || timestamp !== undefined) {
    if (typeof signature !== 'string' || typeof timestamp !== 'string') return false;
    const ts = Number(timestamp);
    if (!Number.isInteger(ts)) return false;
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > MAX_CLOCK_SKEW_SEC) return false;

    const hex = crypto
      .createHmac('sha256', secret)
      .update(`${timestamp}.`)
      .update(rawBody)
      .digest('hex');

    return safeEqual(signature.trim(), `v1=${hex}`);
  }

  // Fallback for legacy webhooks / test events sending secret in JSON body
  if (typeof payload?.secret === 'string') {
    return safeEqual(payload.secret, secret);
  }

  return false;
}

function formatDateSP(date) {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: TZ,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).format(date);
}

function addDaysISO(isoDate, days) {
  const [y, m, d] = isoDate.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  const yy = dt.getUTCFullYear();
  const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(dt.getUTCDate()).padStart(2, '0');
  return `${yy}-${mm}-${dd}`;
}

function parseISODateSP(value) {
  if (!value || typeof value !== 'string') return null;
  const dt = new Date(value);
  if (Number.isNaN(dt.getTime())) return null;
  return formatDateSP(dt);
}

function sanitizePayload(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const copy = { ...payload };
  delete copy.secret;
  return copy;
}

function parseAllowedProducts(envValue) {
  if (!envValue || typeof envValue !== 'string') return null;
  const list = envValue.split(',').map(s => s.trim()).filter(Boolean);
  return list.length ? new Set(list) : null;
}

function createSupabaseAdmin(url, serviceKey) {
  const base = url.replace(/\/+$/, '');
  const baseHeaders = {
    apikey: serviceKey,
    Authorization: `Bearer ${serviceKey}`,
    'Content-Type': 'application/json'
  };

  async function request(path, options = {}) {
    const res = await fetch(`${base}${path}`, {
      ...options,
      headers: { ...baseHeaders, ...(options.headers || {}) }
    });
    const text = await res.text();
    let json = null;
    if (text) {
      try { json = JSON.parse(text); } catch { json = null; }
    }
    return { ok: res.ok, status: res.status, json, text };
  }

  return {
    async claimEvent(eventKey, event, email, payload) {
      const r = await request('/rest/v1/cakto_eventos', {
        method: 'POST',
        headers: { Prefer: 'return=minimal' },
        body: JSON.stringify({
          event_key: eventKey,
          event,
          email: email || null,
          status: 'processing',
          payload: sanitizePayload(payload)
        })
      });
      if (r.status === 409 || r.json?.code === '23505') return { duplicate: true };
      if (!r.ok) {
        throw new Error(`Failed to record webhook event (${r.status}): ${r.text.slice(0, 200)}`);
      }
      return { duplicate: false };
    },

    async updateEventStatus(eventKey, status) {
      await request(`/rest/v1/cakto_eventos?event_key=eq.${encodeURIComponent(eventKey)}`, {
        method: 'PATCH',
        headers: { Prefer: 'return=minimal' },
        body: JSON.stringify({ status })
      });
    },

    async releaseEvent(eventKey) {
      await request(`/rest/v1/cakto_eventos?event_key=eq.${encodeURIComponent(eventKey)}`, {
        method: 'DELETE',
        headers: { Prefer: 'return=minimal' }
      });
    },

    async findUserIdByEmail(email) {
      const r = await request('/rest/v1/rpc/user_id_by_email', {
        method: 'POST',
        body: JSON.stringify({ p_email: email })
      });
      if (!r.ok) {
        throw new Error(`user_id_by_email failed (${r.status}): ${r.text.slice(0, 200)}`);
      }
      return typeof r.json === 'string' && r.json ? r.json : null;
    },

    async inviteUser(email, name, redirectTo) {
      const qs = redirectTo ? `?redirect_to=${encodeURIComponent(redirectTo)}` : '';
      const r = await request(`/auth/v1/invite${qs}`, {
        method: 'POST',
        body: JSON.stringify({
          email,
          data: { nome: name || '', origem: 'cakto' }
        })
      });
      if (r.ok && r.json?.id) return r.json.id;
      // If user already exists (race condition), look them up again
      if (r.status === 422) {
        const existingId = await this.findUserIdByEmail(email);
        if (existingId) return existingId;
      }
      throw new Error(`Auth invite failed (${r.status}): ${r.text.slice(0, 200)}`);
    },

    async getSubscription(userId) {
      const r = await request(`/rest/v1/assinaturas?user_id=eq.${encodeURIComponent(userId)}&select=ativo_ate`);
      if (!r.ok) {
        throw new Error(`Read assinatura failed (${r.status}): ${r.text.slice(0, 200)}`);
      }
      return Array.isArray(r.json) && r.json[0] ? r.json[0] : null;
    },

    async upsertSubscription(userId, ativoAte) {
      const r = await request('/rest/v1/assinaturas?on_conflict=user_id', {
        method: 'POST',
        headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
        body: JSON.stringify({ user_id: userId, ativo_ate: ativoAte })
      });
      if (!r.ok) {
        throw new Error(`Upsert assinatura failed (${r.status}): ${r.text.slice(0, 200)}`);
      }
    }
  };
}

function buildEventKey(event, data) {
  const id = data?.id || data?.subscription?.id || data?.refId || '';
  const period = data?.subscription_period ?? data?.subscription?.current_period ?? '';
  if (!id) return null;
  return `${event}:${id}${period !== '' ? `:${period}` : ''}`;
}

function computeGrantDate(event, data, existingAtivoAte, todaySP) {
  const defaultDays = Math.max(1, Number(process.env.CAKTO_DEFAULT_DAYS || 30) || 30);
  const graceDays = Math.max(0, Number(process.env.CAKTO_GRACE_DAYS ?? 1) || 0);
  const recDaysRaw = Number(data?.subscription?.recurrence_period);
  const recDays = Number.isFinite(recDaysRaw) && recDaysRaw > 0 ? Math.round(recDaysRaw) : defaultDays;

  const nextPayDate = parseISODateSP(data?.subscription?.next_payment_date);
  let target = null;

  if (nextPayDate && nextPayDate >= todaySP) {
    target = addDaysISO(nextPayDate, graceDays);
  } else if (
    event === 'purchase_approved' ||
    event === 'subscription_renewed' ||
    data?.status === 'paid'
  ) {
    const base = existingAtivoAte && existingAtivoAte > todaySP ? existingAtivoAte : todaySP;
    target = addDaysISO(base, recDays);
  }

  if (!target) return null;
  if (existingAtivoAte && existingAtivoAte > target) return existingAtivoAte;
  return target;
}

function computeRevokeDate(event, data, existingAtivoAte, todaySP) {
  const yesterdaySP = addDaysISO(todaySP, -1);

  if (event === 'subscription_canceled' && process.env.CAKTO_KEEP_ACCESS_UNTIL_END === 'true') {
    const nextPayDate = parseISODateSP(data?.subscription?.next_payment_date);
    if (nextPayDate && nextPayDate >= todaySP) {
      if (existingAtivoAte && existingAtivoAte < nextPayDate) return existingAtivoAte;
      return nextPayDate;
    }
  }

  return yesterdaySP;
}

async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const webhookSecret = process.env.CAKTO_WEBHOOK_SECRET;
  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!webhookSecret || !supabaseUrl || !serviceKey) {
    console.error('[cakto-webhook] Missing required environment variables');
    return res.status(500).json({ error: 'Server misconfigured' });
  }

  let rawBody;
  try {
    rawBody = await readRawBody(req);
  } catch (err) {
    const code = err.statusCode || 400;
    return res.status(code).json({ error: 'Invalid request body' });
  }

  let payload;
  try {
    payload = JSON.parse(rawBody.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Invalid JSON payload' });
  }

  if (!verifyOrigin(req, rawBody, payload, webhookSecret)) {
    return res.status(401).json({ error: 'Invalid signature or secret' });
  }

  const event = typeof payload?.event === 'string' ? payload.event.trim() : '';
  const data = payload?.data && typeof payload.data === 'object' ? payload.data : {};

  if (!event) {
    return res.status(400).json({ error: 'Missing event field' });
  }

  // Optional product whitelist (recommended when selling multiple products on Cakto)
  const allowedProducts = parseAllowedProducts(process.env.CAKTO_PRODUCT_IDS);
  const productId = typeof data?.product?.id === 'string' ? data.product.id.trim() : '';
  if (allowedProducts && (!productId || !allowedProducts.has(productId))) {
    console.log('[cakto-webhook] Ignored product:', { event, productId: productId || null });
    return res.status(200).json({ ok: true, ignored: true, reason: 'product_not_allowed' });
  }

  // Ignore events that don't change subscription access
  if (!GRANT_EVENTS.has(event) && !REVOKE_EVENTS.has(event)) {
    return res.status(200).json({ ok: true, ignored: true, event });
  }

  const email = typeof data?.customer?.email === 'string'
    ? data.customer.email.trim().toLowerCase()
    : '';
  const customerName = typeof data?.customer?.name === 'string' ? data.customer.name.trim() : '';

  if (!email) {
    return res.status(200).json({ ok: true, ignored: true, reason: 'missing_customer_email', event });
  }

  const admin = createSupabaseAdmin(supabaseUrl, serviceKey);
  const eventKey = buildEventKey(event, data);
  let claimed = false;

  try {
    if (eventKey) {
      const claim = await admin.claimEvent(eventKey, event, email, payload);
      if (claim.duplicate) {
        return res.status(200).json({ ok: true, duplicate: true, event });
      }
      claimed = true;
    }

    const todaySP = formatDateSP(new Date());
    let userId = await admin.findUserIdByEmail(email);

    if (GRANT_EVENTS.has(event)) {
      if (!userId) {
        const redirectTo = process.env.CAKTO_INVITE_REDIRECT_TO || 'https://easyclient1.vercel.app/app/';
        userId = await admin.inviteUser(email, customerName, redirectTo);
      }

      const existing = await admin.getSubscription(userId);
      const nextAtivoAte = computeGrantDate(event, data, existing?.ativo_ate || null, todaySP);

      if (!nextAtivoAte) {
        if (claimed) await admin.updateEventStatus(eventKey, 'ignored');
        return res.status(200).json({ ok: true, ignored: true, reason: 'no_grant_date', event });
      }

      await admin.upsertSubscription(userId, nextAtivoAte);
      if (claimed) await admin.updateEventStatus(eventKey, 'processed');

      console.log('[cakto-webhook] Granted access:', { event, eventKey, ativo_ate: nextAtivoAte });
      return res.status(200).json({ ok: true, action: 'granted', event, ativo_ate: nextAtivoAte });
    }

    // REVOKE_EVENTS
    if (!userId) {
      if (claimed) await admin.updateEventStatus(eventKey, 'ignored');
      console.log('[cakto-webhook] Revoke ignored (user not found):', { event, eventKey });
      return res.status(200).json({ ok: true, ignored: true, reason: 'user_not_found', event });
    }

    const existing = await admin.getSubscription(userId);
    const nextAtivoAte = computeRevokeDate(event, data, existing?.ativo_ate || null, todaySP);
    await admin.upsertSubscription(userId, nextAtivoAte);
    if (claimed) await admin.updateEventStatus(eventKey, 'processed');

    console.log('[cakto-webhook] Revoked access:', { event, eventKey, ativo_ate: nextAtivoAte });
    return res.status(200).json({ ok: true, action: 'revoked', event, ativo_ate: nextAtivoAte });
  } catch (err) {
    console.error('[cakto-webhook] Error processing event:', { event, eventKey, message: err.message });
    if (claimed) {
      try { await admin.releaseEvent(eventKey); } catch { /* ignore cleanup errors */ }
    }
    return res.status(500).json({ error: 'Internal processing error' });
  }
}

module.exports = handler;
module.exports.config = { api: { bodyParser: false } };
// Exported for local unit tests only
module.exports._test = {
  verifyOrigin,
  formatDateSP,
  addDaysISO,
  parseISODateSP,
  buildEventKey,
  computeGrantDate,
  computeRevokeDate,
  parseAllowedProducts,
  sanitizePayload
};
