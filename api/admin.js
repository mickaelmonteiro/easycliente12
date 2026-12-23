const DEFAULT_ADMIN_EMAIL = 'monteiromickael7@gmail.com';
const PLAN_PRICE_BRL = 57.9;

function json(res, status, data) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(data));
}

function getAllowedAdmins() {
  const raw = process.env.ADMIN_EMAILS || DEFAULT_ADMIN_EMAIL;
  return new Set(
    raw
      .split(',')
      .map(s => s.trim().toLowerCase())
      .filter(Boolean)
  );
}

function todaySP() {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Sao_Paulo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).formatToParts(new Date());
  const y = parts.find(p => p.type === 'year')?.value;
  const m = parts.find(p => p.type === 'month')?.value;
  const d = parts.find(p => p.type === 'day')?.value;
  return `${y}-${m}-${d}`;
}

function addDays(dateStr, days) {
  const base = new Date(`${dateStr}T12:00:00Z`);
  base.setUTCDate(base.getUTCDate() + Number(days));
  return base.toISOString().slice(0, 10);
}

function isValidDateStr(s) {
  return typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s);
}

function readJsonBody(req) {
  if (req.body && typeof req.body === 'object') return Promise.resolve(req.body);
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function createSupabaseClient(url, serviceKey) {
  const base = url.replace(/\/+$/, '');
  const adminHeaders = {
    apikey: serviceKey,
    Authorization: `Bearer ${serviceKey}`,
    'Content-Type': 'application/json'
  };

  async function req(path, options = {}, customHeaders = null) {
    const res = await fetch(`${base}${path}`, {
      ...options,
      headers: { ...(customHeaders || adminHeaders), ...(options.headers || {}) }
    });
    const text = await res.text();
    let body = null;
    if (text) {
      try { body = JSON.parse(text); } catch { body = null; }
    }
    return { ok: res.ok, status: res.status, json: body, text };
  }

  return {
    async verifyUserToken(token, clientApiKey) {
      const candidates = [];
      if (clientApiKey && typeof clientApiKey === 'string') candidates.push(clientApiKey.trim());
      if (process.env.SUPABASE_ANON_KEY) candidates.push(process.env.SUPABASE_ANON_KEY.trim());
      if (process.env.SUPABASE_PUBLISHABLE_KEY) candidates.push(process.env.SUPABASE_PUBLISHABLE_KEY.trim());
      candidates.push(serviceKey);

      const tried = new Set();
      let lastErr = null;
      for (const apikey of candidates) {
        if (!apikey || tried.has(apikey)) continue;
        tried.add(apikey);
        const r = await req('/auth/v1/user', { method: 'GET' }, {
          apikey,
          Authorization: `Bearer ${token}`
        });
        if (r.ok && r.json?.id) {
          return { user: r.json, error: null, status: 200 };
        }
        lastErr = {
          status: r.status,
          error: r.json?.msg || r.json?.message || r.json?.error_description || r.json?.error || r.text.slice(0, 180) || `HTTP ${r.status}`
        };
      }
      return { user: null, ...(lastErr || { status: 401, error: 'Invalid session' }) };
    },

    async listAllUsers() {
      const users = [];
      let page = 1;
      const perPage = 200;
      while (page <= 10) {
        const r = await req(`/auth/v1/admin/users?page=${page}&per_page=${perPage}`, {
          method: 'GET'
        });
        if (!r.ok) {
          throw new Error(`Failed to list users (${r.status}): ${r.text.slice(0, 200)}`);
        }
        const batch = Array.isArray(r.json?.users) ? r.json.users : [];
        users.push(...batch);
        if (batch.length < perPage) break;
        page += 1;
      }
      return users;
    },

    async listSubscriptions() {
      const r = await req('/rest/v1/assinaturas?select=user_id,ativo_ate', {
        method: 'GET'
      });
      if (!r.ok) {
        throw new Error(`Failed to list assinaturas (${r.status}): ${r.text.slice(0, 200)}`);
      }
      return Array.isArray(r.json) ? r.json : [];
    },

    async listEvents(limit = 60) {
      const r = await req(
        `/rest/v1/cakto_eventos?select=event_key,event,email,status,payload,created_at&order=created_at.desc&limit=${limit}`,
        { method: 'GET' }
      );
      if (!r.ok) {
        // Table might not exist yet if cakto-webhook.sql wasn't run
        return [];
      }
      return Array.isArray(r.json) ? r.json : [];
    },

    async upsertSubscription(userId, ativoAte) {
      const r = await req('/rest/v1/assinaturas?on_conflict=user_id', {
        method: 'POST',
        headers: { Prefer: 'resolution=merge-duplicates,return=representation' },
        body: JSON.stringify({ user_id: userId, ativo_ate: ativoAte })
      });
      if (!r.ok) {
        throw new Error(`Failed to update subscription (${r.status}): ${r.text.slice(0, 200)}`);
      }
      return r.json;
    },

    async createUser({ email, password, nome, sendInvite, redirectTo }) {
      if (sendInvite) {
        const qs = redirectTo ? `?redirect_to=${encodeURIComponent(redirectTo)}` : '';
        const r = await req(`/auth/v1/invite${qs}`, {
          method: 'POST',
          body: JSON.stringify({
            email,
            data: { nome: nome || '', origem: 'admin' }
          })
        });
        if (!r.ok) {
          throw new Error(r.json?.msg || r.json?.message || r.text || `Invite failed (${r.status})`);
        }
        return r.json;
      }

      const r = await req('/auth/v1/admin/users', {
        method: 'POST',
        body: JSON.stringify({
          email,
          password,
          email_confirm: true,
          user_metadata: { nome: nome || '', origem: 'admin' }
        })
      });
      if (!r.ok) {
        throw new Error(r.json?.msg || r.json?.message || r.text || `Create user failed (${r.status})`);
      }
      return r.json;
    },

    async deleteUser(userId) {
      const r = await req(`/auth/v1/admin/users/${encodeURIComponent(userId)}`, {
        method: 'DELETE'
      });
      if (!r.ok) {
        throw new Error(r.json?.msg || r.json?.message || r.text || `Delete user failed (${r.status})`);
      }
      return true;
    },

    async sendRecovery(email, redirectTo) {
      const qs = redirectTo ? `?redirect_to=${encodeURIComponent(redirectTo)}` : '';
      const r = await req(`/auth/v1/recover${qs}`, {
        method: 'POST',
        body: JSON.stringify({ email })
      });
      if (!r.ok) {
        throw new Error(r.json?.msg || r.json?.message || r.text || `Recovery failed (${r.status})`);
      }
      return true;
    }
  };
}

module.exports = async function handler(req, res) {
  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (!supabaseUrl || !serviceKey) {
    return json(res, 500, { error: 'Missing Supabase server environment variables' });
  }

  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return json(res, 401, { error: 'Missing bearer token' });
  }

  const sb = createSupabaseClient(supabaseUrl, serviceKey);
  const clientApiKey = req.headers['x-supabase-apikey'] || '';
  const authResult = await sb.verifyUserToken(match[1].trim(), clientApiKey);
  const caller = authResult.user;
  if (!caller || !caller.email) {
    console.error('[api/admin] verifyUserToken failed:', authResult.status, authResult.error);
    return json(res, 401, {
      error: authResult.error ? `Falha ao validar sessão: ${authResult.error}` : 'Invalid or expired session'
    });
  }

  const allowedAdmins = getAllowedAdmins();
  if (!allowedAdmins.has(caller.email.toLowerCase())) {
    return json(res, 403, { error: 'Access denied: admin privileges required' });
  }

  const today = todaySP();
  const redirectTo = process.env.CAKTO_INVITE_REDIRECT_TO || 'https://easyclient1.vercel.app/app/';

  try {
    if (req.method === 'GET') {
      const [users, subs, events] = await Promise.all([
        sb.listAllUsers(),
        sb.listSubscriptions(),
        sb.listEvents(60)
      ]);

      const subMap = new Map(subs.map(s => [s.user_id, s.ativo_ate]));
      const merged = users
        .map(u => {
          const ativoAte = subMap.get(u.id) || null;
          let status = 'sem_plano';
          if (ativoAte) status = ativoAte >= today ? 'ativo' : 'vencido';
          return {
            id: u.id,
            email: u.email || '',
            nome: u.user_metadata?.nome || '',
            origem: u.user_metadata?.origem || '',
            created_at: u.created_at || null,
            last_sign_in_at: u.last_sign_in_at || null,
            ativo_ate: ativoAte,
            status,
            is_admin: allowedAdmins.has((u.email || '').toLowerCase())
          };
        })
        .sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));

      const ativos = merged.filter(u => u.status === 'ativo' && !u.is_admin).length;
      const ativosTotal = merged.filter(u => u.status === 'ativo').length;
      const vencidos = merged.filter(u => u.status === 'vencido').length;
      const semPlano = merged.filter(u => u.status === 'sem_plano').length;

      return json(res, 200, {
        today,
        admin: { id: caller.id, email: caller.email },
        stats: {
          total_users: merged.length,
          ativos: ativosTotal,
          vencidos,
          sem_plano: semPlano,
          mrr_estimado: Number((ativos * PLAN_PRICE_BRL).toFixed(2))
        },
        users: merged,
        events
      });
    }

    if (req.method === 'POST') {
      const body = await readJsonBody(req);
      const action = String(body.action || '');

      if (action === 'set_subscription') {
        const userId = String(body.user_id || '').trim();
        if (!userId) return json(res, 400, { error: 'user_id is required' });

        let nextDate = null;
        if (body.ativo_ate && isValidDateStr(body.ativo_ate)) {
          nextDate = body.ativo_ate;
        } else if (body.revoke) {
          nextDate = addDays(today, -1);
        } else if (body.add_days !== undefined) {
          const days = Number(body.add_days);
          if (!Number.isFinite(days) || days < -365 || days > 3650) {
            return json(res, 400, { error: 'Invalid add_days' });
          }
          const current = isValidDateStr(body.current_ativo_ate) && body.current_ativo_ate >= today
            ? body.current_ativo_ate
            : today;
          nextDate = addDays(current, Math.round(days));
        } else {
          return json(res, 400, { error: 'Provide ativo_ate, add_days or revoke' });
        }

        await sb.upsertSubscription(userId, nextDate);
        return json(res, 200, { ok: true, user_id: userId, ativo_ate: nextDate });
      }

      if (action === 'create_user') {
        const email = String(body.email || '').trim().toLowerCase();
        const nome = String(body.nome || '').trim();
        const password = String(body.password || '');
        const sendInvite = Boolean(body.send_invite) || !password;
        const days = Math.max(0, Math.min(3650, Math.round(Number(body.days ?? 30) || 0)));

        if (!email || !email.includes('@')) {
          return json(res, 400, { error: 'E-mail inválido' });
        }
        if (!sendInvite && password.length < 6) {
          return json(res, 400, { error: 'A senha precisa ter pelo menos 6 caracteres' });
        }

        const created = await sb.createUser({
          email,
          password,
          nome,
          sendInvite,
          redirectTo
        });
        const newUserId = created?.id || created?.user?.id;
        let ativoAte = null;
        if (newUserId && days > 0) {
          ativoAte = addDays(today, days);
          await sb.upsertSubscription(newUserId, ativoAte);
        }
        return json(res, 200, { ok: true, user_id: newUserId, email, ativo_ate: ativoAte });
      }

      if (action === 'send_reset') {
        const email = String(body.email || '').trim().toLowerCase();
        if (!email) return json(res, 400, { error: 'email is required' });
        await sb.sendRecovery(email, redirectTo);
        return json(res, 200, { ok: true, email });
      }

      if (action === 'delete_user') {
        const userId = String(body.user_id || '').trim();
        if (!userId) return json(res, 400, { error: 'user_id is required' });
        if (userId === caller.id) {
          return json(res, 400, { error: 'Você não pode excluir sua própria conta de admin' });
        }
        await sb.deleteUser(userId);
        return json(res, 200, { ok: true, user_id: userId });
      }

      return json(res, 400, { error: `Unknown action: ${action}` });
    }

    res.setHeader('Allow', 'GET, POST');
    return json(res, 405, { error: 'Method not allowed' });
  } catch (err) {
    console.error('[api/admin] error:', err.message);
    return json(res, 500, { error: err.message || 'Internal server error' });
  }
};
