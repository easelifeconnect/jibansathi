// api/db.js — Secure Server-Side Supabase Proxy (Chunked limit/offset ready)
const ALLOWED_TABLES = new Set([
  'camp_users',
  'camp_settings',
  'camp_patients',
  'camp_callbacks',
  'camp_blood_requests',
  'camp_medicines'
]);

const REQUEST_TIMEOUT_MS = 12000;
const MAX_PAGE_SIZE = 1000;

function parseContentRangeTotal(rangeHeader) {
  if (!rangeHeader || !rangeHeader.includes('/')) return null;
  const parsed = parseInt(rangeHeader.split('/')[1], 10);
  return isNaN(parsed) ? null : parsed;
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
  const SUPABASE_KEY = (process.env.SUPABASE_KEY || '').trim();

  if (!SUPABASE_URL || !SUPABASE_KEY) {
    const missing = [];
    if (!SUPABASE_URL) missing.push('SUPABASE_URL');
    if (!SUPABASE_KEY) missing.push('SUPABASE_KEY');
    return res.status(500).json({ error: `Missing server env: ${missing.join(', ')}` });
  }

  if (!/^https?:\/\//i.test(SUPABASE_URL)) {
    return res.status(500).json({ error: 'SUPABASE_URL must start with https://' });
  }

  let payload = {};
  try {
    payload = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
  } catch {
    return res.status(400).json({ error: 'Invalid JSON payload' });
  }

  const { table, action, record, id, order, filters, limit, offset } = payload;

  if (!ALLOWED_TABLES.has(table)) {
    return res.status(400).json({ error: 'Invalid table' });
  }

  const headers = {
    apikey: SUPABASE_KEY,
    'Content-Type': 'application/json'
  };
  if (SUPABASE_KEY.startsWith('eyJ')) {
    headers.Authorization = `Bearer ${SUPABASE_KEY}`;
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    let url = `${SUPABASE_URL}/rest/v1/${table}`;
    let method = 'GET';
    let body;

    if (action === 'select') {
      const qs = new URLSearchParams({ select: '*' });
      if (order && /^[a-zA-Z0-9_.,\s]+$/.test(String(order))) {
        qs.append('order', String(order).trim());
      }
      if (filters && typeof filters === 'object' && !Array.isArray(filters)) {
        Object.entries(filters).forEach(([col, expr]) => {
          if (/^[a-zA-Z0-9_]+$/.test(col) && expr !== undefined && expr !== null) {
            qs.append(col, String(expr));
          }
        });
      }

      const safeOffset = offset !== undefined && offset !== null ? Math.max(parseInt(offset, 10) || 0, 0) : 0;
      if (limit !== undefined && limit !== null) {
        const safeLimit = Math.min(Math.max(parseInt(limit, 10) || MAX_PAGE_SIZE, 1), MAX_PAGE_SIZE);
        qs.set('limit', String(safeLimit));
        qs.set('offset', String(safeOffset));
      }

      // Compute exact total count only on first page (keeps next chunks fast)
      if (safeOffset === 0) {
        headers.Prefer = 'count=exact';
      }

      url += `?${qs.toString()}`;
    } else if (action === 'upsert') {
      if (!record || typeof record !== 'object') {
        return res.status(400).json({ error: 'Missing record for upsert' });
      }
      if (Array.isArray(record) && record.length === 0) {
        return res.status(200).json({ data: [], count: 0 });
      }
      method = 'POST';
      url += '?on_conflict=id';
      headers.Prefer = 'resolution=merge-duplicates,return=representation';
      body = JSON.stringify(record);
    } else if (action === 'delete') {
      if (id === undefined || id === null || String(id).trim() === '') {
        return res.status(400).json({ error: 'Missing id for delete' });
      }
      method = 'DELETE';
      url += `?id=eq.${encodeURIComponent(String(id).trim())}`;
    } else {
      return res.status(400).json({ error: 'Invalid action' });
    }

    const sbRes = await fetch(url, { method, headers, body, signal: controller.signal });
    const rawText = await sbRes.text();
    let data = null;

    if (rawText) {
      try {
        data = JSON.parse(rawText);
      } catch {
        data = { message: rawText.slice(0, 200) };
      }
    }

    if (!sbRes.ok) {
      const msg = data?.message || data?.hint || data?.details || data?.error || `Supabase HTTP ${sbRes.status}`;
      const code = data?.code ? `[${data.code}] ` : '';
      return res.status(sbRes.status).json({ error: `${code}${msg}` });
    }

    return res.status(200).json({
      data,
      count: parseContentRangeTotal(sbRes.headers.get('content-range'))
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      return res.status(504).json({ error: 'Database request timed out' });
    }
    return res.status(500).json({ error: 'Proxy connection failed' });
  } finally {
    clearTimeout(timeout);
  }
};
