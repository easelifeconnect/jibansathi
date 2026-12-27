// api/db.js — Secure Server-Side Supabase Proxy for Vercel
// Supabase URL & Key live ONLY in Vercel Environment Variables (never sent to browser)

const ALLOWED_TABLES = new Set([
  'camp_users',
  'camp_settings',
  'camp_patients',
  'camp_callbacks',
  'camp_blood_requests',
  'camp_medicines'
]);

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
  const SUPABASE_KEY = process.env.SUPABASE_KEY || '';

  if (!SUPABASE_URL || !SUPABASE_KEY) {
    return res.status(500).json({ error: 'Server environment variables not configured' });
  }

  let payload = {};
  try {
    payload = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
  } catch {
    return res.status(400).json({ error: 'Invalid JSON payload' });
  }

  const { table, action, record, id, order, filters } = payload;

  if (!ALLOWED_TABLES.has(table)) {
    return res.status(400).json({ error: 'Invalid table' });
  }

  const headers = {
    apikey: SUPABASE_KEY,
    Authorization: `Bearer ${SUPABASE_KEY}`,
    'Content-Type': 'application/json'
  };

  try {
    let url = `${SUPABASE_URL}/rest/v1/${table}`;
    let method = 'GET';
    let body;

    if (action === 'select') {
      const qs = new URLSearchParams({ select: '*' });
      if (order) qs.append('order', order);
      if (filters && typeof filters === 'object') {
        Object.entries(filters).forEach(([col, expr]) => {
          if (/^[a-zA-Z0-9_]+$/.test(col)) qs.append(col, String(expr));
        });
      }
      url += `?${qs.toString()}`;
      headers.Prefer = 'count=exact';
    } else if (action === 'upsert') {
      method = 'POST';
      url += '?on_conflict=id';
      headers.Prefer = 'resolution=merge-duplicates,return=representation';
      body = JSON.stringify(record);
    } else if (action === 'delete') {
      if (!id) return res.status(400).json({ error: 'Missing id for delete' });
      method = 'DELETE';
      url += `?id=eq.${encodeURIComponent(id)}`;
    } else {
      return res.status(400).json({ error: 'Invalid action' });
    }

    const sbRes = await fetch(url, { method, headers, body });
    const rawText = await sbRes.text();
    const data = rawText ? JSON.parse(rawText) : null;

    if (!sbRes.ok) {
      return res.status(sbRes.status).json({ error: data?.message || 'Database error' });
    }

    // Parse exact total row count from PostgREST content-range (e.g. "0-999/1120")
    let count = null;
    const rangeHeader = sbRes.headers.get('content-range');
    if (rangeHeader && rangeHeader.includes('/')) {
      const parsed = parseInt(rangeHeader.split('/')[1], 10);
      if (!isNaN(parsed)) count = parsed;
    }

    return res.status(200).json({ data, count });
  } catch (err) {
    return res.status(500).json({ error: 'Proxy connection failed' });
  }
};
