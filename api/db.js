export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const SUPABASE_URL = process.env.SUPABASE_URL;
  const SUPABASE_KEY = process.env.SUPABASE_KEY;

  if (!SUPABASE_URL || !SUPABASE_KEY) {
    return res.status(500).json({ error: 'Server DB config missing' });
  }

  const { table, action, record, id, filters } = req.body || {};
  const allowedTables = [
    'camp_users', 'camp_settings', 'camp_patients',
    'camp_callbacks', 'camp_blood_requests', 'camp_medicines'
  ];
  if (!allowedTables.includes(table)) {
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
    let body = undefined;

    if (action === 'select') {
      const qs = new URLSearchParams({ select: '*' });
      if (filters && typeof filters === 'object') {
        Object.entries(filters).forEach(([k, v]) => qs.append(k, v));
      }
      url += `?${qs.toString()}`;
      headers.Prefer = 'count=exact';
    } else if (action === 'upsert') {
      method = 'POST';
      headers.Prefer = 'resolution=merge-duplicates,return=representation';
      body = JSON.stringify(record);
    } else if (action === 'delete') {
      method = 'DELETE';
      url += `?id=eq.${encodeURIComponent(id)}`;
    } else {
      return res.status(400).json({ error: 'Invalid action' });
    }

    const sbRes = await fetch(url, { method, headers, body });
    const text = await sbRes.text();
    const data = text ? JSON.parse(text) : null;

    if (!sbRes.ok) return res.status(sbRes.status).json({ error: data });
    return res.status(200).json({ data, range: sbRes.headers.get('content-range') });
  } catch (err) {
    return res.status(500).json({ error: 'Database request failed' });
  }
}
