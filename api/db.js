// api/db.js — Secure Server-Side Auth, Privacy Gate & Chunked Supabase Proxy
const crypto = require('crypto');

const ALLOWED_TABLES = new Set([
  'camp_users',
  'camp_settings',
  'camp_patients',
  'camp_callbacks',
  'camp_blood_requests',
  'camp_medicines'
]);

const STAFF_ROLES = new Set(['admin', 'registrar', 'vitals', 'lab', 'doctor']);
const REQUEST_TIMEOUT_MS = 12000;
const MAX_PAGE_SIZE = 1000;
const TOKEN_TTL_SEC = 12 * 60 * 60; // 12 hours

function getEnv() {
  const url = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
  const key = (process.env.SUPABASE_KEY || '').trim();
  const explicitSecret = (process.env.SESSION_SECRET || '').trim();
  const secret = explicitSecret || (key ? crypto.createHash('sha256').update(`jibansathi-v4:${key}`).digest('hex') : '');
  return { url, key, secret };
}

function makeHeaders(key, extra = {}) {
  const h = { apikey: key, 'Content-Type': 'application/json', ...extra };
  // Attach Bearer header only for legacy eyJ... JWT keys (not sb_publishable_ / sb_secret_)
  if (key.startsWith('eyJ')) h.Authorization = `Bearer ${key}`;
  return h;
}

function parseContentRangeTotal(rangeHeader) {
  if (!rangeHeader || !rangeHeader.includes('/')) return null;
  const parsed = parseInt(rangeHeader.split('/')[1], 10);
  return isNaN(parsed) ? null : parsed;
}

function sanitizeLoginId(val) {
  return String(val || '').trim().toUpperCase().replace(/[^A-Z0-9\-_.@]/g, '');
}

function normalizeUser(row) {
  if (!row || typeof row !== 'object') return row;
  const copy = { ...row };
  delete copy.password;
  if (copy.login_id !== undefined && copy.login_id !== null) {
    copy.login_id = String(copy.login_id).trim().toUpperCase();
  }
  if (copy.role !== undefined && copy.role !== null) {
    copy.role = String(copy.role).trim().toLowerCase();
  }
  if (copy.status !== undefined && copy.status !== null) {
    copy.status = String(copy.status).trim().toLowerCase();
  }
  return copy;
}

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plain).trim(), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(plain, stored) {
  const input = String(plain ?? '').trim();
  const target = String(stored ?? '').trim();
  if (!input || !target) return false;

  if (target.startsWith('scrypt$')) {
    const parts = target.split('$');
    if (parts.length !== 3) return false;
    const [, salt, hexHash] = parts;
    try {
      const derived = crypto.scryptSync(input, salt, 64);
      const saved = Buffer.from(hexHash, 'hex');
      if (derived.length !== saved.length) return false;
      return crypto.timingSafeEqual(derived, saved);
    } catch {
      return false;
    }
  }

  // Backward-compatible check for legacy plain-text rows (ignores accidental DB whitespace)
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(target).digest();
  return crypto.timingSafeEqual(a, b);
}

function base64UrlEncode(str) {
  return Buffer.from(str, 'utf8').toString('base64url');
}

function signToken(user, secret) {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    uid: user.id,
    login_id: user.login_id,
    role: user.role,
    name: user.full_name,
    iat: now,
    exp: now + TOKEN_TTL_SEC
  };
  const body = base64UrlEncode(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(req, secret) {
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  if (!body || !sig) return null;

  const expected = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;

  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    const role = String(payload.role || '').trim().toLowerCase();
    if (!STAFF_ROLES.has(role)) return null;
    payload.role = role;
    return payload;
  } catch {
    return null;
  }
}

async function sbFetch(url, options) {
  const res = await fetch(url, options);
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = { message: text.slice(0, 200) }; }
  }
  if (!res.ok) {
    const msg = data?.message || data?.hint || data?.details || data?.error || `Supabase HTTP ${res.status}`;
    const code = data?.code ? `[${data.code}] ` : '';
    const err = new Error(`${code}${msg}`);
    err.status = res.status;
    throw err;
  }
  return { data, rangeHeader: res.headers.get('content-range') };
}

function isEligibleDonorServer(p) {
  if (!p || !p.donor_consent) return false;
  if (!p.blood_group || p.blood_group === 'Unknown') return false;
  const age = parseInt(p.age, 10);
  if (isNaN(age) || age < 18 || age > 65) return false;
  const weight = parseFloat(p.vitals?.weight);
  if (isNaN(weight) || weight < 45) return false;
  if (p.last_donation_date) {
    const last = new Date(p.last_donation_date);
    if (!isNaN(last.getTime()) && ((Date.now() - last.getTime()) / 86400000) < 90) return false;
  }
  return true;
}

function uid(prefix = 'id') {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const { url: SUPABASE_URL, key: SUPABASE_KEY, secret: SESSION_SECRET } = getEnv();
  if (!SUPABASE_URL || !SUPABASE_KEY) {
    return res.status(500).json({ error: 'Missing SUPABASE_URL or SUPABASE_KEY in Vercel env' });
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

  const { action, table, record, id, order, filters, limit, offset } = payload;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    /* -------------------- 1. PUBLIC BOOTSTRAP (ZERO PII) -------------------- */
    if (action === 'public_bootstrap') {
      const [setRes, medCountRes, reqCountRes] = await Promise.all([
        sbFetch(`${SUPABASE_URL}/rest/v1/camp_settings?select=*&id=eq.primary`, {
          method: 'GET',
          headers: makeHeaders(SUPABASE_KEY),
          signal: controller.signal
        }),
        sbFetch(`${SUPABASE_URL}/rest/v1/camp_medicines?select=id&limit=1`, {
          method: 'GET',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'count=exact' }),
          signal: controller.signal
        }),
        sbFetch(`${SUPABASE_URL}/rest/v1/camp_blood_requests?select=id&limit=1`, {
          method: 'GET',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'count=exact' }),
          signal: controller.signal
        })
      ]);

      // Aggregate non-PII columns only (never fetches name, mobile, patient_id, or photos)
      const aggCols = 'age,gender,blood_group,blood_status,donor_consent,last_donation_date,village,vitals,prescription';
      const firstPt = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_patients?select=${aggCols}&limit=1000&offset=0`, {
        method: 'GET',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'count=exact' }),
        signal: controller.signal
      });
      const totalPatients = parseContentRangeTotal(firstPt.rangeHeader) || 0;
      const ptRows = Array.isArray(firstPt.data) ? [...firstPt.data] : [];
      if (ptRows.length > 0 && totalPatients > ptRows.length) {
        const step = ptRows.length;
        const maxAgg = Math.min(totalPatients, 15000);
        for (let off = step; off < maxAgg; off += step) {
          const next = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_patients?select=${aggCols}&limit=${step}&offset=${off}`, {
            method: 'GET',
            headers: makeHeaders(SUPABASE_KEY),
            signal: controller.signal
          });
          if (Array.isArray(next.data)) ptRows.push(...next.data);
        }
      }

      const groups = ['O+', 'O-', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-'];
      const bloodCounts = {};
      groups.forEach(g => { bloodCounts[g] = 0; });

      let rxCount = 0;
      let donorCount = 0;
      let verifiedDonors = 0;
      const allVillagesSet = new Set();
      const donorVillagesSet = new Set();

      ptRows.forEach(p => {
        if (p.village && String(p.village).trim()) allVillagesSet.add(String(p.village).trim());
        if (p.prescription && Array.isArray(p.prescription.medicines) && p.prescription.medicines.length > 0) {
          rxCount++;
        }
        if (isEligibleDonorServer(p)) {
          donorCount++;
          if (p.blood_status === 'Lab-Verified') verifiedDonors++;
          if (bloodCounts[p.blood_group] !== undefined) bloodCounts[p.blood_group]++;
          if (p.village && String(p.village).trim()) donorVillagesSet.add(String(p.village).trim());
        }
      });

      const settings = Array.isArray(setRes.data) && setRes.data[0] ? setRes.data[0] : null;
      const activeIds = new Set(Array.isArray(settings?.active_partner_ids) ? settings.active_partner_ids : []);
      let activePartners = [];
      if (activeIds.size > 0) {
        try {
          const partRes = await sbFetch(
            `${SUPABASE_URL}/rest/v1/camp_partners?select=id,org_name,partner_type,address,support_note,logo_png,show_in_print&status=eq.approved`,
            { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
          );
          if (Array.isArray(partRes.data)) {
            activePartners = partRes.data.filter(pt => pt && activeIds.has(pt.id));
          }
        } catch {
          activePartners = [];
        }
      }

      return res.status(200).json({
        settings,
        activePartners,
        medicineCount: parseContentRangeTotal(medCountRes.rangeHeader) || 0,
        stats: {
          screened: totalPatients,
          rxCount,
          donorCount,
          verifiedDonors,
          villagesCount: allVillagesSet.size,
          donorVillagesCount: donorVillagesSet.size,
          donorVillages: [...donorVillagesSet].sort(),
          bloodCounts,
          requestCount: parseContentRangeTotal(reqCountRes.rangeHeader) || 0
        }
      });
    }

    /* -------------------- 2. PUBLIC EXACT PATIENT LOOKUP -------------------- */
    if (action === 'public_lookup') {
      const cleanPid = sanitizeLoginId(payload.patient_id);
      const cleanMob = String(payload.mobile || '').replace(/\D/g, '');
      if (!cleanPid || cleanMob.length !== 10) {
        return res.status(400).json({ error: 'Valid Patient ID and 10-digit mobile required' });
      }
      const qs = new URLSearchParams({
        select: '*',
        patient_id: `ilike.*${cleanPid}*`,
        limit: '10'
      });
      const r = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_patients?${qs.toString()}`, {
        method: 'GET',
        headers: makeHeaders(SUPABASE_KEY),
        signal: controller.signal
      });
      const rows = Array.isArray(r.data) ? r.data : [];
      const patient = rows.find(p =>
        String(p.patient_id || '').trim().toUpperCase() === cleanPid &&
        String(p.mobile || '').replace(/\D/g, '') === cleanMob
      ) || null;
      return res.status(200).json({ data: patient });
    }

    /* -------------------- 3. PUBLIC FORMS (LOCKED STATUS) ------------------- */
    if (action === 'public_callback') {
      const rec = record || {};
      const clean = {
        id: String(rec.id || uid('cb')).slice(0, 64),
        patient_id: sanitizeLoginId(rec.patient_id),
        patient_name: String(rec.patient_name || '').trim().slice(0, 120),
        mobile: String(rec.mobile || '').replace(/\D/g, '').slice(0, 10),
        question: String(rec.question || '').trim().slice(0, 800),
        preferred_time: String(rec.preferred_time || 'Anytime Today').slice(0, 60),
        status: 'Pending',
        created_at: new Date().toISOString()
      };
      if (!clean.patient_id || clean.mobile.length !== 10 || !clean.question) {
        return res.status(400).json({ error: 'Incomplete callback request' });
      }
      await sbFetch(`${SUPABASE_URL}/rest/v1/camp_callbacks?on_conflict=id`, {
        method: 'POST',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=minimal' }),
        body: JSON.stringify(clean),
        signal: controller.signal
      });
      return res.status(200).json({ ok: true });
    }

    if (action === 'public_blood_request') {
      const rec = record || {};
      const allowedBg = new Set(['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-']);
      const clean = {
        id: String(rec.id || uid('ebr')).slice(0, 64),
        patient_name: String(rec.patient_name || '').trim().slice(0, 120),
        blood_group: String(rec.blood_group || '').trim(),
        units: Math.min(Math.max(parseInt(rec.units, 10) || 1, 1), 10),
        urgency: String(rec.urgency || 'URGENT').slice(0, 60),
        hospital: String(rec.hospital || '').trim().slice(0, 200),
        contact_name: String(rec.contact_name || '').trim().slice(0, 120),
        contact_phone: String(rec.contact_phone || '').replace(/\D/g, '').slice(0, 10),
        status: 'Open',
        created_at: new Date().toISOString()
      };
      if (!clean.patient_name || !allowedBg.has(clean.blood_group) || clean.contact_phone.length !== 10) {
        return res.status(400).json({ error: 'Invalid blood request details' });
      }
      await sbFetch(`${SUPABASE_URL}/rest/v1/camp_blood_requests?on_conflict=id`, {
        method: 'POST',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=minimal' }),
        body: JSON.stringify(clean),
        signal: controller.signal
      });
      return res.status(200).json({ ok: true });
    }
    if (action === 'public_partner_inquiry') {
      const rec = record || {};
      const allowedTypes = new Set(['company', 'hospital', 'nursing_home', 'lab', 'pharmacy', 'community']);
      const pType = allowedTypes.has(String(rec.partner_type || '').toLowerCase())
        ? String(rec.partner_type).toLowerCase()
        : 'company';
      const orgName = String(rec.org_name || '').trim().slice(0, 140);
      const contactPerson = String(rec.contact_person || '').trim().slice(0, 120);
      const phone = String(rec.phone || '').replace(/\D/g, '').slice(0, 10);
      const rawLogo = String(rec.logo_png || '');
      const validLogo = /^data:image\/(png|jpeg);base64,/i.test(rawLogo) && rawLogo.length < 220000 ? rawLogo : '';

      if (!orgName || !contactPerson || phone.length !== 10) {
        return res.status(400).json({ error: 'Organization name, contact person & 10-digit phone required.' });
      }

      const nowIso = new Date().toISOString();
      const clean = {
        id: uid('ptnr'),
        org_name: orgName,
        partner_type: pType,
        contact_person: contactPerson,
        phone,
        email: String(rec.email || '').trim().slice(0, 120),
        address: String(rec.address || '').trim().slice(0, 200),
        support_note: String(rec.support_note || '').trim().slice(0, 300),
        logo_png: validLogo,
        status: 'pending',      // Server enforced
        show_in_print: false,   // Nothing forced — Admin enables only if partner agrees
        camps_joined: [],
        created_at: nowIso,
        updated_at: nowIso
      };

      await sbFetch(`${SUPABASE_URL}/rest/v1/camp_partners?on_conflict=id`, {
        method: 'POST',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=minimal' }),
        body: JSON.stringify(clean),
        signal: controller.signal
      });
      return res.status(200).json({ ok: true });
    }

    /* --------------- 4. DOCTOR SELF-REGISTRATION (LOCKED PENDING) ----------- */
    if (action === 'doctor_register') {
      const rec = record || {};
      const loginId = sanitizeLoginId(rec.login_id);
      const rawPass = String(rec.password || '').trim();
      const fullName = String(rec.full_name || '').trim().slice(0, 120);
      const nmcReg = String(rec.nmc_reg || '').trim().toUpperCase().slice(0, 60);
      const phone = String(rec.phone || '').replace(/\D/g, '').slice(0, 10);

      if (!loginId || rawPass.length < 4 || !fullName || !nmcReg || phone.length !== 10) {
        return res.status(400).json({ error: 'Please fill all required doctor registration fields.' });
      }

      const dup = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_users?select=id,login_id&login_id=ilike.*${encodeURIComponent(loginId)}*&limit=10`,
        { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
      );
      const hasDup = Array.isArray(dup.data) && dup.data.some(u => String(u.login_id || '').trim().toUpperCase() === loginId);
      if (hasDup) {
        return res.status(409).json({ error: `Login ID "${loginId}" is already taken.` });
      }

      const nowIso = new Date().toISOString();
      const newDoc = {
        id: uid('doc'),
        login_id: loginId,
        password: hashPassword(rawPass),
        role: 'doctor',       // Server enforced
        status: 'pending',    // Server enforced — requires Admin approval
        full_name: /^dr\.?\s/i.test(fullName) ? fullName : `Dr. ${fullName}`,
        qualification: String(rec.qualification || '').trim().slice(0, 120),
        specialization: String(rec.specialization || 'General Physician').trim().slice(0, 120),
        nmc_reg: nmcReg,
        phone,
        created_at: nowIso,
        updated_at: nowIso
      };

      const ins = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_users`, {
        method: 'POST',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'return=representation' }),
        body: JSON.stringify(newDoc),
        signal: controller.signal
      });
      const safeUser = normalizeUser(Array.isArray(ins.data) ? ins.data[0] : newDoc);
      return res.status(200).json({ user: safeUser });
    }

    /* ----------------------- 5. SERVER-SIDE LOGIN --------------------------- */
    if (action === 'login') {
      const loginId = sanitizeLoginId(payload.login_id);
      const rawPass = String(payload.password || '').trim();
      if (!loginId || !rawPass) {
        return res.status(400).json({ error: 'Login ID and Password are required.' });
      }

      // Wildcard fetch + exact trimmed JS check so accidental spaces in DB never break login
      const r = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_users?select=*&login_id=ilike.*${encodeURIComponent(loginId)}*&limit=20`,
        { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
      );
      const rows = Array.isArray(r.data) ? r.data : [];
      const matchedById = rows.filter(
        u => String(u.login_id || '').trim().toUpperCase() === loginId
      );

      if (matchedById.length === 0) {
        return res.status(401).json({
          error: `Login ID "${loginId}" not found in camp_users (check ID spelling or Supabase RLS/key).`
        });
      }

      const matchedByPass = matchedById.filter(u => verifyPassword(rawPass, u.password));
      if (matchedByPass.length === 0) {
        return res.status(401).json({
          error: `Incorrect password for "${loginId}". Please check your password and try again.`
        });
      }

      // If duplicate rows exist for the same ID, pick the approved active staff row first
      const chosenRaw = matchedByPass.find(u => {
        const st = String(u.status || '').trim().toLowerCase();
        const rl = String(u.role || '').trim().toLowerCase();
        return st === 'approved' && STAFF_ROLES.has(rl);
      }) || matchedByPass[0];

      const safeUser = normalizeUser(chosenRaw);

      if (safeUser.role === 'volunteer') {
        return res.status(403).json({ error: 'Legacy volunteer role is disabled. Ask Admin for Registrar or Vitals ID.' });
      }
      if (!STAFF_ROLES.has(safeUser.role)) {
        return res.status(403).json({ error: `Unrecognized account role "${safeUser.role}". Update role in camp_users.` });
      }
      if (safeUser.status === 'pending') {
        return res.status(403).json({ error: 'Your Doctor Registration is still PENDING Admin approval.' });
      }
      if (safeUser.status === 'disabled') {
        return res.status(403).json({ error: 'This account has been disabled by the Camp Administrator.' });
      }
      if (safeUser.status !== 'approved') {
        return res.status(403).json({ error: `Account status is "${safeUser.status || 'empty'}" — must be "approved".` });
      }

      const token = signToken(safeUser, SESSION_SECRET);
      return res.status(200).json({ token, user: safeUser });
    }

    /* -------------------- 6. AUTHENTICATED GATE BELOW ----------------------- */
    const session = verifyToken(req, SESSION_SECRET);
    if (!session) {
      return res.status(401).json({ error: 'Session expired or unauthorized. Please log in again.' });
    }

    if (action === 'verify_session') {
      const r = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_users?select=*&id=eq.${encodeURIComponent(session.uid)}&limit=1`,
        { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
      );
      const row = Array.isArray(r.data) && r.data[0] ? normalizeUser(r.data[0]) : null;
      if (!row || row.status !== 'approved' || !STAFF_ROLES.has(row.role)) {
        return res.status(401).json({ error: 'Account is no longer active.' });
      }
      const refreshedToken = signToken(row, SESSION_SECRET);
      return res.status(200).json({ user: row, token: refreshedToken });
    }

    /* Doctor / Admin updates only their own signature PNG */
    if (action === 'update_my_signature') {
      if (!['doctor', 'admin'].includes(session.role)) {
        return res.status(403).json({ error: 'Only doctors or admins can upload signatures.' });
      }
      const sigPng = String(payload.signature_png || '');
      if (sigPng && !sigPng.startsWith('data:image/png;base64,')) {
        return res.status(400).json({ error: 'Signature must be a PNG data URL.' });
      }
      const r = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_users?id=eq.${encodeURIComponent(session.uid)}`,
        {
          method: 'PATCH',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'return=representation' }),
          body: JSON.stringify({ signature_png: sigPng, updated_at: new Date().toISOString() }),
          signal: controller.signal
        }
      );
      const updated = Array.isArray(r.data) && r.data[0] ? normalizeUser(r.data[0]) : null;
      return res.status(200).json({ user: updated });
    }

    /* ---------------- 7. PROTECTED TABLE CRUD WITH ROLE CHECKS -------------- */
    if (!ALLOWED_TABLES.has(table)) {
      return res.status(400).json({ error: 'Invalid table' });
    }

    const isAdmin = session.role === 'admin';
    const isDoctor = session.role === 'doctor';

    if (action === 'select') {
      if (table === 'camp_users' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_callbacks' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_blood_requests' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_partners' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_medicines' && !isAdmin && !isDoctor) {
        return res.status(403).json({ error: 'Medicine DB restricted to Doctor/Admin' });
      }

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

      const reqHeaders = makeHeaders(SUPABASE_KEY, safeOffset === 0 ? { Prefer: 'count=exact' } : {});
      const r = await sbFetch(`${SUPABASE_URL}/rest/v1/${table}?${qs.toString()}`, {
        method: 'GET',
        headers: reqHeaders,
        signal: controller.signal
      });

      const outData = table === 'camp_users' && Array.isArray(r.data) ? r.data.map(normalizeUser) : r.data;
      return res.status(200).json({ data: outData, count: parseContentRangeTotal(r.rangeHeader) });
    }

    if (action === 'upsert') {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        return res.status(400).json({ error: 'Single record object required' });
      }
      if (table === 'camp_settings' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_users' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_callbacks' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_blood_requests' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_partners' && !isAdmin) return res.status(403).json({ error: 'Admin access required' });
      if (table === 'camp_medicines' && !isAdmin && !isDoctor) {
        return res.status(403).json({ error: 'Medicine DB restricted to Doctor/Admin' });
      }

      // Special safe handling for camp_users so passwords are never leaked or overwritten with blanks
      if (table === 'camp_users') {
        const cleanRec = { ...record };
        if (cleanRec.login_id) cleanRec.login_id = sanitizeLoginId(cleanRec.login_id);
        if (cleanRec.role) cleanRec.role = String(cleanRec.role).trim().toLowerCase();
        if (cleanRec.status) cleanRec.status = String(cleanRec.status).trim().toLowerCase();
        if (cleanRec.role && !STAFF_ROLES.has(cleanRec.role)) {
          return res.status(400).json({ error: `Invalid role "${cleanRec.role}".` });
        }

        const hasNewPass = typeof cleanRec.password === 'string' && cleanRec.password.trim().length > 0;

        if (!hasNewPass) {
          delete cleanRec.password;
          if (!cleanRec.id) return res.status(400).json({ error: 'Password required for new account.' });
          const r = await sbFetch(
            `${SUPABASE_URL}/rest/v1/camp_users?id=eq.${encodeURIComponent(String(cleanRec.id))}`,
            {
              method: 'PATCH',
              headers: makeHeaders(SUPABASE_KEY, { Prefer: 'return=representation' }),
              body: JSON.stringify(cleanRec),
              signal: controller.signal
            }
          );
          if (!Array.isArray(r.data) || r.data.length === 0) {
            return res.status(400).json({ error: 'Password required for creating a new account.' });
          }
          return res.status(200).json({ data: r.data.map(normalizeUser) });
        }

        cleanRec.password = hashPassword(cleanRec.password.trim());
        const r = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_users?on_conflict=id`, {
          method: 'POST',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
          body: JSON.stringify(cleanRec),
          signal: controller.signal
        });
        return res.status(200).json({ data: Array.isArray(r.data) ? r.data.map(normalizeUser) : [] });
      }

      const r = await sbFetch(`${SUPABASE_URL}/rest/v1/${table}?on_conflict=id`, {
        method: 'POST',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
        body: JSON.stringify(record),
        signal: controller.signal
      });
      return res.status(200).json({ data: r.data, count: parseContentRangeTotal(r.rangeHeader) });
    }

    if (action === 'delete') {
      if (!isAdmin) return res.status(403).json({ error: 'Only Admin can delete records.' });
      if (table === 'camp_settings') return res.status(403).json({ error: 'Cannot delete settings' });
      if (!id || String(id).trim() === '') return res.status(400).json({ error: 'Missing id for delete' });

      await sbFetch(`${SUPABASE_URL}/rest/v1/${table}?id=eq.${encodeURIComponent(String(id).trim())}`, {
        method: 'DELETE',
        headers: makeHeaders(SUPABASE_KEY),
        signal: controller.signal
      });
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: 'Invalid action' });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      return res.status(504).json({ error: 'Database request timed out' });
    }
    return res.status(err.status || 500).json({ error: err.message || 'Proxy connection failed' });
  } finally {
    clearTimeout(timeout);
  }
};
