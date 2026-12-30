// api/db.js — JibanSathi Care Drive v7.1 Production Proxy (Read-Only Tip Display Ready)
const crypto = require('crypto');

const ALLOWED_TABLES = new Set([
  'camp_users',
  'camp_settings',
  'camps',
  'camp_assignments',
  'camp_patients',
  'camp_callbacks',
  'camp_blood_requests',
  'camp_medicines',
  'camp_partners',
  'camp_lab_tests',
  'camp_tips'
]);

const STAFF_ROLES = new Set(['admin', 'registrar', 'vitals', 'lab', 'doctor']);
const ASSIGNABLE_ROLES = new Set(['registrar', 'vitals', 'lab', 'doctor']);
const CAMP_STATUSES = new Set(['upcoming', 'live', 'completed']);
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

function sanitizeCampCode(val) {
  return String(val || '').trim().toUpperCase().replace(/[^A-Z0-9\-_]/g, '').slice(0, 12);
}

function sanitizeCampId(val) {
  return String(val || '').trim().replace(/[^a-zA-Z0-9\-_]/g, '').slice(0, 64);
}

function cleanOptionalDate(val) {
  const s = String(val ?? '').trim();
  return /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : null;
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

async function fetchPublicPartnersByIds(SUPABASE_URL, SUPABASE_KEY, partnerIds, signal) {
  const idSet = new Set(Array.isArray(partnerIds) ? partnerIds : []);
  if (idSet.size === 0) return [];
  try {
    const partRes = await sbFetch(
      `${SUPABASE_URL}/rest/v1/camp_partners?select=id,org_name,partner_type,address,support_note,logo_png,show_in_print&status=eq.approved`,
      { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal }
    );
    return Array.isArray(partRes.data) ? partRes.data.filter(pt => pt && idSet.has(pt.id)) : [];
  } catch {
    return [];
  }
}

async function fetchAllCampsSafe(SUPABASE_URL, SUPABASE_KEY, signal) {
  try {
    const r = await sbFetch(
      `${SUPABASE_URL}/rest/v1/camps?select=*&order=camp_date.desc,created_at.desc`,
      { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal }
    );
    return Array.isArray(r.data) ? r.data : [];
  } catch {
    return [];
  }
}

async function fetchUserAssignedCamps(SUPABASE_URL, SUPABASE_KEY, userId, role, signal) {
  const allCamps = await fetchAllCampsSafe(SUPABASE_URL, SUPABASE_KEY, signal);
  if (role === 'admin') {
    return { camps: allCamps, assignedCamps: [] };
  }
  try {
    const asgnRes = await sbFetch(
      `${SUPABASE_URL}/rest/v1/camp_assignments?select=*&user_id=eq.${encodeURIComponent(userId)}&is_active=eq.true`,
      { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal }
    );
    const asgnRows = Array.isArray(asgnRes.data) ? asgnRes.data : [];
    const campMap = new Map(allCamps.map(c => [c.id, c]));
    const assignedCamps = asgnRows
      .map(a => {
        const camp = campMap.get(a.camp_id);
        if (!camp) return null;
        return {
          assignment_id: a.id,
          camp_id: a.camp_id,
          role: String(a.role || role).trim().toLowerCase(),
          counter_label: a.counter_label || '',
          camp
        };
      })
      .filter(Boolean);
    return { camps: assignedCamps.map(x => x.camp), assignedCamps };
  } catch {
    return { camps: [], assignedCamps: [] };
  }
}

async function isUserAssignedToCamp(SUPABASE_URL, SUPABASE_KEY, userId, campId, signal) {
  if (!userId || !campId) return false;
  try {
    const r = await sbFetch(
      `${SUPABASE_URL}/rest/v1/camp_assignments?select=id&user_id=eq.${encodeURIComponent(userId)}&camp_id=eq.${encodeURIComponent(campId)}&is_active=eq.true&limit=1`,
      { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal }
    );
    return Array.isArray(r.data) && r.data.length > 0;
  } catch {
    return false;
  }
}

function extractEqFilterValue(expr) {
  const s = String(expr || '').trim();
  return s.startsWith('eq.') ? sanitizeCampId(s.slice(3)) : '';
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
      const [setRes, medCountRes, reqCountRes, allCamps] = await Promise.all([
        sbFetch(`${SUPABASE_URL}/rest/v1/camp_settings?select=*&id=eq.primary`, {
          method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal
        }),
        sbFetch(`${SUPABASE_URL}/rest/v1/camp_medicines?select=id&limit=1`, {
          method: 'GET', headers: makeHeaders(SUPABASE_KEY, { Prefer: 'count=exact' }), signal: controller.signal
        }),
        sbFetch(`${SUPABASE_URL}/rest/v1/camp_blood_requests?select=id&limit=1`, {
          method: 'GET', headers: makeHeaders(SUPABASE_KEY, { Prefer: 'count=exact' }), signal: controller.signal
        }),
        fetchAllCampsSafe(SUPABASE_URL, SUPABASE_KEY, controller.signal)
      ]);

      const aggCols = 'age,gender,blood_group,blood_status,donor_consent,last_donation_date,village,vitals,prescription,camp_id';
      const firstPt = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_patients?select=${aggCols}&limit=1000&offset=0`, {
        method: 'GET', headers: makeHeaders(SUPABASE_KEY, { Prefer: 'count=exact' }), signal: controller.signal
      });
      const totalPatients = parseContentRangeTotal(firstPt.rangeHeader) || 0;
      const ptRows = Array.isArray(firstPt.data) ? [...firstPt.data] : [];
      if (ptRows.length > 0 && totalPatients > ptRows.length) {
        const step = ptRows.length;
        const maxAgg = Math.min(totalPatients, 15000);
        for (let off = step; off < maxAgg; off += step) {
          const next = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_patients?select=${aggCols}&limit=${step}&offset=${off}`, {
            method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal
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
        if (p.prescription && Array.isArray(p.prescription.medicines) && p.prescription.medicines.length > 0) rxCount++;
        if (isEligibleDonorServer(p)) {
          donorCount++;
          if (p.blood_status === 'Lab-Verified') verifiedDonors++;
          if (bloodCounts[p.blood_group] !== undefined) bloodCounts[p.blood_group]++;
          if (p.village && String(p.village).trim()) donorVillagesSet.add(String(p.village).trim());
        }
      });

      const baseSettings = Array.isArray(setRes.data) && setRes.data[0] ? setRes.data[0] : {};
      const activeCamp =
        allCamps.find(c => String(c.status).toLowerCase() === 'live') ||
        allCamps.find(c => String(c.status).toLowerCase() === 'upcoming') ||
        allCamps[0] ||
        null;

      const mergedSettings = activeCamp
        ? {
            ...baseSettings,
            camp_title: activeCamp.title || baseSettings.camp_title,
            org_names: activeCamp.org_names || baseSettings.org_names,
            venue: activeCamp.venue || baseSettings.venue,
            camp_date: activeCamp.camp_date || baseSettings.camp_date,
            next_followup_date: activeCamp.next_followup_date || baseSettings.next_followup_date,
            coordinator_phone: activeCamp.coordinator_phone || baseSettings.coordinator_phone,
            enable_c3: activeCamp.enable_c3 !== false,
            enable_c4: activeCamp.enable_c4 === true,
            active_partner_ids: Array.isArray(activeCamp.active_partner_ids) ? activeCamp.active_partner_ids : [],
            camp_stamp: activeCamp.camp_stamp || baseSettings.camp_stamp || ''
          }
        : baseSettings;

      const titleSponsorId = String(activeCamp?.title_sponsor_id || '').trim();
      const allActivePartnerIds = [...new Set([
        ...(Array.isArray(mergedSettings.active_partner_ids) ? mergedSettings.active_partner_ids : []),
        ...(titleSponsorId ? [titleSponsorId] : [])
      ])];

      const [activePartners, pubDocRes, activeAsgnRes] = await Promise.all([
        fetchPublicPartnersByIds(SUPABASE_URL, SUPABASE_KEY, allActivePartnerIds, controller.signal),
        sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_users?select=id,full_name,qualification,specialization&role=eq.doctor&status=eq.approved`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        ).catch(() => ({ data: [] })),
        activeCamp
          ? sbFetch(
              `${SUPABASE_URL}/rest/v1/camp_assignments?select=user_id,role,counter_label&camp_id=eq.${encodeURIComponent(activeCamp.id)}&is_active=eq.true`,
              { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
            ).catch(() => ({ data: [] }))
          : Promise.resolve({ data: [] })
      ]);

      const titleSponsor = titleSponsorId
        ? (activePartners.find(pt => pt.id === titleSponsorId) || null)
        : null;

      const activeCampPts = activeCamp ? ptRows.filter(p => p.camp_id === activeCamp.id) : ptRows;
      const vitalsWaiting = activeCampPts.filter(p => !(p.vitals && (p.vitals.bp_sys || p.vitals.sugar || p.vitals.weight))).length;
      const labWaiting = activeCampPts.filter(p => p.blood_status === 'Pending' || p.blood_group === 'Unknown').length;
      const rxWaiting = activeCampPts.filter(p => (p.vitals && (p.vitals.bp_sys || p.vitals.sugar || p.vitals.weight)) && !(p.prescription?.medicines?.length)).length;
      const assignedDocIds = new Set((Array.isArray(activeAsgnRes.data) ? activeAsgnRes.data : []).filter(a => a.role === 'doctor').map(a => a.user_id));

      const publicDoctors = (Array.isArray(pubDocRes.data) ? pubDocRes.data : []).map(d => ({
        id: d.id,
        full_name: d.full_name,
        qualification: d.qualification || 'Medical Officer',
        specialization: d.specialization || 'General Physician',
        in_active_camp: assignedDocIds.has(d.id)
      }));

      const campCounts = {};
      ptRows.forEach(p => {
        const cid = p.camp_id || 'camp_01';
        campCounts[cid] = (campCounts[cid] || 0) + 1;
      });
      const publicCamps = allCamps.slice(0, 8).map(c => ({
        id: c.id,
        camp_code: c.camp_code,
        title: c.title,
        venue: c.venue,
        camp_date: c.camp_date,
        next_followup_date: c.next_followup_date,
        status: c.status,
        title_sponsor_id: c.title_sponsor_id || '',
        screened_count: campCounts[c.id] || 0
      }));

      return res.status(200).json({
        settings: mergedSettings,
        activeCamp,
        publicCamps,
        publicDoctors,
        titleSponsor,
        activePartners,
        crowdStats: {
          vitalsWaiting,
          labWaiting,
          rxWaiting,
          activeDoctors: assignedDocIds.size || publicDoctors.length,
          todayTotal: activeCampPts.length
        },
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
          requestCount: parseContentRangeTotal(reqCountRes.rangeHeader) || 0,
          campsCount: allCamps.length || 1
        }
      });
    }

    /* --------------- 1B. READ-ONLY PHONE TIP DISPLAY (PUBLIC · ZERO PII) ---- */
    if (action === 'tip_screen_read') {
      const campId = sanitizeCampId(payload.camp_id) || 'camp_01';

      const [scrRes, setRes] = await Promise.all([
        sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_tip_screen?select=camp_id,status,patient_label,amount,pay_mode,updated_at&camp_id=eq.${encodeURIComponent(campId)}&limit=1`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        ).catch(() => ({ data: [] })),
        sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_settings?select=camp_title,org_names,upi_id,upi_payee_name&id=eq.primary&limit=1`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        ).catch(() => ({ data: [] }))
      ]);

      const screen = (Array.isArray(scrRes.data) && scrRes.data[0]) || {
        camp_id: campId,
        status: 'idle',
        patient_label: '',
        amount: 0,
        pay_mode: 'UPI',
        updated_at: null
      };
      const config = (Array.isArray(setRes.data) && setRes.data[0]) || {};
      return res.status(200).json({ screen, config });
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
        method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal
      });
      const rows = Array.isArray(r.data) ? r.data : [];
      const patient = rows.find(p =>
        String(p.patient_id || '').trim().toUpperCase() === cleanPid &&
        String(p.mobile || '').replace(/\D/g, '') === cleanMob
      ) || null;

      let campRow = null;
      let campPartners = [];
      if (patient && patient.camp_id) {
        try {
          const cr = await sbFetch(
            `${SUPABASE_URL}/rest/v1/camps?select=*&id=eq.${encodeURIComponent(sanitizeCampId(patient.camp_id))}&limit=1`,
            { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
          );
          campRow = Array.isArray(cr.data) && cr.data[0] ? cr.data[0] : null;
          if (campRow) {
            const lookupIds = [...new Set([
              ...(Array.isArray(campRow.active_partner_ids) ? campRow.active_partner_ids : []),
              ...(campRow.title_sponsor_id ? [campRow.title_sponsor_id] : [])
            ])];
            campPartners = await fetchPublicPartnersByIds(
              SUPABASE_URL, SUPABASE_KEY, lookupIds, controller.signal
            );
          }
        } catch {
          campRow = null;
        }
      }

      let familyMembers = [];
      let longitudinalRecords = [];
      if (patient) {
        try {
          const famRes = await sbFetch(
            `${SUPABASE_URL}/rest/v1/camp_patients?select=id,patient_id,name,age,gender,blood_group,blood_status,visit_count,camp_id,triage_level,vitals,prescription,visit_history,symptoms,medical_history,allergies,created_at,updated_at&mobile=eq.${encodeURIComponent(cleanMob)}&order=updated_at.desc&limit=30`,
            { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
          );
          const famRows = Array.isArray(famRes.data) ? famRes.data : [];
          const seenPid = new Set();
          familyMembers = famRows
            .filter(fr => {
              const key = String(fr.patient_id || '').toUpperCase();
              if (!key || seenPid.has(key)) return false;
              seenPid.add(key);
              return true;
            })
            .map(fr => ({
              id: fr.id,
              patient_id: fr.patient_id,
              name: fr.name,
              age: fr.age,
              gender: fr.gender,
              blood_group: fr.blood_group,
              visit_count: fr.visit_count || 1,
              camp_id: fr.camp_id || 'camp_01'
            }));

          const normName = String(patient.name || '').trim().toLowerCase().replace(/\s+/g, ' ');
          longitudinalRecords = famRows.filter(fr =>
            fr.id === patient.id ||
            String(fr.name || '').trim().toLowerCase().replace(/\s+/g, ' ') === normName
          );
        } catch {
          familyMembers = [];
          longitudinalRecords = [];
        }
      }

      return res.status(200).json({
        data: patient,
        camp: campRow,
        campPartners,
        familyMembers,
        longitudinalRecords
      });
    }

    /* -------------------- 3. PUBLIC FORMS (LOCKED STATUS) ------------------- */
    if (action === 'public_callback') {
      const rec = record || {};
      const clean = {
        id: String(rec.id || uid('cb')).slice(0, 64),
        camp_id: sanitizeCampId(rec.camp_id || 'camp_01') || 'camp_01',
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
        status: 'pending',
        show_in_print: false,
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
        role: 'doctor',
        status: 'pending',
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

      const r = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_users?select=*&login_id=ilike.*${encodeURIComponent(loginId)}*&limit=20`,
        { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
      );
      const rows = Array.isArray(r.data) ? r.data : [];
      const matchedById = rows.filter(u => String(u.login_id || '').trim().toUpperCase() === loginId);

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

      const { camps, assignedCamps } = await fetchUserAssignedCamps(
        SUPABASE_URL, SUPABASE_KEY, safeUser.id, safeUser.role, controller.signal
      );
      const token = signToken(safeUser, SESSION_SECRET);
      return res.status(200).json({ token, user: safeUser, camps, assignedCamps });
    }

    /* -------------------- 6. AUTHENTICATED GATE BELOW ----------------------- */
    const session = verifyToken(req, SESSION_SECRET);
    if (!session) {
      return res.status(401).json({ error: 'Session expired or unauthorized. Please log in again.', auth_expired: true });
    }

    const isAdmin = session.role === 'admin';
    const isDoctor = session.role === 'doctor';

    if (action === 'verify_session') {
      const r = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_users?select=*&id=eq.${encodeURIComponent(session.uid)}&limit=1`,
        { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
      );
      const row = Array.isArray(r.data) && r.data[0] ? normalizeUser(r.data[0]) : null;
      if (!row || row.status !== 'approved' || !STAFF_ROLES.has(row.role)) {
        return res.status(401).json({ error: 'Account is no longer active.', auth_expired: true });
      }
      const { camps, assignedCamps } = await fetchUserAssignedCamps(
        SUPABASE_URL, SUPABASE_KEY, row.id, row.role, controller.signal
      );
      const refreshedToken = signToken(row, SESSION_SECRET);
      return res.status(200).json({ user: row, token: refreshedToken, camps, assignedCamps });
    }

    if (action === 'get_camp_doctors') {
      const campId = sanitizeCampId(payload.camp_id);
      if (!campId) return res.status(400).json({ error: 'camp_id required' });
      if (!isAdmin) {
        const ok = await isUserAssignedToCamp(SUPABASE_URL, SUPABASE_KEY, session.uid, campId, controller.signal);
        if (!ok) return res.status(403).json({ error: 'Not assigned to this camp.' });
      }
      const [asgnRes, docRes] = await Promise.all([
        sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_assignments?select=user_id,counter_label,role,is_active&camp_id=eq.${encodeURIComponent(campId)}&role=eq.doctor&is_active=eq.true`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        ),
        sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_users?select=id,full_name,qualification,specialization,nmc_reg,role,status&role=eq.doctor&status=eq.approved`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        )
      ]);
      const docMap = new Map((Array.isArray(docRes.data) ? docRes.data : []).map(d => [d.id, d]));
      const doctors = (Array.isArray(asgnRes.data) ? asgnRes.data : [])
        .map(a => {
          const d = docMap.get(a.user_id);
          if (!d) return null;
          return {
            id: d.id,
            full_name: d.full_name,
            qualification: d.qualification || '',
            specialization: d.specialization || '',
            nmc_reg: d.nmc_reg || '',
            counter_label: a.counter_label || ''
          };
        })
        .filter(Boolean)
        .sort((a, b) => (a.counter_label || a.full_name).localeCompare(b.counter_label || b.full_name));

      return res.status(200).json({ doctors });
    }

    if (action === 'get_patient_longitudinal') {
      if (!['doctor', 'admin', 'vitals', 'registrar'].includes(session.role)) {
        return res.status(403).json({ error: 'Authorized staff only.' });
      }
      const cleanMob = String(payload.mobile || '').replace(/\D/g, '');
      const normName = String(payload.name || '').trim().toLowerCase().replace(/\s+/g, ' ');
      if (cleanMob.length !== 10 || !normName) {
        return res.status(400).json({ error: 'Valid mobile and patient name required.' });
      }
      const [recRes, campsList] = await Promise.all([
        sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_patients?select=*&mobile=eq.${encodeURIComponent(cleanMob)}&order=updated_at.desc&limit=30`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        ),
        fetchAllCampsSafe(SUPABASE_URL, SUPABASE_KEY, controller.signal)
      ]);
      const rows = (Array.isArray(recRes.data) ? recRes.data : []).filter(r =>
        String(r.name || '').trim().toLowerCase().replace(/\s+/g, ' ') === normName
      );
      return res.status(200).json({ records: rows, camps: campsList });
    }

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

    /* ----- 6B. REGISTRAR / ADMIN: READ-ONLY PHONE TIP DISPLAY CONTROL ------- */
    if (action === 'tip_screen_control') {
      if (!['admin', 'registrar'].includes(session.role)) {
        return res.status(403).json({ error: 'Only Registrar or Admin can control the Tip Display.' });
      }

      const campId = sanitizeCampId(payload.camp_id) || 'camp_01';
      const rawMode = String(payload.mode || 'idle');

      // Lightweight total sync without changing phone display
      if (rawMode === 'sync_total') {
        const totRes = await sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_tips?select=amount&camp_id=eq.${encodeURIComponent(campId)}`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        ).catch(() => ({ data: [] }));
        const totalCollected = (Array.isArray(totRes.data) ? totRes.data : [])
          .reduce((sum, r) => sum + (Number(r.amount) || 0), 0);
        return res.status(200).json({ ok: true, totalCollected });
      }

      const allowedModes = ['idle', 'showing', 'thank_you'];
      const mode = allowedModes.includes(rawMode) ? rawMode : 'idle';
      const amt = Math.max(0, Math.min(50000, Number(payload.amount) || 0));
      const payMode = ['UPI', 'Cash'].includes(payload.pay_mode) ? payload.pay_mode : 'UPI';
      const ptLabel = String(payload.patient_label || '').trim().slice(0, 60);
      const nowIso = new Date().toISOString();

      const scrRow = {
        camp_id: campId,
        status: mode,
        patient_label: ptLabel,
        amount: mode === 'thank_you' ? amt : 0,
        pay_mode: payMode,
        updated_at: nowIso
      };

      await sbFetch(`${SUPABASE_URL}/rest/v1/camp_tip_screen?on_conflict=camp_id`, {
        method: 'POST',
        headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
        body: JSON.stringify(scrRow),
        signal: controller.signal
      });

      if (mode === 'thank_you' && amt > 0) {
        const tipRow = {
          id: String(payload.tip_id || uid('tip')).slice(0, 64),
          camp_id: campId,
          patient_id: String(payload.patient_id || '').slice(0, 40),
          patient_name: ptLabel || 'Well-Wisher',
          amount: amt,
          pay_mode: payMode,
          recorded_by: session.login_id || session.uid || 'staff',
          created_at: nowIso
        };

        await sbFetch(`${SUPABASE_URL}/rest/v1/camp_tips?on_conflict=id`, {
          method: 'POST',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
          body: JSON.stringify(tipRow),
          signal: controller.signal
        });
      }

      const totRes = await sbFetch(
        `${SUPABASE_URL}/rest/v1/camp_tips?select=amount&camp_id=eq.${encodeURIComponent(campId)}`,
        { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
      ).catch(() => ({ data: [] }));
      const totalCollected = (Array.isArray(totRes.data) ? totRes.data : [])
        .reduce((sum, r) => sum + (Number(r.amount) || 0), 0);

      return res.status(200).json({ ok: true, screen: scrRow, totalCollected });
    }

    /* ---------------- 7. PROTECTED TABLE CRUD WITH STRICT CAMP ISOLATION ---- */
    if (!ALLOWED_TABLES.has(table)) {
      return res.status(400).json({ error: 'Invalid table' });
    }

    if (action === 'select') {
      if (['camp_users', 'camp_callbacks', 'camp_blood_requests', 'camp_partners', 'camp_tips'].includes(table) && !isAdmin) {
        return res.status(403).json({ error: 'Admin access required' });
      }
      if ((table === 'camp_medicines' || table === 'camp_lab_tests') && !isAdmin && !isDoctor) {
        return res.status(403).json({ error: 'Clinical DB restricted to Doctor/Admin' });
      }

      if (table === 'camps' && !isAdmin) {
        const { camps } = await fetchUserAssignedCamps(SUPABASE_URL, SUPABASE_KEY, session.uid, session.role, controller.signal);
        return res.status(200).json({ data: camps, count: camps.length });
      }

      if (table === 'camp_assignments' && !isAdmin) {
        const r = await sbFetch(
          `${SUPABASE_URL}/rest/v1/camp_assignments?select=*&user_id=eq.${encodeURIComponent(session.uid)}&is_active=eq.true`,
          { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
        );
        const rows = Array.isArray(r.data) ? r.data : [];
        return res.status(200).json({ data: rows, count: rows.length });
      }

      if (table === 'camp_patients' && !isAdmin) {
        const campId = extractEqFilterValue(filters?.camp_id);
        if (!campId) return res.status(403).json({ error: 'camp_id filter required for staff access.' });
        const ok = await isUserAssignedToCamp(SUPABASE_URL, SUPABASE_KEY, session.uid, campId, controller.signal);
        if (!ok) return res.status(403).json({ error: 'You are not assigned to this camp.' });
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
        method: 'GET', headers: reqHeaders, signal: controller.signal
      });

      const outData = table === 'camp_users' && Array.isArray(r.data) ? r.data.map(normalizeUser) : r.data;
      return res.status(200).json({ data: outData, count: parseContentRangeTotal(r.rangeHeader) });
    }

    if (action === 'upsert') {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        return res.status(400).json({ error: 'Single record object required' });
      }
      if (['camp_settings', 'camp_users', 'camp_callbacks', 'camp_blood_requests', 'camp_partners', 'camps', 'camp_assignments', 'camp_tips'].includes(table) && !isAdmin) {
        return res.status(403).json({ error: 'Admin access required' });
      }
      if ((table === 'camp_medicines' || table === 'camp_lab_tests') && !isAdmin && !isDoctor) {
        return res.status(403).json({ error: 'Clinical DB restricted to Doctor/Admin' });
      }

      if (table === 'camps') {
        const cleanCamp = {
          ...record,
          id: sanitizeCampId(record.id || uid('camp')),
          camp_code: sanitizeCampCode(record.camp_code),
          title: String(record.title || '').trim().slice(0, 140),
          org_names: String(record.org_names || 'EaseLifeConnect × Indian Workers').trim().slice(0, 160),
          venue: String(record.venue || '').trim().slice(0, 220),
          camp_date: cleanOptionalDate(record.camp_date) || new Date().toISOString().slice(0, 10),
          next_followup_date: cleanOptionalDate(record.next_followup_date),
          coordinator_phone: String(record.coordinator_phone || '').replace(/\D/g, '').slice(0, 10),
          status: CAMP_STATUSES.has(String(record.status || '').toLowerCase()) ? String(record.status).toLowerCase() : 'upcoming',
          enable_c3: record.enable_c3 !== false,
          enable_c4: record.enable_c4 === true,
          title_sponsor_id: String(record.title_sponsor_id || '').trim().slice(0, 64),
          active_partner_ids: Array.isArray(record.active_partner_ids) ? record.active_partner_ids : [],
          camp_stamp: String(record.camp_stamp || ''),
          updated_at: new Date().toISOString()
        };
        if (!cleanCamp.camp_code || !cleanCamp.title || !cleanCamp.venue) {
          return res.status(400).json({ error: 'Camp Code, Title, and Venue are required.' });
        }
        const r = await sbFetch(`${SUPABASE_URL}/rest/v1/camps?on_conflict=id`, {
          method: 'POST',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
          body: JSON.stringify(cleanCamp),
          signal: controller.signal
        });
        return res.status(200).json({ data: r.data });
      }

      if (table === 'camp_assignments') {
        const campId = sanitizeCampId(record.camp_id);
        const userId = String(record.user_id || '').trim();
        const role = String(record.role || '').trim().toLowerCase();
        if (!campId || !userId || !ASSIGNABLE_ROLES.has(role)) {
          return res.status(400).json({ error: 'Valid camp_id, user_id, and role (registrar/vitals/lab/doctor) required.' });
        }
        const cleanAsgn = {
          id: sanitizeCampId(record.id || `asgn_${campId}_${userId}`),
          camp_id: campId,
          user_id: userId,
          role,
          counter_label: String(record.counter_label || '').trim().slice(0, 60),
          is_active: record.is_active !== false
        };
        const r = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_assignments?on_conflict=camp_id,user_id`, {
          method: 'POST',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
          body: JSON.stringify(cleanAsgn),
          signal: controller.signal
        });
        return res.status(200).json({ data: r.data });
      }

      if (table === 'camp_patients') {
        const cleanPt = { ...record };
        const mergeScope = String(cleanPt._merge_scope || payload.merge_scope || 'auto').toLowerCase();
        delete cleanPt._merge_scope;

        const campId = sanitizeCampId(cleanPt.camp_id);
        if (!campId) return res.status(400).json({ error: 'camp_id is required on patient records.' });
        cleanPt.camp_id = campId;
        if (!cleanPt.assigned_at) cleanPt.assigned_at = null;

        if (!isAdmin) {
          const ok = await isUserAssignedToCamp(SUPABASE_URL, SUPABASE_KEY, session.uid, campId, controller.signal);
          if (!ok) return res.status(403).json({ error: 'You are not assigned to this camp.' });
        }

        let finalPt = cleanPt;
        if (cleanPt.id) {
          try {
            const curRes = await sbFetch(
              `${SUPABASE_URL}/rest/v1/camp_patients?select=*&id=eq.${encodeURIComponent(String(cleanPt.id))}&limit=1`,
              { method: 'GET', headers: makeHeaders(SUPABASE_KEY), signal: controller.signal }
            );
            const srv = Array.isArray(curRes.data) && curRes.data[0] ? curRes.data[0] : null;

            if (srv) {
              const hasRxMeds = (obj) => Boolean(obj && obj.prescription && Array.isArray(obj.prescription.medicines) && obj.prescription.medicines.length > 0);
              const srvVitals = (srv.vitals && typeof srv.vitals === 'object') ? srv.vitals : {};
              const incVitals = (cleanPt.vitals && typeof cleanPt.vitals === 'object') ? cleanPt.vitals : {};
              const mergedVitals = { ...srvVitals };
              Object.entries(incVitals).forEach(([k, val]) => {
                if (val !== undefined && val !== null && val !== '') mergedVitals[k] = val;
              });

              if (mergeScope === 'vitals') {
                finalPt = {
                  ...srv,
                  vitals: mergedVitals,
                  triage_level: cleanPt.triage_level || srv.triage_level,
                  ai_report: (cleanPt.ai_report && Object.keys(cleanPt.ai_report).length) ? cleanPt.ai_report : srv.ai_report,
                  assigned_doctor_id: cleanPt.assigned_doctor_id !== undefined ? cleanPt.assigned_doctor_id : srv.assigned_doctor_id,
                  assigned_doctor_name: cleanPt.assigned_doctor_name !== undefined ? cleanPt.assigned_doctor_name : srv.assigned_doctor_name,
                  assigned_chamber: cleanPt.assigned_chamber !== undefined ? cleanPt.assigned_chamber : srv.assigned_chamber,
                  assigned_at: cleanPt.assigned_at || srv.assigned_at,
                  updated_at: new Date().toISOString()
                };
              } else if (mergeScope === 'lab') {
                finalPt = {
                  ...srv,
                  blood_group: cleanPt.blood_group || srv.blood_group,
                  blood_status: cleanPt.blood_status || srv.blood_status,
                  donor_consent: cleanPt.donor_consent !== undefined ? cleanPt.donor_consent : srv.donor_consent,
                  last_donation_date: cleanPt.last_donation_date !== undefined ? cleanPt.last_donation_date : srv.last_donation_date,
                  updated_at: new Date().toISOString()
                };
              } else if (mergeScope === 'doctor') {
                finalPt = {
                  ...srv,
                  prescription: cleanPt.prescription || srv.prescription,
                  body_map_areas: Array.isArray(cleanPt.body_map_areas) ? cleanPt.body_map_areas : srv.body_map_areas,
                  triage_level: cleanPt.triage_level || srv.triage_level,
                  updated_at: new Date().toISOString()
                };
              } else {
                finalPt = {
                  ...srv,
                  ...cleanPt,
                  vitals: mergedVitals,
                  blood_group: (srv.blood_status === 'Lab-Verified' && cleanPt.blood_status !== 'Lab-Verified')
                    ? srv.blood_group : (cleanPt.blood_group || srv.blood_group),
                  blood_status: (srv.blood_status === 'Lab-Verified' && cleanPt.blood_status !== 'Lab-Verified')
                    ? srv.blood_status : (cleanPt.blood_status || srv.blood_status),
                  prescription: (hasRxMeds(srv) && !hasRxMeds(cleanPt)) ? srv.prescription : (cleanPt.prescription || srv.prescription),
                  visit_history: (Array.isArray(srv.visit_history) && srv.visit_history.length > (Array.isArray(cleanPt.visit_history) ? cleanPt.visit_history.length : 0))
                    ? srv.visit_history : (cleanPt.visit_history || srv.visit_history || []),
                  updated_at: new Date().toISOString()
                };
              }
            }
          } catch {
            finalPt = cleanPt;
          }
        }

        const r = await sbFetch(`${SUPABASE_URL}/rest/v1/camp_patients?on_conflict=id`, {
          method: 'POST',
          headers: makeHeaders(SUPABASE_KEY, { Prefer: 'resolution=merge-duplicates,return=representation' }),
          body: JSON.stringify(finalPt),
          signal: controller.signal
        });
        return res.status(200).json({ data: r.data, count: parseContentRangeTotal(r.rangeHeader) });
      }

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

      // camp_settings (upi_id, upi_payee_name soho sob column direct save hoy) + baki tables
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
    const status = err.status === 401 ? 502 : (err.status || 500);
    const prefix = err.status === 401 ? 'Supabase DB permission/key error: ' : '';
    return res.status(status).json({ error: prefix + (err.message || 'Proxy connection failed') });
  } finally {
    clearTimeout(timeout);
  }
};
