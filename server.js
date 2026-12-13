'use strict';

const http = require('node:http');
const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');

const scrypt = promisify(crypto.scrypt);
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const STORE_PATH = path.join(DATA_DIR, 'store.json');
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || (process.env.NODE_ENV === 'production' ? '0.0.0.0' : '127.0.0.1');
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_COOKIE = 'amir_clinic_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PASSWORD_OPTIONS = { N: 16384, r: 8, p: 1, maxmem: 32 * 1024 * 1024 };
const sessions = new Map();
const authAttempts = new Map();
let store = { users: [], appointments: [] };
let writeQueue = Promise.resolve();
let dummyPasswordRecord;

function sendJson(res, status, value, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(value));
}

function sendError(res, status, message, extraHeaders) {
  sendJson(res, status, { error: message }, extraHeaders);
}

function setSecurityHeaders(res, nonce) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', `default-src 'self'; img-src 'self' data:; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; frame-src https://www.youtube.com https://www.youtube-nocookie.com; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'`);
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function emailIsValid(email) {
  return typeof email === 'string' && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function makePasswordRecord(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = await scrypt(password, salt, 64, PASSWORD_OPTIONS);
  return { salt, hash: key.toString('hex') };
}

async function passwordMatches(password, record) {
  const candidate = await scrypt(password, record.salt, 64, PASSWORD_OPTIONS);
  const expected = Buffer.from(record.hash, 'hex');
  return expected.length === candidate.length && crypto.timingSafeEqual(candidate, expected);
}

async function persistStore() {
  const snapshot = JSON.stringify(store, null, 2);
  writeQueue = writeQueue.catch(() => {}).then(async () => {
    await fs.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
    const temporaryPath = `${STORE_PATH}.tmp`;
    await fs.writeFile(temporaryPath, snapshot, { mode: 0o600 });
    await fs.rename(temporaryPath, STORE_PATH);
    await fs.chmod(STORE_PATH, 0o600).catch(() => {});
  });
  return writeQueue;
}

async function loadStore() {
  await fs.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
  try {
    const saved = JSON.parse(await fs.readFile(STORE_PATH, 'utf8'));
    if (!saved || !Array.isArray(saved.users) || !Array.isArray(saved.appointments)) {
      throw new Error('The data file does not have the expected format.');
    }
    store = saved;
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    await persistStore();
  }
}

async function provisionAdmin() {
  if (!ADMIN_EMAIL && !ADMIN_PASSWORD) return;
  if (!emailIsValid(ADMIN_EMAIL) || ADMIN_PASSWORD.length < 12 || ADMIN_PASSWORD.length > 128) {
    throw new Error('ADMIN_EMAIL and an ADMIN_PASSWORD of 12–128 characters are required for staff access.');
  }
  const existing = store.users.find((user) => user.email === ADMIN_EMAIL);
  if (existing) {
    if (existing.role !== 'admin') {
      throw new Error('ADMIN_EMAIL already belongs to a customer account. Choose another staff email.');
    }
    if (!existing.username) existing.username = `clinic-admin-${crypto.randomBytes(3).toString('hex')}`;
    existing.password = await makePasswordRecord(ADMIN_PASSWORD);
    await persistStore();
    return;
  }
  store.users.push({
    id: crypto.randomUUID(),
    name: 'Clinic admin',
    username: `clinic-admin-${crypto.randomBytes(3).toString('hex')}`,
    email: ADMIN_EMAIL,
    role: 'admin',
    password: await makePasswordRecord(ADMIN_PASSWORD),
    createdAt: new Date().toISOString(),
  });
  await persistStore();
}

function publicUser(user) {
  return { id: user.id, name: user.name, username: user.username || '', email: user.email, role: user.role };
}

function cookieValue(req, name) {
  const cookies = (req.headers.cookie || '').split(';');
  for (const part of cookies) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) return part.slice(separator + 1).trim();
  }
  return '';
}

function sessionFor(req) {
  const token = cookieValue(req, SESSION_COOKIE);
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(token)) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const session = sessions.get(tokenHash);
  if (!session || session.expiresAt <= Date.now()) {
    sessions.delete(tokenHash);
    return null;
  }
  const user = store.users.find((entry) => entry.id === session.userId);
  return user ? { user, tokenHash } : null;
}

function sessionCookie(token, maxAgeSeconds) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}${secure}`;
}

function createSession(res, user) {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  sessions.set(tokenHash, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
  res.setHeader('Set-Cookie', sessionCookie(token, Math.floor(SESSION_TTL_MS / 1000)));
}

function clearSession(res) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);
}

function requireSameOrigin(req, res) {
  const origin = req.headers.origin;
  if (!origin) {
    sendError(res, 403, 'Could not verify the request source. Please use the website directly.');
    return false;
  }
  try {
    if (new URL(origin).host !== req.headers.host) throw new Error('origin mismatch');
  } catch {
    sendError(res, 403, 'This request source is not allowed.');
    return false;
  }
  return true;
}

function authRateLimit(req, res) {
  const address = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  let record = authAttempts.get(address);
  if (!record || now - record.startedAt >= windowMs) {
    record = { startedAt: now, count: 0 };
    authAttempts.set(address, record);
  }
  record.count += 1;
  if (record.count <= 12) return true;
  const retryAfter = Math.max(1, Math.ceil((windowMs - (now - record.startedAt)) / 1000));
  sendError(res, 429, 'Too many attempts. Wait a little and try again.', { 'Retry-After': String(retryAfter) });
  return false;
}

async function readJson(req) {
  if (!String(req.headers['content-type'] || '').toLowerCase().includes('application/json')) {
    const error = new Error('Unsupported request format.');
    error.status = 415;
    throw error;
  }
  const size = Number(req.headers['content-length'] || 0);
  if (size > 16 * 1024) {
    const error = new Error('The submitted data is too large.');
    error.status = 413;
    throw error;
  }
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > 16 * 1024) {
      const error = new Error('The submitted data is too large.');
      error.status = 413;
      throw error;
    }
  }
  try {
    return JSON.parse(body || '{}');
  } catch {
    const error = new Error('Could not read the submitted data.');
    error.status = 400;
    throw error;
  }
}

function todayInCairo() {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Cairo', year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function validCalendarDate(value) {
  const [year, month, day] = value.split('-').map(Number);
  const parsed = new Date(Date.UTC(year, month - 1, day));
  return parsed.getUTCFullYear() === year && parsed.getUTCMonth() === month - 1 && parsed.getUTCDate() === day;
}

function validateAppointment(body, user) {
  const phone = typeof body.phone === 'string' ? body.phone.trim() : '';
  const phoneDigits = phone.replace(/\D/g, '');
  const petType = body.animal;
  const ageRange = body.age;
  const date = body.date;
  const notes = typeof body.commens === 'string' ? body.commens.trim() : '';
  const petTypes = ['birds', 'two leg animal', 'four leg animal'];
  const ageRanges = ['0-1', '1-3', '3-5', '5-10', '10+'];

  if (phone && (phone.length > 24 || phoneDigits.length < 7 || phoneDigits.length > 15)) {
    return { error: 'Enter a valid phone number so the clinic can contact you.' };
  }
  if (!petTypes.includes(petType)) return { error: 'Choose an animal type.' };
  if (!ageRanges.includes(ageRange)) return { error: 'Choose an age range.' };
  const today = todayInCairo();
  const lastBookableDate = `${Number(today.slice(0, 4)) + 2}${today.slice(4)}`;
  if (typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date)
      || !validCalendarDate(date) || date < today || date > lastBookableDate) {
    return { error: 'Choose a valid date from today through the next two years.' };
  }
  if (notes.length > 1000) return { error: 'Keep comments under 1,000 characters.' };

  return {
    appointment: {
      id: crypto.randomUUID(),
      userId: user.id,
      customerName: user.name,
      customerEmail: user.email,
      username: user.username || user.email,
      phone,
      petType,
      ageRange,
      date,
      notes,
      status: 'new',
      createdAt: new Date().toISOString(),
    },
  };
}

async function serveFile(res, filename, contentType) {
  try {
    const content = await fs.readFile(path.join(PUBLIC, filename));
    const responseType = contentType.startsWith('text/') || contentType.includes('javascript')
      ? `${contentType}; charset=utf-8` : contentType;
    res.writeHead(200, { 'Content-Type': responseType, 'Cache-Control': 'no-cache' });
    res.end(content);
  } catch {
    sendError(res, 404, 'File not found.');
  }
}

async function serveApp(res, nonce) {
  try {
    const html = await fs.readFile(path.join(PUBLIC, 'index.html'), 'utf8');
    const page = html.replaceAll('__CSP_NONCE__', nonce);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(page);
  } catch {
    sendError(res, 404, 'Website file not found.');
  }
}

async function handle(req, res) {
  const nonce = crypto.randomBytes(18).toString('base64');
  setSecurityHeaders(res, nonce);
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  if (req.method === 'GET' && pathname === '/login') {
    if (sessionFor(req)) {
      res.writeHead(302, { Location: '/', 'Cache-Control': 'no-store' });
      return res.end();
    }
    return serveApp(res, nonce);
  }
  if (req.method === 'GET' && pathname === '/') {
    if (!sessionFor(req)) {
      res.writeHead(302, { Location: '/login', 'Cache-Control': 'no-store' });
      return res.end();
    }
    return serveApp(res, nonce);
  }
  if (req.method === 'GET' && pathname === '/logout') {
    const current = sessionFor(req);
    if (current) sessions.delete(current.tokenHash);
    clearSession(res);
    res.writeHead(302, { Location: '/login', 'Cache-Control': 'no-store' });
    return res.end();
  }
  if (req.method === 'GET' && pathname === '/amg/amir.jpg') return serveFile(res, 'amg/amir.jpg', 'image/jpeg');
  if (req.method === 'GET' && pathname === '/amg/amg.pcc') return serveFile(res, 'amg/amg.pcc', 'image/png');

  if (req.method === 'GET' && pathname === '/api/me') {
    const current = sessionFor(req);
    if (!current) return sendError(res, 401, 'Sign in to continue.');
    return sendJson(res, 200, { user: publicUser(current.user) });
  }

  if (req.method === 'POST' && (pathname === '/api/register' || pathname === '/api/login')) {
    if (!requireSameOrigin(req, res) || !authRateLimit(req, res)) return;
    let body;
    try {
      body = await readJson(req);
    } catch (error) {
      return sendError(res, error.status || 400, error.message);
    }
    const identifier = typeof body.identifier === 'string' ? body.identifier.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!identifier || identifier.length > 254 || password.length > 128) return sendError(res, 400, 'Enter your username or email and password.');

    if (pathname === '/api/register') {
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
      const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
      if (name.length < 2 || name.length > 80) return sendError(res, 400, 'Enter a name between 2 and 80 characters.');
      if (!/^[a-z0-9._-]{3,30}$/.test(username)) return sendError(res, 400, 'Choose a username using 3–30 letters, numbers, dots, underscores or hyphens.');
      if (!emailIsValid(email)) return sendError(res, 400, 'Enter a valid email address.');
      if (password.length < 12) return sendError(res, 400, 'Use a password with at least 12 characters.');
      if (email === ADMIN_EMAIL) return sendError(res, 409, 'This email is reserved for the clinic admin account.');
      if (store.users.some((user) => user.email === email || (user.username || '') === username
          || user.email === username || (user.username || '') === email)) {
        return sendError(res, 409, 'That username or email is already in use.');
      }
      const user = {
        id: crypto.randomUUID(), name, username, email, role: 'customer',
        password: await makePasswordRecord(password), createdAt: new Date().toISOString(),
      };
      store.users.push(user);
      await persistStore();
      createSession(res, user);
      return sendJson(res, 201, { user: publicUser(user) });
    }

    const user = store.users.find((entry) => entry.email === identifier || entry.username === identifier);
    const match = await passwordMatches(password, user ? user.password : dummyPasswordRecord);
    if (!user || !match) return sendError(res, 401, 'The username/email or password is incorrect.');
    createSession(res, user);
    return sendJson(res, 200, { user: publicUser(user) });
  }

  if (req.method === 'POST' && pathname === '/api/logout') {
    if (!requireSameOrigin(req, res)) return;
    const current = sessionFor(req);
    if (current) sessions.delete(current.tokenHash);
    clearSession(res);
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'GET' && pathname === '/api/appointments') {
    const current = sessionFor(req);
    if (!current) return sendError(res, 401, 'Sign in to continue.');
    const appointments = store.appointments
      .filter((entry) => current.user.role === 'admin' || entry.userId === current.user.id)
      .sort((a, b) => b.date.localeCompare(a.date));
    return sendJson(res, 200, { appointments });
  }

  if (req.method === 'POST' && pathname === '/api/appointments') {
    if (!requireSameOrigin(req, res)) return;
    const current = sessionFor(req);
    if (!current) return sendError(res, 401, 'Your session has ended. Please sign in again.');
    let body;
    try {
      body = await readJson(req);
    } catch (error) {
      return sendError(res, error.status || 400, error.message);
    }
    const result = validateAppointment(body, current.user);
    if (result.error) return sendError(res, 400, result.error);
    const requested = result.appointment;
    store.appointments.push(requested);
    await persistStore();
    return sendJson(res, 201, { appointment: requested });
  }

  const statusMatch = req.method === 'PATCH' && pathname.match(/^\/api\/appointments\/([0-9a-f-]{36})$/);
  if (statusMatch) {
    if (!requireSameOrigin(req, res)) return;
    const current = sessionFor(req);
    if (!current) return sendError(res, 401, 'Sign in to continue.');
    if (current.user.role !== 'admin') return sendError(res, 403, 'This action is for the clinic admin.');
    let body;
    try {
      body = await readJson(req);
    } catch (error) {
      return sendError(res, error.status || 400, error.message);
    }
    if (!['new', 'confirmed', 'completed', 'cancelled'].includes(body.status)) {
      return sendError(res, 400, 'Invalid appointment status.');
    }
    const appointment = store.appointments.find((entry) => entry.id === statusMatch[1]);
    if (!appointment) return sendError(res, 404, 'Appointment not found.');
    appointment.status = body.status;
    await persistStore();
    return sendJson(res, 200, { appointment });
  }

  if (pathname.startsWith('/api/')) return sendError(res, 404, 'Request not found.');
  return sendError(res, 404, 'Page not found.');
}

async function main() {
  await loadStore();
  await provisionAdmin();
  dummyPasswordRecord = await makePasswordRecord(crypto.randomBytes(24).toString('base64url'));
  const server = http.createServer((req, res) => {
    handle(req, res).catch((error) => {
      console.error('Request error:', error);
      if (!res.headersSent) sendError(res, 500, 'An unexpected error occurred. Please try again.');
      else res.destroy();
    });
  });
  server.listen(PORT, HOST, () => {
    console.log(`THIS IS AMIR'S WEBSITE is available on port ${PORT}.`);
    if (!ADMIN_EMAIL) console.log('Staff dashboard is disabled until ADMIN_EMAIL and ADMIN_PASSWORD are configured.');
  });
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
