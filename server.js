'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
const MAX_PARTY_SIZE = 4;

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'eoz.db'));

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE COLLATE NOCASE NOT NULL,
    display_name TEXT NOT NULL,
    pass_hash TEXT NOT NULL,
    unlocked_level INTEGER NOT NULL DEFAULT 1,
    kills INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS friends (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_id INTEGER NOT NULL,
    addressee_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at INTEGER NOT NULL,
    UNIQUE(requester_id, addressee_id),
    FOREIGN KEY (requester_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (addressee_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

/* ---------- helpers & auth ---------- */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hex] = String(stored).split(':');
  if (!salt || !hex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)').run(token, userId, Date.now());
  return token;
}

function getUserByToken(token) {
  if (!token) return null;
  const row = db.prepare(`
    SELECT u.id, u.username, u.display_name, u.unlocked_level, u.kills, u.created_at
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token = ?
  `).get(token);
  return row ? serializeUser(row) : null;
}

function serializeUser(row) {
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    unlockedLevel: row.unlocked_level,
    kills: row.kills,
    createdAt: row.created_at
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 64 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Cache-Control': 'no-store'
  });
  res.end(payload);
}

function getBearerToken(req) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ')) return h.slice(7).trim();
  return null;
}

function requireAuth(req, res) {
  const token = getBearerToken(req);
  const user = getUserByToken(token);
  if (!user) {
    sendJson(res, 401, { error: 'Please log in first.' });
    return null;
  }
  return { user, token };
}

/* ---------- live state: sockets, parties, rooms ---------- */
// userId -> Set<wsClient>
const onlineUsers = new Map();
// partyId -> { id, leaderId, level, members: [userId...], invites: Set<userId>, chat: [], room: null }
const parties = new Map();
// userId -> partyId
const userParty = new Map();
// pending invites tracked on target: targetUserId -> [{ partyId, fromId, fromName, fromDisplay, membersCount, ts }]
const pendingInvites = new Map();
// roomId -> { id, partyId, level, hostId, members: Set<userId>, states: Map<userId, state>, startedAt }
const rooms = new Map();
let nextPartyId = 1;

function isOnline(userId) {
  const set = onlineUsers.get(userId);
  return !!(set && set.size > 0);
}

function sendWs(ws, obj) {
  if (!ws || ws.closed) return;
  const data = Buffer.from(JSON.stringify(obj), 'utf8');
  writeWsFrame(ws, 0x1, data);
}

function pushToUser(userId, obj) {
  const set = onlineUsers.get(userId);
  if (!set) return;
  for (const ws of set) sendWs(ws, obj);
}

function pushToParty(party, obj, excludeUserId = null) {
  if (!party) return;
  for (const uid of party.members) {
    if (uid === excludeUserId) continue;
    pushToUser(uid, obj);
  }
}

function getPartySnapshot(party) {
  if (!party) return null;
  const stmt = db.prepare('SELECT id, username, display_name, unlocked_level, kills FROM users WHERE id = ?');
  const members = party.members.map((uid) => {
    const u = stmt.get(uid);
    return {
      id: uid,
      username: u ? u.username : 'Unknown',
      displayName: u ? u.display_name : 'Unknown',
      unlockedLevel: u ? u.unlocked_level : 1,
      online: isOnline(uid),
      leader: uid === party.leaderId
    };
  });
  const r = party.room ? rooms.get(party.room) : null;
  const room = r ? {
    roomId: r.id,
    level: r.level,
    hostId: r.hostId,
    members: Array.from(r.members).map((uid) => {
      const u = stmt.get(uid);
      return {
        id: uid,
        username: u ? u.username : 'Unknown',
        displayName: u ? u.display_name : 'Unknown'
      };
    })
  } : null;
  return {
    id: party.id,
    leaderId: party.leaderId,
    level: party.level,
    maxSize: MAX_PARTY_SIZE,
    inGame: !!party.room,
    room,
    members,
    chat: party.chat.slice(-25)
  };
}

function broadcastPartyUpdate(party) {
  if (!party) return;
  const snap = getPartySnapshot(party);
  pushToParty(party, { type: 'party_update', party: snap });
}

function pushUserSync(userId) {
  const user = db.prepare('SELECT id, username, display_name, unlocked_level, kills FROM users WHERE id = ?').get(userId);
  if (!user) return;
  pushToUser(userId, { type: 'sync', ...buildMePayload(serializeUser(user)) });
}

function buildMePayload(user) {
  const friendRows = db.prepare(`
    SELECT f.id, f.requester_id, f.addressee_id, f.status,
           u.id AS other_id, u.username, u.display_name, u.unlocked_level, u.kills
    FROM friends f
    JOIN users u ON u.id = CASE WHEN f.requester_id = ? THEN f.addressee_id ELSE f.requester_id END
    WHERE (f.requester_id = ? OR f.addressee_id = ?)
  `).all(user.id, user.id, user.id);

  const friends = [];
  const incomingRequests = [];
  const outgoingRequests = [];

  for (const r of friendRows) {
    const entry = {
      requestId: r.id,
      id: r.other_id,
      username: r.username,
      displayName: r.display_name,
      unlockedLevel: r.unlocked_level,
      online: isOnline(r.other_id),
      inParty: userParty.has(r.other_id)
    };
    if (r.status === 'accepted') {
      friends.push(entry);
    } else if (r.addressee_id === user.id) {
      incomingRequests.push(entry);
    } else {
      outgoingRequests.push(entry);
    }
  }

  const pid = userParty.get(user.id);
  const party = pid ? getPartySnapshot(parties.get(pid)) : null;
  const invites = (pendingInvites.get(user.id) || []).filter((inv) => parties.has(inv.partyId));

  return {
    user,
    friends,
    incomingRequests,
    outgoingRequests,
    party,
    partyInvites: invites,
    onlineCount: onlineUsers.size
  };
}

function createPartyFor(leaderId) {
  const existingId = userParty.get(leaderId);
  if (existingId && parties.has(existingId)) return parties.get(existingId);
  const id = nextPartyId++;
  const party = {
    id,
    leaderId,
    level: 1,
    members: [leaderId],
    chat: [],
    room: null
  };
  parties.set(id, party);
  userParty.set(leaderId, id);
  return party;
}

function leaveParty(userId) {
  const pid = userParty.get(userId);
  if (!pid) return null;
  const party = parties.get(pid);
  userParty.delete(userId);
  if (!party) return null;

  party.members = party.members.filter((id) => id !== userId);

  // Notify remaining members & remove from active room
  if (party.room) {
    const room = rooms.get(party.room);
    if (room) {
      room.members.delete(userId);
      room.states.delete(userId);
      pushToParty(party, { type: 'mp_leave', userId }, userId);
      if (room.hostId === userId) {
        const nextHost = party.members[0];
        if (nextHost) {
          room.hostId = nextHost;
          party.leaderId = nextHost;
          pushToParty(party, { type: 'mp_host', hostId: nextHost });
        }
      }
    }
  }

  if (party.members.length === 0) {
    if (party.room) rooms.delete(party.room);
    parties.delete(pid);
  } else {
    if (party.leaderId === userId) {
      party.leaderId = party.members[0];
      if (party.room && rooms.has(party.room)) rooms.get(party.room).hostId = party.leaderId;
    }
    broadcastPartyUpdate(party);
  }
  pushUserSync(userId);
  return party;
}

function notifyFriendsPresence(userId) {
  const rows = db.prepare(`
    SELECT CASE WHEN requester_id = ? THEN addressee_id ELSE requester_id END AS fid
    FROM friends WHERE (requester_id = ? OR addressee_id = ?) AND status = 'accepted'
  `).all(userId, userId, userId);
  for (const r of rows) pushUserSync(r.fid);
}

/* ---------- RFC 6455 WebSocket helpers ---------- */
function writeWsFrame(ws, opcode, payload) {
  if (ws.closed || ws.destroyed) return;
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  try {
    ws.socket.write(Buffer.concat([header, payload]));
  } catch {
    cleanupSocket(ws);
  }
}

function cleanupSocket(ws) {
  if (ws.closed) return;
  ws.closed = true;
  const uid = ws.userId;
  if (uid) {
    const set = onlineUsers.get(uid);
    if (set) {
      set.delete(ws);
      if (set.size === 0) {
        onlineUsers.delete(uid);
        // Remove from pending invites? Keep briefly or clean stale invites from offline leaders
        const pid = userParty.get(uid);
        if (pid && parties.has(pid)) {
          broadcastPartyUpdate(parties.get(pid));
        }
        notifyFriendsPresence(uid);
      }
    }
  }
  try { ws.socket.destroy(); } catch {}
}

function handleMessage(ws, msg) {
  if (!msg || typeof msg !== 'object') return;
  const { type } = msg;

  if (type === 'ping') {
    sendWs(ws, { type: 'pong', t: msg.t || Date.now() });
    return;
  }

  if (type === 'auth') {
    const user = getUserByToken(msg.token);
    if (!user) {
      sendWs(ws, { type: 'auth_error', error: 'Session expired. Please log in again.' });
      return;
    }
    ws.userId = user.id;
    ws.username = user.username;
    let set = onlineUsers.get(user.id);
    if (!set) {
      set = new Set();
      onlineUsers.set(user.id, set);
    }
    set.add(ws);
    sendWs(ws, { type: 'auth_ok', ...buildMePayload(user) });
    const pid = userParty.get(user.id);
    if (pid && parties.has(pid)) broadcastPartyUpdate(parties.get(pid));
    notifyFriendsPresence(user.id);
    return;
  }

  if (!ws.userId) {
    sendWs(ws, { type: 'error', error: 'Not authenticated' });
    return;
  }

  const uid = ws.userId;

  /* --- Party chat --- */
  if (type === 'party_chat') {
    const text = String(msg.text || '').trim().slice(0, 180);
    if (!text) return;
    const pid = userParty.get(uid);
    const party = pid ? parties.get(pid) : null;
    if (!party) return;
    const entry = { userId: uid, username: ws.username, text, ts: Date.now() };
    party.chat.push(entry);
    if (party.chat.length > 40) party.chat.shift();
    pushToParty(party, { type: 'party_chat', entry });
    return;
  }

  /* --- Co-op room start (when host skips cutscene or launches room directly) --- */
  if (type === 'mp_join_room') {
    const pid = userParty.get(uid);
    const party = pid ? parties.get(pid) : null;
    if (!party || !party.room) return;
    const room = rooms.get(party.room);
    if (!room) return;
    room.members.add(uid);
    sendWs(ws, {
      type: 'mp_room_joined',
      roomId: room.id,
      level: room.level,
      hostId: room.hostId,
      members: Array.from(room.members),
      states: Object.fromEntries(room.states)
    });
    return;
  }

  /* --- Real-time co-op state broadcast --- */
  if (type === 'mp_state') {
    const pid = userParty.get(uid);
    const party = pid ? parties.get(pid) : null;
    if (!party || !party.room) return;
    const room = rooms.get(party.room);
    if (!room) return;
    const st = {
      id: uid,
      username: ws.username,
      x: +msg.x || 0,
      y: +msg.y || 0,
      z: +msg.z || 0,
      yaw: +msg.yaw || 0,
      pitch: +msg.pitch || 0,
      gun: (msg.gun | 0) % 3,
      skin: (msg.skin | 0) & 7,
      gskin: (msg.gskin | 0) & 7,
      walk: +msg.walk || 0,
      amt: Math.max(0, Math.min(1, +msg.amt || 0)),
      hp: Math.max(0, Math.min(100, +msg.hp || 0)),
      sprint: !!msg.sprint,
      aim: !!msg.aim,
      flash: !!msg.flash,
      alive: msg.alive !== false
    };
    room.states.set(uid, st);
    pushToParty(party, { type: 'mp_state', state: st }, uid);
    return;
  }

  /* --- Co-op combat & world events --- */
  if (type === 'mp_shoot' || type === 'mp_shove' || type === 'mp_hit' || type === 'mp_world' || type === 'mp_phase' || type === 'mp_item' || type === 'mp_hurt' || type === 'mp_end') {
    const pid = userParty.get(uid);
    const party = pid ? parties.get(pid) : null;
    if (!party || !party.room) return;
    const room = rooms.get(party.room);
    if (!room) return;

    if (type === 'mp_world') {
      if (room.hostId !== uid) return;
      pushToParty(party, { type: 'mp_world', world: msg.world, hostId: uid }, uid);
      return;
    }

    if (type === 'mp_hit') {
      pushToUser(room.hostId, {
        type: 'mp_hit',
        fromId: uid,
        zid: msg.zid | 0,
        dmg: +msg.dmg || 0,
        headshot: !!msg.headshot,
        dir: Array.isArray(msg.dir) ? msg.dir.slice(0, 3) : [0, 0, 1]
      });
      return;
    }

    if (type === 'mp_hurt') {
      const targetId = msg.targetId | 0;
      const dmg = Math.max(0, Math.min(60, +msg.dmg || 0));
      pushToUser(targetId, { type: 'mp_hurt', fromId: uid, dmg });
      return;
    }

    if (type === 'mp_phase') {
      if (room.hostId !== uid) return;
      pushToParty(party, { type: 'mp_phase', phase: msg.phase, msg: msg.msg, who: msg.who, text: msg.text }, uid);
      return;
    }

    if (type === 'mp_item') {
      pushToParty(party, { type: 'mp_item', itemId: msg.itemId | 0, by: uid }, uid);
      return;
    }

    if (type === 'mp_end') {
      const win = !!msg.win;
      const level = Math.max(1, Math.min(9, msg.level | 0 || room.level));
      if (win) {
        const nextUnlocked = Math.min(9, level + 1);
        const stmt = db.prepare('UPDATE users SET unlocked_level = MAX(unlocked_level, ?) WHERE id = ?');
        for (const mid of party.members) stmt.run(nextUnlocked, mid);
      }
      room.members.clear();
      room.states.clear();
      party.room = null;
      pushToParty(party, { type: 'mp_end', win, level, by: uid });
      broadcastPartyUpdate(party);
      for (const mid of party.members) pushUserSync(mid);
      return;
    }

    // mp_shoot / mp_shove -> relay to peers
    pushToParty(party, { ...msg, fromId: uid, username: ws.username }, uid);
  }
}

/* ---------- HTTP server ---------- */
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function serveFile(res, relPath) {
  const full = path.normalize(path.join(PUBLIC_DIR, relPath));
  if (!full.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  fs.readFile(full, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(full).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300'
    });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
    });
    res.end();
    return;
  }

  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  /* --- Static Routes --- */
  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html' || pathname === '/login' || pathname === '/signup' || pathname === '/account')) {
    return serveFile(res, 'index.html');
  }
  if (req.method === 'GET' && (pathname === '/game' || pathname === '/game.html' || pathname === '/play')) {
    return serveFile(res, 'game.html');
  }

  /* --- Health --- */
  if (req.method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, {
      ok: true,
      onlineUsers: onlineUsers.size,
      parties: parties.size,
      rooms: rooms.size,
      maxPartySize: MAX_PARTY_SIZE
    });
  }

  /* --- Auth API --- */
  if (req.method === 'POST' && pathname === '/api/signup') {
    try {
      const body = await readBody(req);
      const username = String(body.username || '').trim().replace(/^@+/, '');
      const displayName = String(body.displayName || username).trim().slice(0, 24) || username;
      const password = String(body.password || '');

      if (!/^[a-zA-Z0-9_.-]{2,20}$/.test(username)) {
        return sendJson(res, 400, { error: 'Username must be 2–20 characters (letters, numbers, _, . or -).' });
      }
      if (password.length < 4 || password.length > 72) {
        return sendJson(res, 400, { error: 'Password must be 4–72 characters.' });
      }
      const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
      if (exists) {
        return sendJson(res, 409, { error: 'That username is already taken.' });
      }
      const hash = hashPassword(password);
      const info = db.prepare(
        'INSERT INTO users (username, display_name, pass_hash, unlocked_level, kills, created_at) VALUES (?, ?, ?, 1, 0, ?)'
      ).run(username, displayName, hash, Date.now());
      const userId = Number(info.lastInsertRowid);
      const token = createSession(userId);
      const row = db.prepare('SELECT id, username, display_name, unlocked_level, kills, created_at FROM users WHERE id = ?').get(userId);
      const user = serializeUser(row);
      return sendJson(res, 201, { token, ...buildMePayload(user) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message || 'Sign up failed.' });
    }
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    try {
      const body = await readBody(req);
      const username = String(body.username || '').trim().replace(/^@+/, '');
      const password = String(body.password || '');
      const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
      if (!row || !verifyPassword(password, row.pass_hash)) {
        return sendJson(res, 401, { error: 'Invalid username or password.' });
      }
      const token = createSession(row.id);
      const user = serializeUser(row);
      return sendJson(res, 200, { token, ...buildMePayload(user) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message || 'Login failed.' });
    }
  }

  if (req.method === 'POST' && pathname === '/api/logout') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    db.prepare('DELETE FROM sessions WHERE token = ?').run(auth.token);
    const set = onlineUsers.get(auth.user.id);
    if (set) {
      for (const ws of set) cleanupSocket(ws);
    }
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'GET' && pathname === '/api/me') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    return sendJson(res, 200, buildMePayload(auth.user));
  }

  if (req.method === 'POST' && pathname === '/api/progress') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const unlocked = Math.max(1, Math.min(9, (body.unlockedLevel ?? body.unlocked) | 0 || 1));
      const addKills = Math.max(0, Math.min(500, body.kills | 0));
      db.prepare('UPDATE users SET unlocked_level = MAX(unlocked_level, ?), kills = kills + ? WHERE id = ?')
        .run(unlocked, addKills, auth.user.id);
      const row = db.prepare('SELECT id, username, display_name, unlocked_level, kills, created_at FROM users WHERE id = ?').get(auth.user.id);
      return sendJson(res, 200, { user: serializeUser(row) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  /* --- Players & Friends API --- */
  if (req.method === 'GET' && pathname === '/api/players') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    const q = String(url.searchParams.get('q') || '').trim().replace(/^@+/, '');
    const rows = q
      ? db.prepare('SELECT id, username, display_name, unlocked_level, kills FROM users WHERE username LIKE ? OR display_name LIKE ? ORDER BY (id = ?) ASC, id DESC LIMIT 30')
          .all(`%${q}%`, `%${q}%`, auth.user.id)
      : db.prepare('SELECT id, username, display_name, unlocked_level, kills FROM users ORDER BY (id = ?) ASC, id DESC LIMIT 30')
          .all(auth.user.id);

    const relRows = db.prepare(
      'SELECT id, requester_id, addressee_id, status FROM friends WHERE requester_id = ? OR addressee_id = ?'
    ).all(auth.user.id, auth.user.id);
    const relMap = new Map();
    for (const r of relRows) {
      const other = r.requester_id === auth.user.id ? r.addressee_id : r.requester_id;
      relMap.set(other, {
        requestId: r.id,
        status: r.status === 'accepted' ? 'friend' : (r.requester_id === auth.user.id ? 'pending_sent' : 'pending_received')
      });
    }

    const players = rows.map((r) => {
      const rel = relMap.get(r.id);
      return {
        id: r.id,
        username: r.username,
        displayName: r.display_name,
        unlockedLevel: r.unlocked_level,
        kills: r.kills,
        online: isOnline(r.id),
        relationship: r.id === auth.user.id ? 'self' : (rel ? rel.status : 'none'),
        requestId: rel ? rel.requestId : null
      };
    });
    return sendJson(res, 200, { players });
  }

  if (req.method === 'POST' && pathname === '/api/friends/request') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      let target = null;
      if (body.userId) {
        target = db.prepare('SELECT id, username, display_name FROM users WHERE id = ?').get(body.userId | 0);
      } else if (body.username) {
        target = db.prepare('SELECT id, username, display_name FROM users WHERE username = ?').get(String(body.username).trim());
      }
      if (!target) return sendJson(res, 404, { error: 'Player not found. Check the exact username.' });
      if (target.id === auth.user.id) return sendJson(res, 400, { error: 'You cannot add yourself.' });

      const existing = db.prepare(
        'SELECT * FROM friends WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)'
      ).get(auth.user.id, target.id, target.id, auth.user.id);

      if (existing) {
        if (existing.status === 'accepted') return sendJson(res, 409, { error: `${target.username} is already your friend.` });
        if (existing.requester_id === auth.user.id) return sendJson(res, 409, { error: 'Friend request already sent.' });
        // They already sent us a request -> accept immediately!
        db.prepare("UPDATE friends SET status = 'accepted' WHERE id = ?").run(existing.id);
        pushUserSync(target.id);
        pushUserSync(auth.user.id);
        return sendJson(res, 200, { ok: true, autoAccepted: true, ...buildMePayload(auth.user) });
      }

      db.prepare('INSERT INTO friends (requester_id, addressee_id, status, created_at) VALUES (?, ?, ?, ?)')
        .run(auth.user.id, target.id, 'pending', Date.now());
      pushUserSync(target.id);
      pushUserSync(auth.user.id);
      return sendJson(res, 200, { ok: true, ...buildMePayload(auth.user) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/friends/accept') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const row = body.requestId
        ? db.prepare('SELECT * FROM friends WHERE id = ? AND addressee_id = ?').get(body.requestId | 0, auth.user.id)
        : db.prepare("SELECT * FROM friends WHERE requester_id = ? AND addressee_id = ? AND status = 'pending'").get(body.userId | 0, auth.user.id);
      if (!row) return sendJson(res, 404, { error: 'Friend request not found.' });
      db.prepare("UPDATE friends SET status = 'accepted' WHERE id = ?").run(row.id);
      pushUserSync(row.requester_id);
      pushUserSync(auth.user.id);
      return sendJson(res, 200, { ok: true, ...buildMePayload(auth.user) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/friends/decline') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const row = body.requestId
        ? db.prepare('SELECT * FROM friends WHERE id = ? AND (requester_id = ? OR addressee_id = ?)').get(body.requestId | 0, auth.user.id, auth.user.id)
        : db.prepare('SELECT * FROM friends WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)').get(auth.user.id, body.userId | 0, body.userId | 0, auth.user.id);
      if (!row) return sendJson(res, 404, { error: 'Request not found.' });
      db.prepare('DELETE FROM friends WHERE id = ?').run(row.id);
      const otherId = row.requester_id === auth.user.id ? row.addressee_id : row.requester_id;
      pushUserSync(otherId);
      pushUserSync(auth.user.id);
      return sendJson(res, 200, { ok: true, ...buildMePayload(auth.user) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/friends/remove') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const otherId = body.userId | 0;
      const row = db.prepare(
        "SELECT * FROM friends WHERE status = 'accepted' AND ((requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?))"
      ).get(auth.user.id, otherId, otherId, auth.user.id);
      if (!row) return sendJson(res, 404, { error: 'Friend not found.' });
      db.prepare('DELETE FROM friends WHERE id = ?').run(row.id);
      pushUserSync(otherId);
      pushUserSync(auth.user.id);
      return sendJson(res, 200, { ok: true, ...buildMePayload(auth.user) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  /* --- Party API (max 4 players) --- */
  if (req.method === 'POST' && pathname === '/api/party/create') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    const party = createPartyFor(auth.user.id);
    broadcastPartyUpdate(party);
    pushUserSync(auth.user.id);
    return sendJson(res, 200, { party: getPartySnapshot(party) });
  }

  if (req.method === 'POST' && pathname === '/api/party/invite') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      let target = null;
      if (body.userId) target = db.prepare('SELECT id, username, display_name FROM users WHERE id = ?').get(body.userId | 0);
      else if (body.username) target = db.prepare('SELECT id, username, display_name FROM users WHERE username = ?').get(String(body.username).trim());
      if (!target) return sendJson(res, 404, { error: 'Player not found.' });
      if (target.id === auth.user.id) return sendJson(res, 400, { error: 'You cannot invite yourself.' });

      // Must be friends
      const isFriend = db.prepare(
        "SELECT id FROM friends WHERE status = 'accepted' AND ((requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?))"
      ).get(auth.user.id, target.id, target.id, auth.user.id);
      if (!isFriend) return sendJson(res, 403, { error: 'Add them as a friend first before inviting to your party.' });

      if (userParty.has(target.id)) {
        return sendJson(res, 409, { error: `${target.username} is already in a party.` });
      }

      const party = createPartyFor(auth.user.id);
      if (party.room) return sendJson(res, 409, { error: 'Cannot invite while a match is already running.' });
      if (party.members.length >= MAX_PARTY_SIZE) {
        return sendJson(res, 409, { error: `Party is full (max ${MAX_PARTY_SIZE} players).` });
      }

      // Record & push live invite
      const list = (pendingInvites.get(target.id) || []).filter((i) => i.partyId !== party.id);
      const inv = {
        partyId: party.id,
        fromId: auth.user.id,
        fromUsername: auth.user.username,
        fromDisplayName: auth.user.displayName,
        membersCount: party.members.length,
        maxSize: MAX_PARTY_SIZE,
        ts: Date.now()
      };
      list.push(inv);
      pendingInvites.set(target.id, list);

      pushToUser(target.id, { type: 'party_invite', invite: inv });
      pushUserSync(target.id);
      broadcastPartyUpdate(party);
      return sendJson(res, 200, { ok: true, party: getPartySnapshot(party) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/party/accept') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const partyId = body.partyId | 0;
      const list = pendingInvites.get(auth.user.id) || [];
      const idx = list.findIndex((i) => i.partyId === partyId);
      if (idx >= 0) list.splice(idx, 1);
      pendingInvites.set(auth.user.id, list);

      const party = parties.get(partyId);
      if (!party) return sendJson(res, 404, { error: 'That party no longer exists.' });
      if (party.room) return sendJson(res, 409, { error: 'That party already started a match.' });
      if (party.members.length >= MAX_PARTY_SIZE) {
        return sendJson(res, 409, { error: `Party is full (max ${MAX_PARTY_SIZE} players).` });
      }
      // Leave any existing party first
      if (userParty.has(auth.user.id)) leaveParty(auth.user.id);

      party.members.push(auth.user.id);
      userParty.set(auth.user.id, party.id);
      // Clear invites to this party for this user
      const invites = pendingInvites.get(auth.user.id) || [];
      pendingInvites.set(auth.user.id, invites.filter((i) => i.partyId !== party.id));

      broadcastPartyUpdate(party);
      for (const mid of party.members) pushUserSync(mid);
      return sendJson(res, 200, { ok: true, party: getPartySnapshot(party) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/party/decline') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const partyId = body.partyId | 0;
      const list = pendingInvites.get(auth.user.id) || [];
      pendingInvites.set(auth.user.id, list.filter((i) => i.partyId !== partyId));
      const party = parties.get(partyId);
      if (party) pushToUser(party.leaderId, { type: 'party_declined', userId: auth.user.id, username: auth.user.username });
      return sendJson(res, 200, { ok: true, partyInvites: pendingInvites.get(auth.user.id) || [] });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/party/leave') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    leaveParty(auth.user.id);
    return sendJson(res, 200, { ok: true, party: null });
  }

  if (req.method === 'POST' && pathname === '/api/party/kick') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const pid = userParty.get(auth.user.id);
      const party = pid ? parties.get(pid) : null;
      if (!party) return sendJson(res, 404, { error: 'Not in a party.' });
      if (party.leaderId !== auth.user.id) return sendJson(res, 403, { error: 'Only the party leader can kick members.' });
      const targetId = body.userId | 0;
      if (targetId === auth.user.id) return sendJson(res, 400, { error: 'Use leave to exit your own party.' });
      if (!party.members.includes(targetId)) return sendJson(res, 404, { error: 'Player is not in your party.' });
      leaveParty(targetId);
      return sendJson(res, 200, { ok: true, party: getPartySnapshot(party) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/party/level') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const pid = userParty.get(auth.user.id);
      const party = pid ? parties.get(pid) : null;
      if (!party) return sendJson(res, 404, { error: 'Not in a party.' });
      if (party.leaderId !== auth.user.id) return sendJson(res, 403, { error: 'Only the leader can select the level.' });
      const level = Math.max(1, Math.min(9, body.level | 0 || 1));
      party.level = level;
      broadcastPartyUpdate(party);
      return sendJson(res, 200, { ok: true, party: getPartySnapshot(party) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/party/chat') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const text = String(body.text || '').trim().slice(0, 180);
      const pid = userParty.get(auth.user.id);
      const party = pid ? parties.get(pid) : null;
      if (!party) return sendJson(res, 404, { error: 'Not in a party.' });
      if (!text) return sendJson(res, 400, { error: 'Message cannot be empty.' });
      const entry = { userId: auth.user.id, username: auth.user.username, displayName: auth.user.displayName, text, ts: Date.now() };
      party.chat.push(entry);
      if (party.chat.length > 40) party.chat.shift();
      pushToParty(party, { type: 'party_chat', entry });
      return sendJson(res, 200, { ok: true, chat: party.chat.slice(-25) });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/party/start') {
    const auth = requireAuth(req, res);
    if (!auth) return;
    try {
      const body = await readBody(req);
      const pid = userParty.get(auth.user.id);
      const party = pid ? parties.get(pid) : null;
      if (!party) return sendJson(res, 404, { error: 'Create a party and invite friends first.' });
      if (party.leaderId !== auth.user.id) return sendJson(res, 403, { error: 'Only the party leader can start the match.' });
      if (party.members.length < 2) return sendJson(res, 400, { error: 'Invite at least 1 friend to start co-op multiplayer (or use Play for solo).' });

      // Check online members
      const connected = party.members.filter((mid) => isOnline(mid));
      if (connected.length < 2) {
        return sendJson(res, 400, { error: 'At least 1 other party member must be online.' });
      }
      const level = Math.max(1, Math.min(9, body.level | 0 || party.level || 1));
      party.level = level;
      const roomId = `room_${party.id}_${Date.now()}`;
      party.room = roomId;
      rooms.set(roomId, {
        id: roomId,
        partyId: party.id,
        level,
        hostId: auth.user.id,
        members: new Set(connected),
        states: new Map(),
        startedAt: Date.now()
      });
      const snap = getPartySnapshot(party);
      const memberObjs = connected.map((uid) => {
        const found = snap.members.find((m) => m.id === uid);
        return found || { id: uid, username: 'Player', displayName: 'Player' };
      });
      broadcastPartyUpdate(party);
      pushToParty(party, {
        type: 'party_game_start',
        roomId,
        level,
        hostId: auth.user.id,
        members: memberObjs
      });
      return sendJson(res, 200, { ok: true, roomId, level, hostId: auth.user.id, members: memberObjs });
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
  }

  /* --- Fallback static files --- */
  if (req.method === 'GET') {
    return serveFile(res, pathname.replace(/^\/+/, ''));
  }

  sendJson(res, 404, { error: 'Not found' });
});

/* ---------- WebSocket Upgrade ---------- */
server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');

  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  socket.setNoDelay(true);

  const ws = {
    socket,
    userId: null,
    username: null,
    closed: false,
    alive: true,
    buf: Buffer.alloc(0),
    fragChunks: [],
    fragOpcode: 0
  };

  socket.on('data', (chunk) => {
    ws.alive = true;
    ws.buf = Buffer.concat([ws.buf, chunk]);
    if (ws.buf.length > 512 * 1024) {
      cleanupSocket(ws);
      return;
    }

    while (ws.buf.length >= 2 && !ws.closed) {
      const b0 = ws.buf[0];
      const b1 = ws.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let offset = 2;

      if (len === 126) {
        if (ws.buf.length < 4) break;
        len = ws.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (ws.buf.length < 10) break;
        len = Number(ws.buf.readBigUInt64BE(2));
        offset = 10;
      }

      const maskLen = masked ? 4 : 0;
      if (ws.buf.length < offset + maskLen + len) break;

      const mask = masked ? ws.buf.subarray(offset, offset + 4) : null;
      offset += maskLen;
      const payload = Buffer.alloc(len);
      if (masked) {
        for (let i = 0; i < len; i++) payload[i] = ws.buf[offset + i] ^ mask[i & 3];
      } else {
        ws.buf.copy(payload, 0, offset, offset + len);
      }
      ws.buf = ws.buf.subarray(offset + len);

      if (opcode === 0x8) {
        writeWsFrame(ws, 0x8, Buffer.alloc(0));
        cleanupSocket(ws);
        break;
      } else if (opcode === 0x9) {
        writeWsFrame(ws, 0xA, payload);
        continue;
      } else if (opcode === 0xA) {
        continue;
      }

      if (opcode !== 0x0) {
        ws.fragOpcode = opcode;
        ws.fragChunks = [payload];
      } else {
        ws.fragChunks.push(payload);
      }

      if (fin && ws.fragOpcode === 0x1) {
        const full = ws.fragChunks.length === 1 ? ws.fragChunks[0] : Buffer.concat(ws.fragChunks);
        ws.fragChunks = [];
        try {
          const parsed = JSON.parse(full.toString('utf8'));
          handleMessage(ws, parsed);
        } catch {}
      }
    }
  });

  socket.on('close', () => cleanupSocket(ws));
  socket.on('error', () => cleanupSocket(ws));
});

/* Periodic WebSocket heartbeat */
setInterval(() => {
  const pingFrame = Buffer.alloc(0);
  for (const set of onlineUsers.values()) {
    for (const ws of set) {
      if (!ws.alive) {
        cleanupSocket(ws);
        continue;
      }
      ws.alive = false;
      writeWsFrame(ws, 0x9, pingFrame);
    }
  }
}, 25000).unref();

server.listen(PORT, HOST, () => {
  console.log(`End Of Zombies server listening on http://${HOST}:${PORT}`);
  console.log(`  Account Website: http://${HOST}:${PORT}/`);
  console.log(`  Game Client:     http://${HOST}:${PORT}/game`);
});
