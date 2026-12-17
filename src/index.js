/* ===== VyrneJB Worker — D1 Backend Lengkap ===== */
const OWNER_EMAIL = 'pajodortogotogo@gmail.com';
const CATS = ['Akun Premium', 'Akun Game', 'Jasa'];
const TOXIC = ['anjing','anjir','bangsat','goblok','tolol','babi','kampret','jancok','cok','kontol','memek','peler','bokep','porno','sex','fuck','shit','bitch','idiot','stupid','judi','slot','togel','gacor','maxwin','scam','penipu','tipu','hack','carding','phising','sabu','ganja','narkoba'];

const json = (d, s = 200, extra = {}) => new Response(JSON.stringify(d), { status: s, headers: { 'Content-Type': 'application/json', ...extra } });
const err = (m, s = 400) => json({ error: m }, s);
const uid = (p = '') => p + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
const now = () => Date.now();

async function hashPw(pw) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('vyr:' + pw));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function getUser(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return null;
  const row = await env.DB.prepare('select u.*, s.expires_at from sessions s join users u on u.id = s.user_id where s.token = ?').bind(token).first();
  if (!row) return null;
  if (row.expires_at < now()) { await env.DB.prepare('delete from sessions where token = ?').bind(token).run(); return null; }
  return row;
}
async function requireUser(req, env) {
  const u = await getUser(req, env);
  if (!u) throw { status: 401, message: 'Belum login' };
  if (u.banned) throw { status: 403, message: 'Akun diblokir: ' + (u.banned_reason || 'pelanggaran') };
  return u;
}
async function requireOwner(req, env) {
  const u = await requireUser(req, env);
  if (u.role !== 'owner') throw { status: 403, message: 'Khusus Owner' };
  return u;
}
const pubU = u => u ? { id: u.id, username: u.username, email: u.email, role: u.role, avatar_url: u.avatar_url, banned: !!u.banned } : null;

/* ---- AUTH ---- */
async function authRegister(req, env) {
  const { username, email, password } = await req.json();
  if (!username || !/^[a-zA-Z0-9_]{3,24}$/.test(username)) return err('Username 3-24 huruf/angka/_');
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return err('Email tidak valid');
  if (!password || password.length < 6) return err('Password minimal 6');
  const e = email.toLowerCase();
  const ex = await env.DB.prepare('select id from users where email=? or username=?').bind(e, username).first();
  if (ex) return err('Email/username sudah dipakai');
  const id = uid('u_');
  const role = e === OWNER_EMAIL.toLowerCase() ? 'owner' : 'buyer';
  await env.DB.prepare('insert into users (id,username,email,password_hash,role,created_at) values (?,?,?,?,?,?)')
    .bind(id, username, e, await hashPw(password), role, now()).run();
  const token = uid('s_');
  await env.DB.prepare('insert into sessions (token,user_id,expires_at) values (?,?,?)').bind(token, id, now() + 30 * 86400000).run();
  const u = await env.DB.prepare('select * from users where id=?').bind(id).first();
  return json({ user: pubU(u), token });
}

async function authLogin(req, env) {
  const { email, password } = await req.json();
  if (!email || !password) return err('Email & password wajib');
  const u = await env.DB.prepare('select * from users where email=?').bind(email.toLowerCase()).first();
  if (!u) return err('Email atau password salah', 401);
  if (u.banned) return err('Akun diblokir: ' + (u.banned_reason || 'pelanggaran'), 403);
  if (await hashPw(password) !== u.password_hash) return err('Email atau password salah', 401);
  const token = uid('s_');
  await env.DB.prepare('insert into sessions (token,user_id,expires_at) values (?,?,?)').bind(token, u.id, now() + 30 * 86400000).run();
  return json({ user: pubU(u), token });
}
async function authMe(req, env) { const u = await getUser(req, env); return json({ user: pubU(u) }); }
async function authLogout(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (token) await env.DB.prepare('delete from sessions where token=?').bind(token).run();
  return json({ ok: true });
}

/* ---- PRODUCTS ---- */
async function productsList(env, url) {
  const cat = url.searchParams.get('cat') || '';
  const q = (url.searchParams.get('q') || '').trim();
  let sql = `select p.*, u.username as seller_username, u.avatar_url as seller_avatar from products p join users u on u.id=p.seller_id where p.status='approved'`;
  const params = [];
  if (cat) { sql += ' and p.category=?'; params.push(cat); }
  if (q) { sql += ' and lower(p.name) like ?'; params.push('%' + q.toLowerCase() + '%'); }
  sql += ' order by p.created_at desc limit 60';
  const { results } = await env.DB.prepare(sql).bind(...params).all();
  return json({ products: results });
}
async function productsMine(req, env) {
  const u = await requireUser(req, env);
  const { results } = await env.DB.prepare('select * from products where seller_id=? order by created_at desc').bind(u.id).all();
  return json({ products: results });
}
async function productsPending(req, env) {
  await requireOwner(req, env);
  const { results } = await env.DB.prepare(`select p.*, u.username as seller_username from products p join users u on u.id=p.seller_id where p.status='pending' order by p.created_at asc`).all();
  return json({ products: results });
}
async function productsAll(req, env) {
  await requireOwner(req, env);
  const { results } = await env.DB.prepare(`select p.*, u.username as seller_username from products p join users u on u.id=p.seller_id order by p.created_at desc limit 200`).all();
  return json({ products: results });
}
async function productsCreate(req, env) {
  const u = await requireUser(req, env);
  if (!['reseller', 'owner'].includes(u.role)) return err('Hanya reseller', 403);
  const b = await req.json();
  if (!b.name || b.name.length < 2) return err('Nama wajib');
  if (!b.description || b.description.length < 10) return err('Deskripsi minimal 10');
  if (!b.imageUrl) return err('Gambar wajib');
  const wa = String(b.whatsapp || '').replace(/\D/g, '');
  if (wa.length < 10 || wa.length > 15) return err('WA tidak valid');
  if (!CATS.includes(b.category)) return err('Kategori tidak valid');
  if (b.category === 'Akun Game' && !b.game) return err('Game wajib');
  const price = Number(b.price);
  if (!price || price < 1000) return err('Harga minimal Rp1.000');
  const id = uid('p_');
  await env.DB.prepare(`insert into products (id,seller_id,shop_id,name,image_url,description,function_desc,whatsapp_number,price,category,game,status,created_at)
    values (?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .bind(id, u.id, b.shopId || null, b.name.trim(), b.imageUrl, b.description.trim(), (b.functionDesc || '').trim() || '-', wa, price, b.category, b.game || null, 'pending', now()).run();
  return json({ id });
}
async function productsApprove(req, env) {
  await requireOwner(req, env);
  const { id } = await req.json();
  await env.DB.prepare(`update products set status='approved', rejection_reason=null where id=?`).bind(id).run();
  return json({ ok: true });
}
async function productsReject(req, env) {
  await requireOwner(req, env);
  const { id, reason } = await req.json();
  await env.DB.prepare(`update products set status='rejected', rejection_reason=? where id=?`).bind(reason || '-', id).run();
  return json({ ok: true });
}
async function productsDel(req, env) {
  const u = await requireUser(req, env);
  const { id } = await req.json();
  const p = await env.DB.prepare('select seller_id from products where id=?').bind(id).first();
  if (!p) return err('Tidak ada', 404);
  if (p.seller_id !== u.id && u.role !== 'owner') return err('Tidak boleh', 403);
  await env.DB.prepare('delete from products where id=?').bind(id).run();
  return json({ ok: true });
}

/* ---- SHOPS ---- */
async function shopsList(env) {
  const { results } = await env.DB.prepare(`select s.*, u.username as seller_username from shops s join users u on u.id=s.seller_id where s.open=1 order by s.updated_at desc`).all();
  return json({ shops: results });
}
async function shopsMine(req, env) {
  const u = await requireUser(req, env);
  const row = await env.DB.prepare('select * from shops where seller_id=?').bind(u.id).first();
  return json({ shop: row || null });
}
async function shopsUpsert(req, env) {
  const u = await requireUser(req, env);
  if (!['reseller', 'owner'].includes(u.role)) return err('Hanya reseller', 403);
  const b = await req.json();
  if (!b.name || b.name.length < 3) return err('Nama toko minimal 3');
  const existing = await env.DB.prepare('select id from shops where seller_id=?').bind(u.id).first();
  if (existing) {
    await env.DB.prepare('update shops set name=?, description=?, whatsapp=?, logo_url=?, banner_url=?, open=?, updated_at=? where seller_id=?')
      .bind(b.name.trim(), (b.description || '').trim(), b.whatsapp || '', b.logo_url || null, b.banner_url || null, b.open ? 1 : 0, now(), u.id).run();
  } else {
    await env.DB.prepare('insert into shops (id,seller_id,name,description,whatsapp,logo_url,banner_url,open,created_at,updated_at) values (?,?,?,?,?,?,?,?,?,?)')
      .bind(uid('sh_'), u.id, b.name.trim(), (b.description || '').trim(), b.whatsapp || '', b.logo_url || null, b.banner_url || null, b.open ? 1 : 0, now(), now()).run();
  }
  return json({ ok: true });
}
async function shopsGet(env, url) {
  const id = url.searchParams.get('id');
  const row = await env.DB.prepare(`select s.*, u.username as seller_username from shops s join users u on u.id=s.seller_id where s.id=? or s.seller_id=?`).bind(id, id).first();
  if (!row) return err('Toko tidak ditemukan', 404);
  const { results: products } = await env.DB.prepare(`select * from products where seller_id=? and status='approved' order by created_at desc`).bind(row.seller_id).all();
  return json({ shop: row, products });
}

/* ---- CHAT ---- */
async function chatList(req, env) {
  const u = await requireUser(req, env);
  const { results: blocks } = await env.DB.prepare('select blocked_id from chat_blocks where blocker_id=?').bind(u.id).all();
  const blockedSet = new Set((blocks || []).map(b => b.blocked_id));
  const { results } = await env.DB.prepare('select * from chat order by created_at desc limit 100').all();
  const filtered = (results || []).filter(m => !blockedSet.has(m.user_id)).reverse();
  return json({ messages: filtered });
}
async function chatSend(req, env) {
  const u = await requireUser(req, env);
  const { content } = await req.json();
  if (!content || content.length < 1 || content.length > 500) return err('Pesan 1-500 karakter');
  const l = content.toLowerCase();
  if (/(https?:\/\/|www\.|bit\.ly|tinyurl|t\.me|wa\.me|javascript:)/i.test(l)) return err('Link tidak diizinkan');
  for (const w of TOXIC) if (new RegExp('(^|[^a-z])' + w + '([^a-z]|$)', 'i').test(l)) return err('Kata terlarang: ' + w);
  const last = await env.DB.prepare('select created_at from chat where user_id=? order by created_at desc limit 1').bind(u.id).first();
  if (last && now() - last.created_at < 3000) return err('Cooldown: tunggu 3 detik', 429);
  const id = uid('c_');
  const msg = { id, user_id: u.id, username: u.username, role: u.role, avatar_url: u.avatar_url || null, content: content.trim(), created_at: now() };
  await env.DB.prepare('insert into chat (id,user_id,username,role,avatar_url,content,created_at) values (?,?,?,?,?,?,?)')
    .bind(id, u.id, u.username, u.role, u.avatar_url || null, content.trim(), msg.created_at).run();
  return json({ message: msg });
}
async function chatDel(req, env) {
  const u = await requireUser(req, env);
  const { id } = await req.json();
  const m = await env.DB.prepare('select user_id from chat where id=?').bind(id).first();
  if (!m) return err('Tidak ada', 404);
  if (m.user_id !== u.id && u.role !== 'owner') return err('Tidak boleh', 403);
  await env.DB.prepare('delete from chat where id=?').bind(id).run();
  return json({ ok: true });
}

/* ---- DM ---- */
async function dmList(req, env) {
  const u = await requireUser(req, env);
  const { results } = await env.DB.prepare(`select d.*, uf.username as from_username, ut.username as to_username from dms d
    join users uf on uf.id=d.from_id join users ut on ut.id=d.to_id
    where d.from_id=? or d.to_id=? order by d.created_at asc limit 200`).bind(u.id, u.id).all();
  return json({ messages: results });
}
async function dmSend(req, env) {
  const u = await requireUser(req, env);
  const { to_id, content } = await req.json();
  if (!to_id || !content) return err('to_id dan content wajib');
  if (content.length > 500) return err('Pesan maksimal 500 karakter');
  const id = uid('d_');
  await env.DB.prepare('insert into dms (id,from_id,to_id,content,created_at) values (?,?,?,?,?)')
    .bind(id, u.id, to_id, content.trim(), now()).run();
  return json({ id });
}

/* ---- EVENTS ---- */
async function eventsList(req, env) {
  await requireUser(req, env);
  const { results } = await env.DB.prepare('select * from events where archived=0 order by start_at desc').all();
  return json({ events: results, serverNow: now() });
}
async function eventsAll(req, env) {
  await requireOwner(req, env);
  const { results } = await env.DB.prepare('select * from events order by created_at desc').all();
  return json({ events: results });
}
async function eventsCreate(req, env) {
  await requireOwner(req, env);
  const b = await req.json();
  if (!b.title || !b.description) return err('Judul & deskripsi wajib');
  if (!b.startAt || !b.endAt || b.endAt <= b.startAt) return err('Waktu tidak valid');
  const id = uid('e_');
  await env.DB.prepare('insert into events (id,title,description,prize,banner_url,start_at,end_at,created_at) values (?,?,?,?,?,?,?,?)')
    .bind(id, b.title.trim(), b.description.trim(), b.prize || null, b.bannerUrl || null, b.startAt, b.endAt, now()).run();
  return json({ id });
}
async function eventsUpdate(req, env) {
  await requireOwner(req, env);
  const b = await req.json();
  await env.DB.prepare('update events set title=?, description=?, prize=?, banner_url=?, start_at=?, end_at=? where id=?')
    .bind(b.title, b.description, b.prize || null, b.bannerUrl || null, b.startAt, b.endAt, b.id).run();
  return json({ ok: true });
}
async function eventsArchive(req, env) {
  await requireOwner(req, env);
  const { id, archived } = await req.json();
  await env.DB.prepare('update events set archived=? where id=?').bind(archived ? 1 : 0, id).run();
  return json({ ok: true });
}
async function eventsDel(req, env) {
  await requireOwner(req, env);
  const { id } = await req.json();
  await env.DB.prepare('delete from events where id=?').bind(id).run();
  return json({ ok: true });
}

/* ---- REPORTS ---- */
async function reportsCreate(req, env) {
  const u = await requireUser(req, env);
  const { targetType, targetId, reason } = await req.json();
  if (!reason) return err('Alasan wajib');
  const id = uid('r_');
  await env.DB.prepare('insert into reports (id,reporter_id,target_type,target_id,reason,status,created_at) values (?,?,?,?,?,?,?)')
    .bind(id, u.id, targetType, targetId || null, reason.trim(), 'open', now()).run();
  return json({ id });
}
async function reportsList(req, env) {
  await requireOwner(req, env);
  const { results } = await env.DB.prepare(`select r.*, u.username as reporter_username from reports r join users u on u.id=r.reporter_id order by r.created_at desc limit 200`).all();
  return json({ reports: results });
}
async function reportsUpdate(req, env) {
  await requireOwner(req, env);
  const { id, status } = await req.json();
  await env.DB.prepare('update reports set status=? where id=?').bind(status, id).run();
  return json({ ok: true });
}

/* ---- RESELLER ---- */
async function resellerMine(req, env) {
  const u = await requireUser(req, env);
  const app = await env.DB.prepare('select * from reseller_apps where user_id=? order by created_at desc limit 1').bind(u.id).first();
  return json({ application: app || null });
}
async function resellerApply(req, env) {
  const u = await requireUser(req, env);
  const { reason } = await req.json();
  if (!reason || reason.length < 20) return err('Alasan minimal 20 karakter');
  const id = uid('a_');
  await env.DB.prepare('insert into reseller_apps (id,user_id,reason,status,created_at) values (?,?,?,?,?)')
    .bind(id, u.id, reason.trim(), 'pending', now()).run();
  return json({ id });
}
async function resellerList(req, env) {
  await requireOwner(req, env);
  const { results } = await env.DB.prepare(`select a.*, u.username, u.email from reseller_apps a join users u on u.id=a.user_id order by a.created_at desc limit 100`).all();
  return json({ applications: results });
}
async function resellerApprove(req, env) {
  await requireOwner(req, env);
  const { id } = await req.json();
  const app = await env.DB.prepare('select * from reseller_apps where id=?').bind(id).first();
  if (!app) return err('Tidak ada', 404);
  await env.DB.prepare(`update reseller_apps set status='approved' where id=?`).bind(id).run();
  await env.DB.prepare(`update users set role='reseller' where id=? and role='buyer'`).bind(app.user_id).run();
  return json({ ok: true });
}
async function resellerReject(req, env) {
  await requireOwner(req, env);
  const { id, reason } = await req.json();
  await env.DB.prepare(`update reseller_apps set status='rejected', rejection_reason=? where id=?`).bind(reason || '-', id).run();
  return json({ ok: true });
}

/* ---- ADMIN ---- */
async function adminStats(req, env) {
  await requireOwner(req, env);
  const [u, pA, pP, c, eA, rO] = await Promise.all([
    env.DB.prepare('select count(*) as c from users').first(),
    env.DB.prepare(`select count(*) as c from products where status='approved'`).first(),
    env.DB.prepare(`select count(*) as c from products where status='pending'`).first(),
    env.DB.prepare('select count(*) as c from chat').first(),
    env.DB.prepare('select count(*) as c from events where archived=0').first(),
    env.DB.prepare(`select count(*) as c from reports where status='open'`).first()
  ]);
  return json({ stats: { users: u.c, productsApproved: pA.c, productsPending: pP.c, chats: c.c, eventsActive: eA.c, reportsOpen: rO.c } });
}
async function adminUsers(req, env) {
  await requireOwner(req, env);
  const { results } = await env.DB.prepare('select id,username,email,role,banned,banned_reason,created_at from users order by created_at desc limit 200').all();
  return json({ users: results });
}
async function adminSetRole(req, env) {
  await requireOwner(req, env);
  const { id, role } = await req.json();
  if (!['buyer', 'reseller', 'banned'].includes(role)) return err('Role tidak valid');
  const u = await env.DB.prepare('select role from users where id=?').bind(id).first();
  if (!u || u.role === 'owner') return err('Tidak boleh', 403);
  await env.DB.prepare('update users set role=?, banned=? where id=?').bind(role, role === 'banned' ? 1 : 0, id).run();
  return json({ ok: true });
}

/* ---- ROUTER ---- */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = {
      'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*',
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Authorization'
    };
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    const withCors = (res) => { const h = new Headers(res.headers); for (const [k, v] of Object.entries(cors)) h.set(k, v); return new Response(res.body, { status: res.status, headers: h }); };
    try {
      const path = url.pathname.replace(/^\/api\//, '');
      const m = req.method;
      let res;
      if (path === 'auth/register' && m === 'POST') res = await authRegister(req, env);
      else if (path === 'auth/login' && m === 'POST') res = await authLogin(req, env);
      else if (path === 'auth/me' && m === 'GET') res = await authMe(req, env);
      else if (path === 'auth/logout' && m === 'POST') res = await authLogout(req, env);
      else if (path === 'products' && m === 'GET') res = await productsList(env, url);
      else if (path === 'products/mine' && m === 'GET') res = await productsMine(req, env);
      else if (path === 'products/pending' && m === 'GET') res = await productsPending(req, env);
      else if (path === 'products/all' && m === 'GET') res = await productsAll(req, env);
      else if (path === 'products/create' && m === 'POST') res = await productsCreate(req, env);
      else if (path === 'products/approve' && m === 'POST') res = await productsApprove(req, env);
      else if (path === 'products/reject' && m === 'POST') res = await productsReject(req, env);
      else if (path === 'products/delete' && m === 'POST') res = await productsDel(req, env);
      else if (path === 'shops' && m === 'GET') res = await shopsList(env);
      else if (path === 'shops/mine' && m === 'GET') res = await shopsMine(req, env);
      else if (path === 'shops/upsert' && m === 'POST') res = await shopsUpsert(req, env);
      else if (path === 'shops/get' && m === 'GET') res = await shopsGet(env, url);
      else if (path === 'chat' && m === 'GET') res = await chatList(req, env);
      else if (path === 'chat/send' && m === 'POST') res = await chatSend(req, env);
      else if (path === 'chat/delete' && m === 'POST') res = await chatDel(req, env);
      else if (path === 'dm' && m === 'GET') res = await dmList(req, env);
      else if (path === 'dm/send' && m === 'POST') res = await dmSend(req, env);
      else if (path === 'events' && m === 'GET') res = await eventsList(req, env);
      else if (path === 'events/all' && m === 'GET') res = await eventsAll(req, env);
      else if (path === 'events/create' && m === 'POST') res = await eventsCreate(req, env);
      else if (path === 'events/update' && m === 'POST') res = await eventsUpdate(req, env);
      else if (path === 'events/archive' && m === 'POST') res = await eventsArchive(req, env);
      else if (path === 'events/delete' && m === 'POST') res = await eventsDel(req, env);
      else if (path === 'reports/create' && m === 'POST') res = await reportsCreate(req, env);
      else if (path === 'reports/list' && m === 'GET') res = await reportsList(req, env);
      else if (path === 'reports/update' && m === 'POST') res = await reportsUpdate(req, env);
      else if (path === 'reseller/mine' && m === 'GET') res = await resellerMine(req, env);
      else if (path === 'reseller/apply' && m === 'POST') res = await resellerApply(req, env);
      else if (path === 'reseller/list' && m === 'GET') res = await resellerList(req, env);
      else if (path === 'reseller/approve' && m === 'POST') res = await resellerApprove(req, env);
      else if (path === 'reseller/reject' && m === 'POST') res = await resellerReject(req, env);
      else if (path === 'admin/stats' && m === 'GET') res = await adminStats(req, env);
      else if (path === 'admin/users' && m === 'GET') res = await adminUsers(req, env);
      else if (path === 'admin/setrole' && m === 'POST') res = await adminSetRole(req, env);
      else res = err('Not found', 404);
      return withCors(res);
    } catch (e) {
      if (e?.status) return withCors(err(e.message, e.status));
      console.error('API error', e);
      return withCors(err('Server error: ' + (e?.message || 'unknown'), 500));
    }
  }
};
