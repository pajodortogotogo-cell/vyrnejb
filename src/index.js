import { handle } from './handlers.js';

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = {
      'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*',
      'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Authorization'
    };
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });

    const withCors = (res) => {
      const h = new Headers(res.headers);
      for (const [k, v] of Object.entries(cors)) h.set(k, v);
      return new Response(res.body, { status: res.status, headers: h });
    };

    try {
      const res = await handle(req, env, url);
      return withCors(res);
    } catch (e) {
      if (e && e.status) {
        return withCors(new Response(JSON.stringify({ error: e.message }), {
          status: e.status,
          headers: { 'Content-Type': 'application/json' }
        }));
      }
      return withCors(new Response(JSON.stringify({ error: 'Server error: ' + (e?.message || 'unknown') }), {
        status: 500,
        headers: { 'Content-Type': 'application/json' }
      }));
    }
  }
};
