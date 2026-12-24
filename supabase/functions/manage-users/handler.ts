// Admin-only user management. `admin` is a Supabase client using the service role key.
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};
const ROLES = ['admin', 'accountant', 'viewer'];
const USERNAME = /^[a-z0-9]+([._-][a-z0-9]+)*$/;
const LOGIN_DOMAIN = 'mtic275.local'; // must match index.html

const reply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, 'Content-Type': 'application/json' } });

export async function handle(req: Request, admin: any): Promise<Response> {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  if (req.method !== 'POST') return reply(405, { error: 'Method not allowed' });

  // Who is calling? Verify the token and look the role up in the database.
  const token = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  if (!token) return reply(401, { error: 'Not signed in' });
  const { data: auth, error: authErr } = await admin.auth.getUser(token);
  if (authErr || !auth?.user) return reply(401, { error: 'Not signed in' });
  const { data: caller } = await admin.from('profiles').select('role').eq('id', auth.user.id).maybeSingle();
  if (caller?.role !== 'admin') return reply(403, { error: 'Administrators only' });

  let body: any;
  try { body = await req.json(); } catch { return reply(400, { error: 'Invalid request' }); }
  const { action, id, password } = body ?? {};
  const name = String(body?.name ?? '').trim();
  const role = body?.role;

  if (action === 'create' || action === 'update') {
    if (!name) return reply(400, { error: 'Display name is required' });
    if (!ROLES.includes(role)) return reply(400, { error: 'Invalid role' });
    if ((action === 'create' || password) && (typeof password !== 'string' || password.length < 8))
      return reply(400, { error: 'Password must be at least 8 characters' });
  }

  if (action === 'create') {
    const username = String(body.username ?? '').trim().toLowerCase();
    if (!USERNAME.test(username)) return reply(400, { error: 'Invalid username' });
    const { data, error } = await admin.auth.admin.createUser({
      email: `${username}@${LOGIN_DOMAIN}`, password, email_confirm: true,
    });
    if (error) return reply(400, { error: error.message });
    const profile = { id: data.user.id, username, name, role };
    const { error: pErr } = await admin.from('profiles').insert(profile);
    if (pErr) {
      await admin.auth.admin.deleteUser(data.user.id); // don't leave a half-made account
      return reply(400, { error: pErr.message });
    }
    return reply(200, { user: profile });
  }

  if (typeof id !== 'string' || !id) return reply(400, { error: 'User id is required' });
  const { data: target } = await admin.from('profiles').select('id').eq('id', id).maybeSingle();
  if (!target) return reply(404, { error: 'User not found' });

  if (action === 'update') {
    const { error } = await admin.from('profiles').update({ name, role }).eq('id', id);
    if (error) return reply(400, { error: error.message });
    if (password) {
      const { error: pwErr } = await admin.auth.admin.updateUserById(id, { password });
      if (pwErr) return reply(400, { error: 'Details saved, but the password was not changed: ' + pwErr.message });
    }
    return reply(200, { ok: true });
  }

  if (action === 'delete') {
    if (id === auth.user.id) return reply(400, { error: 'Cannot delete your own account' });
    // Remove the profile first: this ends access at once, and enforces the last-admin rule.
    const { error } = await admin.from('profiles').delete().eq('id', id);
    if (error) return reply(400, { error: error.message });
    const { error: dErr } = await admin.auth.admin.deleteUser(id);
    if (dErr) return reply(500, { error: 'Access removed, but the login could not be deleted: ' + dErr.message });
    return reply(200, { ok: true });
  }
  return reply(400, { error: 'Unknown action' });
}
