// Vercel serverless function: gives a signed-in user a short-lived link to upload one file to R2.
// The R2 secret stays in server environment variables and is never sent to the browser.
const crypto = require('crypto');

const SUPABASE_URL = 'https://mimwbeexqskhefistbvt.supabase.co';
const EXPIRES_SECONDS = 300;
const MB = 1024 * 1024;

// The server picks the file extension from this list, never from the client's file name.
const TYPES = {
  'video/mp4': 'mp4', 'video/quicktime': 'mov', 'video/webm': 'webm',
  'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif',
  'image/heic': 'heic', 'image/heif': 'heif'
};
const MAX_BYTES = { video: 200 * MB, image: 20 * MB };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const enc = s => encodeURIComponent(s).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
const sha256 = data => crypto.createHash('sha256').update(data).digest('hex');

// AWS Signature V4 presigned URL (R2 uses the same scheme).
function presign({ method, host, path, headers, accessKeyId, secretAccessKey, region, expires, now }) {
  const amzDate = now.toISOString().replace(/[-:]|\.\d{3}/g, '');
  const day = amzDate.slice(0, 8);
  const scope = `${day}/${region}/s3/aws4_request`;
  const all = { host, ...headers };
  const names = Object.keys(all).sort();
  const signedHeaders = names.join(';');
  const query = Object.entries({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKeyId}/${scope}`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': String(expires),
    'X-Amz-SignedHeaders': signedHeaders
  }).sort().map(([k, v]) => `${enc(k)}=${enc(v)}`).join('&');
  const uri = path.split('/').map(enc).join('/');
  const canonical = [method, uri, query,
    names.map(n => `${n}:${all[n]}\n`).join(''), signedHeaders, 'UNSIGNED-PAYLOAD'].join('\n');
  const toSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256(canonical)].join('\n');
  const key = ['s3', 'aws4_request'].reduce(hmac, hmac(hmac('AWS4' + secretAccessKey, day), region));
  return `https://${host}${uri}?${query}&X-Amz-Signature=${hmac(key, toSign).toString('hex')}`;
}

async function getUser(token) {
  // The Supabase anon key is public by design; it is read from the request and only
  // identifies the project. The user's token is what proves who they are.
  const res = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
    headers: { apikey: token.apikey, Authorization: `Bearer ${token.access}` }
  });
  if (!res.ok) return null;
  const user = await res.json();
  return user && UUID.test(user.id || '') ? user : null;
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  const fail = (status, error) => res.status(status).json({ error });

  if (req.method !== 'POST') { res.setHeader('Allow', 'POST'); return fail(405, 'Method not allowed'); }

  const access = /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/.exec(req.headers.authorization || '')?.[1];
  const apikey = req.headers.apikey;
  if (!access || !apikey) return fail(401, 'Sign in first');

  let body;
  try { body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body; }
  catch (e) { return fail(400, 'Invalid request'); }
  const { kind, contentType, size } = body || {};
  if (kind !== 'post' && kind !== 'avatar') return fail(400, 'Invalid upload kind');
  if (typeof contentType !== 'string' || !Object.hasOwn(TYPES, contentType)) return fail(400, 'File type not allowed');
  const media = contentType.startsWith('video/') ? 'video' : 'image';
  if (kind === 'avatar' && media !== 'image') return fail(400, 'Avatar must be an image');
  if (!Number.isInteger(size) || size <= 0) return fail(400, 'Invalid file size');
  if (size > MAX_BYTES[media]) return fail(413, `File is too large (max ${MAX_BYTES[media] / MB}MB)`);

  const { R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET, R2_PUBLIC_URL } = process.env;
  if (!R2_ACCOUNT_ID || !R2_ACCESS_KEY_ID || !R2_SECRET_ACCESS_KEY || !R2_BUCKET || !R2_PUBLIC_URL) {
    return fail(503, 'Uploads are not set up yet');
  }

  let user;
  try { user = await getUser({ access, apikey }); }
  catch (e) { return fail(502, 'Could not check your sign-in. Try again.'); }
  if (!user) return fail(401, 'Sign in again');

  // The folder is always the verified user's own id.
  const ext = TYPES[contentType];
  const key = kind === 'avatar'
    ? `${user.id}/avatar.${ext}`
    : `${user.id}/${Date.now()}-${crypto.randomBytes(4).toString('hex')}.${ext}`;

  // Content type and exact size are signed, so R2 rejects a different file.
  const uploadUrl = presign({
    method: 'PUT',
    host: `${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
    path: `/${R2_BUCKET}/${key}`,
    headers: { 'content-length': String(size), 'content-type': contentType },
    accessKeyId: R2_ACCESS_KEY_ID,
    secretAccessKey: R2_SECRET_ACCESS_KEY,
    region: 'auto',
    expires: EXPIRES_SECONDS,
    now: new Date()
  });
  return res.status(200).json({ uploadUrl, publicUrl: `${R2_PUBLIC_URL.replace(/\/+$/, '')}/${key}` });
};
module.exports.presign = presign;
