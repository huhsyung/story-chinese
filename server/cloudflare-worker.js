/* 스토리 중국어 — 일레븐랩스 실시간 목소리 중계 서버 (Cloudflare Worker)
   - 일레븐랩스 API 키는 여기 "비밀 값(ELEVEN_KEY)"으로만 저장돼요. 앱(index.html)에는 키가 없어요.
   - 앱에 Google로 로그인한 사람만 쓸 수 있어요 (Firebase 로그인 확인).
   - 하루 사용량 제한: 학생 1명당 DAILY_USER_CHARS 글자, 전체 DAILY_TOTAL_CHARS 글자 (USAGE 저장소를 연결했을 때).
   - 한 번 만든 소리는 30일 동안 저장해 두고 다시 쓰므로 같은 문장은 크레딧이 다시 들지 않아요. */

const FIREBASE_PROJECT = "story-china";
const TEACHER_EMAIL = "huhsyung79@gmail.com";
const ALLOWED_ORIGINS = [
  "https://huhsyung.github.io",
  "https://story-china.netlify.app",
  "https://lighthearted-tiramisu-37257b.netlify.app",
];
const MAX_TEXT = 300;              // 한 번에 읽는 최대 글자 수
const DEFAULT_USER_CHARS = 1000;   // 학생 1명 하루 한도 (글자) — 바꾸려면 변수 DAILY_USER_CHARS
const DEFAULT_TOTAL_CHARS = 5000;  // 전체 하루 한도 (글자) — 바꾸려면 변수 DAILY_TOTAL_CHARS

const V2 = { stability: 0.5, similarity_boost: 0.75 };
const VOICES = {
  driver1: ["cIgfFHYNnHGsenWoEwaO", "eleven_multilingual_v2", V2],
  driver2: ["pz7hOfW7kgI9kF818eDS", "eleven_multilingual_v2", V2],
  driver3: ["3P5CwjsX58jH8D8Cd2zy", "eleven_v3", null, "zh"],
  chen1:   ["GE494ib77Hxb5fJC33Ib", "eleven_multilingual_v2", V2],
  chen2:   ["8RCmdqih4CKjJ7Bd3ZxT", "eleven_multilingual_v2", V2],
  chen3:   ["WfA47nTEqsxcbtplkPLI", "eleven_multilingual_v2", V2],
  li1:     ["t5SIDRTVMdbNUqrSAycs", "eleven_multilingual_v2", V2],
  li2:     ["5eoK8NqMBsMdqUmImHNs", "eleven_multilingual_v2", V2],
  li3:     ["8uceOSflAGVvQuMt4HPh", "eleven_multilingual_v2", V2],
  wang1:   ["5s3UifUu3OJ90z17rRMA", "eleven_multilingual_v2", V2],
  wang2:   ["lkK6X9yp6sIA3vecwS2p", "eleven_flash_v2_5", null, "zh"],
  wang3:   ["ZJsn5HnrE3eUbep2ia8D", "eleven_multilingual_v2", V2],
  guest1:  ["GDkU3UKnKwSDuqAcBGgF", "eleven_multilingual_v2", V2],
  guest2:  ["frg6uDhHqwcCUe0XBbpp", "eleven_multilingual_v2", V2],
  guest3:  ["YGeNjTKY1wBaKygyl4y8", "eleven_multilingual_v2", V2],
  officer1:["PSvrh6w41Qm19oaaHLca", "eleven_multilingual_v2", V2],
  officer2:["QAe8SYEl8U8qnxlfuLRz", "eleven_multilingual_v2", V2],
  aunt1:   ["gxNo8imssaxOYWaG726C", "eleven_multilingual_v2", V2],
  aunt2:   ["rtRocV7drsrJFSQPxlD3", "eleven_multilingual_v2", V2],
  clerk1:  ["xQsp9uyB3OResmXFYuFx", "eleven_multilingual_v2", V2],
  clerk2:  ["AwQL7jPTLzD7hSLmirIM", "eleven_multilingual_v2", V2],
  nar1:    ["4AfodMgwXps9oZFhHzoj", "eleven_multilingual_v2", V2],
  nar2:    ["lt7GBaCoAHWbT7JSZ5Xs", "eleven_multilingual_v2", V2],
};

function cors(origin) {
  const ok = ALLOWED_ORIGINS.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin || "");
  return ok ? {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  } : null;
}
const json = (obj, status, h) => new Response(JSON.stringify(obj), { status, headers: { ...h, "Content-Type": "application/json; charset=utf-8" } });

/* ---- Firebase 로그인 확인 (ID 토큰 RS256 서명 검사) ---- */
const JWK_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
let jwkCache = { at: 0, keys: null };
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), c => c.charCodeAt(0));
async function getKeys(fetcher) {
  if (jwkCache.keys && Date.now() - jwkCache.at < 3600e3) return jwkCache.keys;
  const r = await fetcher(JWK_URL);
  if (!r.ok) throw new Error("jwk");
  jwkCache = { at: Date.now(), keys: (await r.json()).keys };
  return jwkCache.keys;
}
async function verifyIdToken(token, fetcher, now = Date.now() / 1000) {
  const parts = (token || "").split(".");
  if (parts.length !== 3) throw new Error("token");
  const head = JSON.parse(new TextDecoder().decode(b64u(parts[0])));
  const body = JSON.parse(new TextDecoder().decode(b64u(parts[1])));
  if (head.alg !== "RS256") throw new Error("alg");
  const jwk = (await getKeys(fetcher)).find(k => k.kid === head.kid);
  if (!jwk) throw new Error("kid");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!ok) throw new Error("sig");
  if (body.aud !== FIREBASE_PROJECT || body.iss !== "https://securetoken.google.com/" + FIREBASE_PROJECT) throw new Error("aud");
  if (!(body.exp > now - 60) || !(body.iat < now + 300) || !body.sub) throw new Error("exp");
  return { uid: body.sub, email: (body.email || "").toLowerCase() };
}

async function sha256hex(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function kstDay() { return new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 10); }

export default {
  async fetch(req, env, ctx, deps = {}) {
    const fetcher = deps.fetch || fetch;
    const origin = req.headers.get("Origin") || "";
    const ch = cors(origin);
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { status: ch ? 204 : 403, headers: ch || {} });
    if (req.method === "GET") {
      return json({ ok: true, key: !!env.ELEVEN_KEY, usage: !!env.USAGE, day: kstDay() }, 200, ch || {});
    }
    if (!ch) return json({ error: "origin" }, 403, {});
    if (req.method !== "POST" || url.pathname !== "/tts") return json({ error: "path" }, 404, ch);
    if (!env.ELEVEN_KEY) return json({ error: "no-key" }, 500, ch);

    let user;
    try { user = await verifyIdToken((req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, ""), fetcher); }
    catch (e) { return json({ error: "login" }, 401, ch); }

    let p; try { p = await req.json(); } catch (e) { return json({ error: "body" }, 400, ch); }
    const v = VOICES[p && p.dir];
    const text = String((p && p.text) || "").replace(/\s+/g, " ").trim();
    if (!v || !text) return json({ error: "bad" }, 400, ch);
    if ([...text].length > MAX_TEXT) return json({ error: "too-long" }, 413, ch);

    // 같은 목소리+같은 문장은 저장해 둔 소리를 그대로 (크레딧 안 듦)
    const ckey = new Request("https://tts-cache.local/" + p.dir + "/" + (await sha256hex(text)) + ".mp3");
    const cache = deps.cache || caches.default;
    const hit = await cache.match(ckey);
    if (hit) return new Response(hit.body, { headers: { ...ch, "Content-Type": "audio/mpeg", "X-Cache": "HIT" } });

    // 하루 사용량 확인
    const len = [...text].length, day = kstDay();
    const teacher = user.email === TEACHER_EMAIL;
    const uLim = Number(env.DAILY_USER_CHARS) || DEFAULT_USER_CHARS;
    const tLim = Number(env.DAILY_TOTAL_CHARS) || DEFAULT_TOTAL_CHARS;
    let uUsed = 0, tUsed = 0;
    if (env.USAGE) {
      [uUsed, tUsed] = (await Promise.all([env.USAGE.get("u:" + day + ":" + user.uid), env.USAGE.get("all:" + day)])).map(x => Number(x) || 0);
      if (!teacher && uUsed + len > uLim) return json({ error: "limit-user" }, 429, ch);
      if (tUsed + len > tLim) return json({ error: "limit-total" }, 429, ch);
    }

    const [voiceId, model, settings, lang] = v;
    const bodyEL = { text, model_id: model };
    if (settings) bodyEL.voice_settings = settings;
    if (lang) bodyEL.language_code = lang;
    let r;
    try {
      r = await fetcher("https://api.elevenlabs.io/v1/text-to-speech/" + voiceId + "?output_format=mp3_44100_64", {
        method: "POST",
        headers: { "xi-api-key": env.ELEVEN_KEY, "Content-Type": "application/json", "Accept": "audio/mpeg" },
        body: JSON.stringify(bodyEL),
      });
    } catch (e) { return json({ error: "eleven-net" }, 502, ch); }
    if (!r.ok) {
      let detail = ""; try { detail = (await r.text()).slice(0, 300); } catch (e) {}
      return json({ error: "eleven", status: r.status, detail }, 502, ch);
    }
    const buf = await r.arrayBuffer();
    if (env.USAGE) {
      const opt = { expirationTtl: 3 * 86400 };
      ctx.waitUntil(Promise.all([
        env.USAGE.put("u:" + day + ":" + user.uid, String(uUsed + len), opt),
        env.USAGE.put("all:" + day, String(tUsed + len), opt),
      ]).catch(() => {}));
    }
    ctx.waitUntil(cache.put(ckey, new Response(buf, { headers: { "Content-Type": "audio/mpeg", "Cache-Control": "public, max-age=2592000" } })).catch(() => {}));
    return new Response(buf, { headers: { ...ch, "Content-Type": "audio/mpeg", "X-Cache": "MISS" } });
  },
};
