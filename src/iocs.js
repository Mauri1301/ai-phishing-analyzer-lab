// ─────────────────────────────────────────────────────────────
// Extraer IoCs  (modo: Run Once for Each Item)
// IoC = Indicator of Compromise: URLs, dominios e IPs presentes en el correo.
// Entrada : { valid:true, email:{...} }
// Salida  : la misma entrada + iocs:{ urls[], domains[], ... }
// Seguridad: las URLs solo se ANALIZAN como texto. Nunca se visitan.
// ─────────────────────────────────────────────────────────────
const email = $json.email;
const text = `${email.subject}\n${email.body}`;

// 1) Buscar URLs. Se "re-arman" las URLs desactivadas (hxxp://dominio[.]com)
const refanged = text.replace(/hxxp/gi, 'http').replace(/\[\.\]|\(\.\)/g, '.');
const URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'()\[\]]+/gi;
const rawUrls = [...new Set(
  (refanged.match(URL_RE) || []).map((u) => u.replace(/[.,;:!?)\]]+$/, ''))
)];

// 2) Dominio base ("registrable"): login.banco.com -> banco.com
//    Simplificación: lista corta de sufijos de dos niveles.
const MULTI_LEVEL_SUFFIXES = ['com.pe', 'edu.pe', 'gob.pe', 'org.pe', 'net.pe', 'co.uk', 'com.ar', 'com.mx', 'com.br', 'com.co'];
const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
function baseDomain(host) {
  if (isIp(host)) return host;
  const parts = host.split('.');
  const last2 = parts.slice(-2).join('.');
  return MULTI_LEVEL_SUFFIXES.includes(last2) ? parts.slice(-3).join('.') : last2;
}

// Parser propio con regex: el sandbox del Code node no expone la clase URL.
//            esquema        userinfo@ (opcional)   host            :puerto   ruta
const URL_PARTS_RE = /^(https?):\/\/(?:([^@\/?#\s]*)@)?([^\/?#:@\s]+)(?::\d+)?([^?#\s]*)/i;

const urls = [];
const parseErrors = [];
for (const u of rawUrls) {
  const full = /^https?:\/\//i.test(u) ? u : `http://${u}`;
  const m = full.match(URL_PARTS_RE);
  if (!m) { parseErrors.push(u); continue; } // se registra, no se ignora en silencio
  const host = m[3].toLowerCase();
  urls.push({
    url: full,
    scheme: m[1].toLowerCase(),
    host,
    base_domain: baseDomain(host),
    is_ip: isIp(host),
    tld: isIp(host) ? null : host.split('.').pop(),
    // http://banco.com@1.2.3.4/ -> el destino real es 1.2.3.4
    has_userinfo: Boolean(m[2]),
    path: m[4] || '/',
  });
}

// 3) Lista única de dominios a evaluar, indicando de dónde salió cada uno
const domainMap = new Map();
const addDomain = (d, source) => {
  if (!d) return;
  const key = baseDomain(d);
  if (!domainMap.has(key)) domainMap.set(key, { domain: key, is_ip: isIp(key), sources: [] });
  const entry = domainMap.get(key);
  if (!entry.sources.includes(source)) entry.sources.push(source);
};
addDomain(email.from.domain, 'from');
if (email.reply_to) addDomain(email.reply_to.domain, 'reply_to');
urls.forEach((u) => addDomain(u.host, 'url'));

const senderBase = baseDomain(email.from.domain);
const replyBase = email.reply_to ? baseDomain(email.reply_to.domain) : null;

return {
  json: {
    ...$json,
    iocs: {
      sender_domain: senderBase,
      reply_to_domain: replyBase,
      reply_to_mismatch: replyBase !== null && replyBase !== senderBase,
      url_count: urls.length,
      urls,
      url_parse_errors: parseErrors,
      domains: [...domainMap.values()],
    },
  },
};
