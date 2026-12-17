// ─────────────────────────────────────────────────────────────
// Preparar consultas VT  (modo: Run Once for All Items)
// Entrada : 1 item { email, iocs, rules }
// Salida  : 1 item por indicador (dominio o URL) con status:
//   query    → hay que consultarlo en VirusTotal
//   cached   → ya se consultó hace < 24 h (ahorra cuota: 4/min, 500/día)
//   reserved → dominio/IP reservado por RFC (.test, .example, 203.0.113.x...)
//              No puede existir en Internet: consultarlo gastaría cuota.
//   disabled → VT_ENABLED = false
//   none     → el correo no tiene indicadores (se emite igual 1 item para
//              que el flujo continúe: si un nodo devuelve 0 items, los
//              siguientes NO se ejecutan y el webhook nunca respondería)
// ─────────────────────────────────────────────────────────────
const VT_ENABLED = true;    // false = no consultar VirusTotal (útil sin credencial)
const CACHE_HOURS = 24;
const MAX_QUERIES = 6;      // tope por correo para proteger la cuota diaria

const { iocs } = $input.first().json;

const RESERVED_TLDS = ['test', 'example', 'invalid', 'localhost', 'local'];
const isReserved = (h) =>
  RESERVED_TLDS.includes(h.split('.').pop()) ||
  /^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(h) ||      // RFC 5737
  /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h); // privadas

// base64url sin padding (RFC 4648 §5), como pide VirusTotal para /urls/{id}.
// Implementación propia: no dependemos de Buffer/btoa en el sandbox.
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function utf8(s) {
  const out = [];
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return out;
}
function b64url(s) {
  const b = utf8(s);
  let o = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    o += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    if (i + 1 < b.length) o += B64[(n >> 6) & 63];
    if (i + 2 < b.length) o += B64[n & 63];
  }
  return o;
}

// Caché persistente del workflow (solo se guarda en ejecuciones de producción)
const store = $getWorkflowStaticData('global');
store.vtCache = store.vtCache || {};
const now = Date.now();

const indicators = [
  ...iocs.domains.map((d) => ({ kind: 'domain', indicator: d.domain, host: d.domain, vt_path: `domains/${d.domain}` })),
  ...iocs.urls.map((u) => ({ kind: 'url', indicator: u.url, host: u.host, vt_path: `urls/${b64url(u.url)}` })),
];

let queries = 0;
const items = indicators.map((ind) => {
  const cached = store.vtCache[ind.vt_path];
  let status;
  if (isReserved(ind.host)) status = 'reserved';
  else if (!VT_ENABLED) status = 'disabled';
  else if (cached && now - cached.at < CACHE_HOURS * 3600e3) status = 'cached';
  else if (queries < MAX_QUERIES) { status = 'query'; queries++; }
  else status = 'skipped_quota';
  return { json: { ...ind, status, cached_result: status === 'cached' ? cached.result : null } };
});

return items.length ? items : [{ json: { kind: 'none', indicator: null, status: 'none' } }];
