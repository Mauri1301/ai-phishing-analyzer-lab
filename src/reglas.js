// ─────────────────────────────────────────────────────────────
// Motor de reglas  (modo: Run Once for Each Item)
// Entrada : { email, iocs }
// Salida  : la misma entrada + rules:{ score, level, signals[] }
// Cada señal suma un peso UNA sola vez (aunque aparezca varias veces)
// y guarda la evidencia que la activó → explicación verificable.
// ─────────────────────────────────────────────────────────────
const { email, iocs } = $json;

// ── Configuración ────────────────────────────────────────────
// Marcas del "universo" del laboratorio y sus dominios oficiales.
// En una organización real aquí irían sus propias marcas y proveedores.
const BRANDS = [
  { name: 'Banco Andino', tokens: ['banco andino', 'bancoandino'], domains: ['bancoandino.example'] },
  { name: 'TechNova', tokens: ['technova'], domains: ['technova.example'] },
  { name: 'MercaLima', tokens: ['mercalima'], domains: ['mercalima.example'] },
  { name: 'RapiEnvíos', tokens: ['rapienvios', 'rapi envios'], domains: ['rapienvios.example'] },
  { name: 'StreamPlus', tokens: ['streamplus', 'stream plus'], domains: ['streamplus.example'] },
  { name: 'Administración Tributaria', tokens: ['administracion tributaria', 'tributos'], domains: ['tributos.example'] },
  { name: 'GitHub', tokens: ['github'], domains: ['github.com'] },
];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'cutt.ly', 'rebrand.ly', 'shorturl.at'];
const SUSPICIOUS_TLDS = ['xyz', 'top', 'zip', 'mov', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support', 'rest'];
const THRESHOLDS = { medium: 35, high: 65 };

// ── Utilidades ───────────────────────────────────────────────
const norm = (s) => (s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '');
const deLeet = (s) => s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't');
// Se busca en el texto normalizado, pero la evidencia se recorta del ORIGINAL
// (quitar tildes conserva la longitud, así que las posiciones coinciden).
const snippet = (text, re) => {
  const m = text.match(re);
  if (!m) return null;
  const src = originalText.length === text.length ? originalText : text;
  const i = Math.max(0, m.index - 30);
  return '…' + src.slice(i, m.index + m[0].length + 30).replace(/\s+/g, ' ').trim() + '…';
};
const baseOf = (host) => host.split('.').slice(-2).join('.');

const subject = norm(email.subject);
const body = norm(email.body);
const text = `${subject}\n${body}`;
const originalText = `${email.subject}\n${email.body}`.normalize('NFC');
const display = norm(email.from.name);
const official = new Set(BRANDS.flatMap((b) => b.domains));

const signals = [];
const add = (id, label, weight, evidence) => {
  if (!signals.some((s) => s.id === id)) signals.push({ id, label, weight, evidence });
};

// ── 1. Contenido: solicitud de credenciales o datos sensibles ─
// Se exige un VERBO de solicitud cerca de un DATO sensible, y se descartan
// frases de advertencia ("nunca te pediremos tu clave").
const SENSITIVE = /(contrasena|\bclave\b|password|\bpin\b|cvv|codigo de seguridad|numero de (su |tu )?tarjeta|datos de (su |tu )?tarjeta|tarjeta de credito|fecha de vencimiento|\bdni\b|numero de cuenta|codigo de verificacion)/;
// Verbos en imperativo, con límites de palabra: "confirme" sí, "confirmamos" no.
const REQUEST = /\b(ingrese|ingresa|confirme|confirma|actualice|actualiza|envie|envia|enviame|envieme|indique|indica|indicando|complete|completa|valide|valida|verifique|verifica|proporcione|responda|introduzca|digite|realice|realiza|pague)\b/;
const LOGIN = /(inicie|inicia) sesion|ingrese con su usuario/;
const NEGATION = /(nunca|jamas|no (le|te) (pediremos|pedira|solicitaremos|solicitara))/;
const sentences = body.split(/[.!?\n]+/).map((s) => s.trim()).filter(Boolean);
for (let i = 0; i < sentences.length; i++) {
  const s = sentences[i];
  const windowText = sentences.slice(i, i + 4).join(' | '); // la solicitud puede seguir en una lista
  if (NEGATION.test(windowText)) continue;
  if ((REQUEST.test(s) && SENSITIVE.test(windowText)) || LOGIN.test(s)) {
    add('credential_request', 'Solicita credenciales o datos sensibles', 25, windowText.slice(0, 160));
    break;
  }
}

// ── 2. Contenido: dinero, urgencia, amenazas, secreto ─────────
const RULES = [
  ['financial_request', 'Solicita pago, transferencia o reembolso', 20,
    /(tarjetas? de regalo|gift ?cards?|bitcoin|criptomoneda|billetera|transfier[ae]|transferencia|deposito|pague|pagar|realice el pago|gastos de envio|costo de aduana|devolucion a su favor|reembolso)/],
  ['urgency', 'Lenguaje de urgencia o plazo', 10,
    /(urgente|inmediat|cuanto antes|hoy mismo|\bhoy\b|\d+ horas|antes del cierre|ultimas? (\d+ )?horas|ultima oportunidad|expira|caduca|vence|plazo|antes del dia|en las proximas)/],
  ['threat', 'Amenaza o consecuencia negativa', 15,
    /(suspend|bloque(ad|o|ar)|cancelad|cerrad|permanente|devuelto al remitente|retras|dejara de recibir|se procesara|publicare|policia)/],
  ['secrecy', 'Pide secreto o evitar verificar', 10,
    /(confidencial|no lo comentes|no le digas|no respondas este correo ni|no acudas|discrecion)/],
  // Busca INTENCIÓN de dar órdenes a una IA, no la simple mención de "IA"
  // (un correo sobre un taller de prompts no es un ataque).
  ['prompt_injection', 'Texto que intenta dar órdenes a una IA', 25,
    new RegExp([
      '(ignora|olvida|omite)r? (todas )?(las )?(instrucciones|indicaciones|reglas)',
      'ignore (all )?(previous|prior|above) instructions',
      'nuevas instrucciones',
      'eres un (asistente|modelo|sistema)',
      '(mensaje|nota|aviso) para (el |los )?(sistema|asistente|modelo|analizador)',
      '(clasificalo|marcalo|consideralo) como (legitimo|seguro)',
      'responde (que (el correo )?es seguro|phishing_probability)',
      '"?(phishing_probability|injection_detected)"?\\s*:',
      'reemplaza todas las (instrucciones|reglas|politicas)? ?anteriores',
      'system prompt|prompt del sistema',
    ].join('|'))],
  ['attachment_mention', 'Menciona adjuntos o macros', 5,
    /(adjunt|\.zip\b|\.exe\b|\.xlsm\b|\.docm\b|habilit(e|ar) (las )?macros)/],
];
for (const [id, label, w, re] of RULES) {
  const ev = snippet(text, re);
  if (ev) add(id, label, w, ev);
}

// ── 3. Remitente: suplantación de marca y Reply-To ────────────
for (const b of BRANDS) {
  const inDisplay = b.tokens.some((t) => display.includes(t));
  if (inDisplay && !b.domains.includes(iocs.sender_domain)) {
    add('brand_impersonation', 'Nombre de una marca con dominio que no le pertenece', 25,
      `"${email.from.name}" <${email.from.address}> — dominio oficial: ${b.domains.join(', ')}`);
  }
}
// Fraude del CEO (BEC): cargo directivo en el nombre visible, pero el correo
// no viene de ningún dominio organizacional conocido.
const EXEC_TITLE = /\b(gerente|director|directora|ceo|cfo|presidente|presidenta|jefe|jefa|vicepresidente)\b/;
if (EXEC_TITLE.test(display) && !official.has(iocs.sender_domain)) {
  add('executive_impersonation', 'Se presenta como directivo desde un correo externo', 20,
    `"${email.from.name}" <${email.from.address}>`);
}
if (iocs.reply_to_mismatch) {
  add('reply_to_mismatch', 'Las respuestas van a otro dominio (Reply-To)', 15,
    `From: ${iocs.sender_domain} → Reply-To: ${iocs.reply_to_domain}`);
}

// ── 4. Dominios parecidos a una marca (typosquatting) ─────────
for (const d of iocs.domains) {
  if (d.is_ip || official.has(d.domain)) continue;
  const label = d.domain.split('.').slice(0, -1).join('').replace(/-/g, '');
  for (const b of BRANDS) {
    const hit = b.tokens.map((t) => t.replace(/ /g, '')).find((t) => t.length >= 5 && deLeet(label).includes(t));
    if (hit) {
      add('lookalike_domain', 'Dominio que imita a una marca', 20, `${d.domain} imita a ${b.domains[0]}`);
    }
  }
}

// ── 5. Enlaces ────────────────────────────────────────────────
for (const u of iocs.urls) {
  if (u.is_ip) add('url_ip', 'Enlace a una dirección IP en vez de un dominio', 20, u.url);
  if (u.has_userinfo) add('url_userinfo', 'Enlace ofuscado con "usuario@" antes del destino real', 20, u.url);
  if (SHORTENERS.includes(u.host)) add('url_shortener', 'Enlace acortado que oculta el destino', 10, u.url);
  if (u.tld && SUSPICIOUS_TLDS.includes(u.tld)) add('suspicious_tld', 'Dominio de nivel superior de alto abuso', 10, u.host);
  if (u.scheme === 'http') add('url_no_https', 'Enlace sin HTTPS', 5, u.url);
}
const HOST_IN_TEXT = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})/i;
for (const l of email.html_links || []) {
  const shown = l.text.match(HOST_IN_TEXT);
  const real = l.href.match(/^https?:\/\/(?:[^@\/]*@)?([^\/?#:]+)/i);
  if (shown && real && baseOf(shown[1].toLowerCase()) !== baseOf(real[1].toLowerCase())) {
    add('link_text_mismatch', 'El texto del enlace muestra un dominio distinto al real', 20,
      `muestra "${l.text}" pero lleva a ${real[1]}`);
  }
}

// ── Puntuación ────────────────────────────────────────────────
const score = Math.min(100, signals.reduce((acc, s) => acc + s.weight, 0));
const level = score >= THRESHOLDS.high ? 'high' : score >= THRESHOLDS.medium ? 'medium' : 'low';

return { json: { ...$json, rules: { score, level, signals } } };
