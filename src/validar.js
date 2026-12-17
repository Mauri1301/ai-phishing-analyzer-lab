// ─────────────────────────────────────────────────────────────
// Validar y normalizar  (modo: Run Once for Each Item)
// Entrada : item del Webhook. El correo enviado por POST está en $json.body
// Salida  : { valid:false, errors:[...] }  ó  { valid:true, email:{...} }
// Seguridad: el contenido del correo es DATO NO CONFIABLE. Aquí solo se
//            limpia y recorta; nunca se interpreta como instrucción.
// ─────────────────────────────────────────────────────────────
const raw = $json.body ?? {};
const errors = [];

// Modo de análisis: ?mode=rules | ai | hybrid (por defecto: hybrid)
const MODES = ['rules', 'ai', 'hybrid'];
const mode = ($json.query?.mode ?? 'hybrid').toLowerCase();
if (!MODES.includes(mode)) errors.push(`Modo inválido "${mode}". Usa: ${MODES.join(', ')}`);
// ?notify=false desactiva la alerta de Telegram (evaluaciones masivas)
const notify = String($json.query?.notify ?? 'true').toLowerCase() !== 'false';
const MAX_SUBJECT = 300;
const MAX_BODY = 5000; // limita costo del LLM y superficie de prompt injection

const asText = (v) => (typeof v === 'string' ? v : '');

// Convierte HTML a texto plano. Conserva el href de los enlaces y deja
// visible el texto oculto (display:none), que también debe analizarse.
const clean = (s) => s
  .replace(/<(style|script)[\s\S]*?<\/\1>/gi, ' ')
  .replace(/<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>/gi, ' $1 ')
  .replace(/<br\s*\/?>|<\/p>|<\/div>/gi, '\n')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&nbsp;/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
  .replace(/&quot;/g, '"').replace(/&amp;/g, '&')
  // caracteres invisibles usados para evadir filtros
  .replace(/[​-‏‪-‮⁠-⁤﻿]/g, '')
  .replace(/[ \t]+/g, ' ')
  .replace(/ *\n */g, '\n')
  .replace(/\n{3,}/g, '\n\n')
  .trim();

// "Nombre <usuario@dominio>"  ->  { name, address, domain }
function parseAddress(value) {
  const s = asText(value).trim();
  const m = s.match(/^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/);
  const address = (m ? m[2] : s).trim().toLowerCase();
  const at = address.lastIndexOf('@');
  return {
    name: m ? m[1].trim() : '',
    address,
    domain: at > 0 ? address.slice(at + 1) : '',
  };
}

const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

if (!asText(raw.from)) errors.push('Falta el campo "from"');
if (!asText(raw.subject) && !asText(raw.body)) errors.push('El correo debe tener "subject" o "body"');

const from = parseAddress(raw.from);
if (asText(raw.from) && !EMAIL_RE.test(from.address)) errors.push(`Remitente inválido: ${from.address}`);

const replyTo = asText(raw.reply_to) ? parseAddress(raw.reply_to) : null;
if (replyTo && !EMAIL_RE.test(replyTo.address)) errors.push(`Reply-To inválido: ${replyTo.address}`);

if (errors.length) {
  return { json: { valid: false, errors } };
}

// Antes de limpiar el HTML, guardar pares {texto visible, href} de cada enlace.
// Permite detectar <a href="http://malo.test">https://banco.example</a>
const htmlLinks = [...asText(raw.body).matchAll(/<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)]
  .slice(0, 50)
  .map((m) => ({ href: m[1].trim(), text: clean(m[2]).slice(0, 200) }));

const body = clean(asText(raw.body));

return {
  json: {
    valid: true,
    mode,
    notify,
    email: {
      id: asText(raw.id) || `adhoc-${Date.now()}`,
      from,
      reply_to: replyTo,
      subject: clean(asText(raw.subject)).slice(0, MAX_SUBJECT),
      body: body.slice(0, MAX_BODY),
      body_truncated: body.length > MAX_BODY,
      html_links: htmlLinks,
      received_at: new Date().toISOString(),
    },
  },
};
