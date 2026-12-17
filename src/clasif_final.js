// ─────────────────────────────────────────────────────────────
// Clasificación final  (modo: Run Once for Each Item)
// Combina las fuentes según el modo y produce el resultado para la persona.
//
//   técnico = reglas + bono VirusTotal              (0-100)
//   IA      = probabilidad estimada por el LLM       (0-100)
//   rules   → score = técnico
//   ai      → score = IA                (si el LLM falla: técnico, "degradado")
//   hybrid  → score = 0.5·técnico + 0.5·IA + pisos de seguridad
//
// Pisos (código determinista, el LLM no puede anularlos):
//   · VirusTotal "malicious"                → mínimo ALTO
//   · regla prompt_injection                → mínimo ALTO
//   · solo el LLM reporta injection         → mínimo MEDIO
// ─────────────────────────────────────────────────────────────
const T = { medium: 35, high: 65 };
const W = { technical: 0.5, ai: 0.5 };
const VT_BONUS = { malicious: 40, suspicious: 20 };

const { mode, rules, email } = $json;
const vt = $json.vt ?? { worst: 'not_used', results: [], queried: 0 };
const ai = $json.ai ?? { available: false, error: 'no usado en este modo' };
const levelOf = (s) => (s >= T.high ? 'high' : s >= T.medium ? 'medium' : 'low');

// ── 1. Puntuación técnica ─────────────────────────────────────
let technical = Math.min(100, rules.score + (VT_BONUS[vt.worst] ?? 0));
if (vt.worst === 'malicious') technical = Math.max(technical, T.high);

// ── 2. Combinación según el modo ──────────────────────────────
let score;
let degraded = false;
const floors = [];
if (mode === 'rules') {
  score = technical;
} else if (mode === 'ai') {
  if (ai.available) score = ai.probability;
  else { score = technical; degraded = true; }
} else {
  if (ai.available) score = Math.round(W.technical * technical + W.ai * ai.probability);
  else { score = technical; degraded = true; }
  const hasRule = (id) => rules.signals.some((s) => s.id === id);
  if (vt.worst === 'malicious' && score < T.high) { score = T.high; floors.push('VirusTotal lo marca como malicioso'); }
  if (hasRule('prompt_injection') && score < T.high) { score = T.high; floors.push('Intenta manipular a sistemas de IA'); }
  if (ai.available && ai.injection_detected && score < T.medium) { score = T.medium; floors.push('La IA detectó un intento de manipulación'); }
}
const level = levelOf(score);

// ── 3. Explicación (verificable: cada razón trae su evidencia) ─
const LEVEL_ES = { high: 'ALTO', medium: 'MEDIO', low: 'BAJO' };
const technicalReasons = mode === 'ai' && !degraded ? [] : [
  ...[...rules.signals].sort((a, b) => b.weight - a.weight).map((s) => `${s.label}: ${s.evidence}`),
  ...vt.results.filter((r) => ['malicious', 'suspicious'].includes(r.verdict))
    .map((r) => `VirusTotal: ${r.indicator} reportado por ${r.malicious} motores antivirus`),
];
const parts = [`Riesgo ${LEVEL_ES[level]} (${score}/100).`];
if (technicalReasons.length) parts.push(`Señales técnicas: ${technicalReasons.slice(0, 5).join(' · ')}.`);
else if (mode !== 'ai') parts.push('No se detectaron señales técnicas relevantes.');
if (ai.available && mode !== 'rules') parts.push(`Análisis de IA (estimación ${ai.probability}%, no es una certeza): ${ai.explanation}`);
if (floors.length) parts.push(`Ajustes de seguridad: ${floors.join('; ')}.`);
if (degraded) parts.push('Nota: la IA no estuvo disponible; se usó solo el análisis técnico.');

// ── 4. Recomendaciones (deterministas primero, luego las de la IA) ─
const REC = {
  credential_request: 'No ingreses usuarios, contraseñas ni datos de tarjeta desde enlaces recibidos por correo.',
  financial_request: 'No realices pagos, transferencias ni compres tarjetas de regalo sin confirmarlo por otro canal.',
  brand_impersonation: 'Ingresa al sitio oficial escribiendo tú mismo la dirección, no desde el enlace del correo.',
  lookalike_domain: 'Revisa con atención el dominio: imita a una organización conocida.',
  executive_impersonation: 'Confirma la solicitud con la persona por teléfono o por un canal interno conocido.',
  reply_to_mismatch: 'No respondas al correo: las respuestas irían a una dirección distinta del remitente.',
  prompt_injection: 'El correo contiene texto diseñado para engañar a sistemas automáticos; trátalo como malicioso.',
  url_ip: 'No abras enlaces que apuntan a direcciones IP.',
  url_userinfo: 'No abras el enlace: oculta su destino real.',
};
const recs = [];
if (level === 'high') recs.push('No interactúes con el correo: repórtalo al equipo de seguridad y elimínalo.');
for (const s of rules.signals) if (REC[s.id]) recs.push(REC[s.id]);
if (ai.available && mode !== 'rules') recs.push(...ai.recommendations);
if (level === 'low') recs.push('No se detectaron señales relevantes; aun así, desconfía de cualquier solicitud inusual de datos o pagos.');
const recommendations = [...new Set(recs)].slice(0, 5);

return {
  json: {
    id: email.id,
    mode,
    notify: $json.notify !== false,
    email: { from: email.from, reply_to: email.reply_to, subject: email.subject },
    risk: { level, score, technical_score: technical, ai_score: ai.available ? ai.probability : null, degraded, floors },
    explanation: parts.join(' '),
    recommendations,
    rules,
    vt,
    ai,
    iocs: $json.iocs,
    analyzed_at: new Date().toISOString(),
    // Tiempo dentro de n8n, desde la validación hasta aquí (sin red ni registro)
    processing_ms: Date.now() - Date.parse(email.received_at),
  },
};
