// ─────────────────────────────────────────────────────────────
// Formatear alerta  (modo: Run Once for Each Item)
// Construye el mensaje de Telegram (parse_mode HTML).
// Seguridad:
//  · El asunto y el remitente los controla el atacante → se escapa el HTML
//    para que no puedan inyectar formato ni enlaces en la alerta.
//  · Dominios y URLs se "desactivan" (hxxp, [.]) → no son clicables.
// ─────────────────────────────────────────────────────────────
const r = $json;
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const defang = (s) => String(s ?? '').replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

const signals = r.rules.signals.slice(0, 5).map((s) => `• ${esc(s.label)}`).join('\n') || '• (sin señales de reglas)';
const indicators = (r.iocs?.domains ?? []).slice(0, 4).map((d) => `<code>${esc(defang(d.domain))}</code>`).join(', ') || '—';
const aiLine = r.ai?.available
  ? `🤖 IA: ${r.ai.probability}% (${esc(r.ai.verdict)})${r.ai.injection_detected ? ' · ⚠️ intento de manipular a la IA' : ''}`
  : '🤖 IA: no disponible';

const message = [
  `🚨 <b>Phishing Lab: riesgo ALTO</b> (${r.risk.score}/100)`,
  '',
  `<b>ID:</b> ${esc(r.id)} · <b>modo:</b> ${esc(r.mode)}`,
  `<b>De:</b> ${esc(defang(r.email.from.address))}`,
  `<b>Asunto:</b> ${esc(r.email.subject).slice(0, 150)}`,
  `<b>Indicadores:</b> ${indicators}`,
  '',
  '<b>Señales principales:</b>',
  signals,
  aiLine,
  '',
  `<b>Recomendación:</b> ${esc(r.recommendations[0] ?? '')}`,
  '<i>Análisis automático de laboratorio: es una estimación, no una certeza.</i>',
].join('\n');

return { json: { ...r, message } };
