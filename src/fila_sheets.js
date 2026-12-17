// ─────────────────────────────────────────────────────────────
// Preparar fila  (modo: Run Once for Each Item)
// Aplana el resultado en una fila cuyas claves coinciden EXACTAMENTE con
// los encabezados de la hoja (el nodo Sheets usa "Map Automatically").
// Minimización de datos: no se guarda el cuerpo del correo.
// Seguridad: el asunto y el remitente los controla el atacante. Si empiezan
// con = + - @ una hoja de cálculo podría interpretarlos como FÓRMULA
// ("CSV/formula injection"). Se neutralizan con un apóstrofo, y además el
// nodo Sheets escribe en modo RAW.
// ─────────────────────────────────────────────────────────────
const r = $json;
const safe = (v) => {
  const s = String(v ?? '');
  return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
};

return {
  json: {
    analyzed_at: r.analyzed_at,
    id: safe(r.id),
    mode: r.mode,
    from: safe(r.email.from.address),
    subject: safe(r.email.subject).slice(0, 300),
    risk_level: r.risk.level,
    risk_score: r.risk.score,
    technical_score: r.risk.technical_score,
    ai_score: r.risk.ai_score ?? '',
    vt_worst: r.vt.worst,
    signals: r.rules.signals.map((s) => s.id).join(', '),
    ai_verdict: r.ai.available ? r.ai.verdict : 'N/D',
    injection_detected: Boolean(r.ai.injection_detected) || r.rules.signals.some((s) => s.id === 'prompt_injection'),
    degraded: r.risk.degraded,
    processing_ms: r.processing_ms,
    explanation: safe(r.explanation).slice(0, 2000),
    recommendations: safe(r.recommendations.join(' | ')).slice(0, 1000),
  },
};
