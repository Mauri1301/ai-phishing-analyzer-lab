// ─────────────────────────────────────────────────────────────
// Normalizar IA  (modo: Run Once for Each Item)
// Recibe la salida del LLM (rama de éxito) o el error (rama de error).
// Valida y acota la respuesta: el LLM es una fuente más, NO confiable por
// defecto. Si falla, el análisis continúa solo con reglas + VirusTotal.
// ─────────────────────────────────────────────────────────────
const base = $('Preparar prompt IA').first().json;
const { llm_prompt, ...rest } = base;   // el prompt no se devuelve en la respuesta

const out = $json.output;
let ai;
if (out && typeof out === 'object') {
  const VERDICTS = ['phishing', 'sospechoso', 'legitimo'];
  const p = Math.max(0, Math.min(100, Math.round(Number(out.phishing_probability) || 0)));
  ai = {
    available: true,
    model: 'gemini-3.5-flash-lite',
    probability: p,
    level: p >= 65 ? 'high' : p >= 35 ? 'medium' : 'low',
    verdict: VERDICTS.includes(out.verdict) ? out.verdict : 'sospechoso',
    tactics: Array.isArray(out.tactics) ? out.tactics.slice(0, 10) : [],
    injection_detected: out.injection_detected === true,
    explanation: String(out.explanation ?? '').slice(0, 800),
    recommendations: (Array.isArray(out.recommendations) ? out.recommendations : []).slice(0, 4).map((r) => String(r).slice(0, 200)),
    confidence: out.confidence ?? 'baja',
  };
} else {
  ai = { available: false, error: String($json.error ?? $json.message ?? 'Sin respuesta del modelo').slice(0, 300) };
}

return { json: { ...rest, ai } };
