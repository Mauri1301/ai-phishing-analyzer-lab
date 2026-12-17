// ─────────────────────────────────────────────────────────────
// Resumir VT  (modo: Run Once for All Items)
// Entrada : items del Merge = respuestas HTTP de VirusTotal (status query)
//           + indicadores no consultados (reserved / cached / disabled / none)
// Salida  : 1 item = correo completo + vt:{ results[], worst, queried }
// ─────────────────────────────────────────────────────────────
const base = $('Motor de reglas').first().json;
const prepared = $('Preparar consultas VT').all().map((i) => i.json);
const toQuery = prepared.filter((p) => p.status === 'query');

// Respuestas HTTP: mismo orden que los items que entraron al nodo HTTP.
let responses = [];
try { responses = $('Consultar VirusTotal').all().map((i) => i.json); } catch (e) { /* no se ejecutó */ }

// Una detección aislada (1 motor) es ruido frecuente, sobre todo en dominios
// compartidos como acortadores u hosting. Se exige consenso de motores.
// Se aplica también a resultados de caché: la caché guarda DATOS (conteos),
// no conclusiones, para que cambiar umbrales no deje veredictos obsoletos.
const classify = (malicious, suspicious) =>
  malicious >= 3 ? 'malicious' : (malicious >= 2 || suspicious >= 3) ? 'suspicious' : 'clean';

function verdictFrom(resp) {
  const code = resp.statusCode;
  if (code === 404) return { verdict: 'not_found' };
  if (code === 429) return { verdict: 'rate_limited' };
  if (code !== 200) return { verdict: 'error', detail: `HTTP ${code}` };
  const a = resp.body?.data?.attributes ?? {};
  const s = a.last_analysis_stats ?? {};
  const malicious = s.malicious ?? 0;
  const suspicious = s.suspicious ?? 0;
  return {
    verdict: classify(malicious, suspicious),
    malicious, suspicious, harmless: s.harmless ?? 0, undetected: s.undetected ?? 0,
    reputation: a.reputation ?? null,
  };
}

const store = $getWorkflowStaticData('global');
store.vtCache = store.vtCache || {};

const results = prepared.map((p) => {
  if (p.status === 'query') {
    const resp = responses[toQuery.indexOf(p)] ?? { statusCode: 0 };
    const result = verdictFrom(resp);
    if (['malicious', 'suspicious', 'clean', 'not_found'].includes(result.verdict)) {
      store.vtCache[p.vt_path] = { at: Date.now(), result };   // no se cachean errores
    }
    return { kind: p.kind, indicator: p.indicator, source: 'virustotal', ...result };
  }
  if (p.status === 'cached') {
    const c = p.cached_result;
    const verdict = typeof c.malicious === 'number' ? classify(c.malicious, c.suspicious) : c.verdict;
    return { kind: p.kind, indicator: p.indicator, source: 'cache', ...c, verdict };
  }
  return { kind: p.kind, indicator: p.indicator, source: p.status, verdict: 'not_queried' };
}).filter((r) => r.kind !== 'none');

const rank = { malicious: 3, suspicious: 2, clean: 1 };
const worst = results.reduce((w, r) => ((rank[r.verdict] ?? 0) > (rank[w] ?? 0) ? r.verdict : w), 'unknown');

return [{ json: { ...base, vt: { queried: toQuery.length, worst, results } } }];
