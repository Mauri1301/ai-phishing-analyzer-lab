// ─────────────────────────────────────────────────────────────
// Formatear error  (modo: Run Once for Each Item)
// Entrada (Error Trigger): { execution:{ id, url, error:{message}, lastNodeExecuted, mode }, workflow:{ id, name } }
// No se incluye el contenido del correo: solo datos técnicos del fallo.
// ─────────────────────────────────────────────────────────────
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const ex = $json.execution ?? {};
const wf = $json.workflow ?? {};

const message = [
  '⚠️ <b>Phishing Lab: falló una ejecución</b>',
  '',
  `<b>Workflow:</b> ${esc(wf.name)}`,
  `<b>Nodo:</b> ${esc(ex.lastNodeExecuted ?? 'desconocido')}`,
  `<b>Error:</b> ${esc(ex.error?.message ?? 'sin mensaje').slice(0, 300)}`,
  `<b>Ejecución:</b> ${esc(ex.id ?? '-')} (${esc(ex.mode ?? '-')})`,
  ex.url ? `<b>Ver:</b> ${esc(ex.url)}` : '',
].filter(Boolean).join('\n');

return { json: { message } };
