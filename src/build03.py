"""Genera workflows/03-analizador.json a partir de los .js/.txt/.json de esta carpeta.

Uso: python build03.py <salida.json> [config.json]
config.json (NO va al repo): {"vt": {"id","name"}, "gemini": {"id","name"},
                              "telegram": {"id","name"}, "telegram_chat_id": "...",
                              "sheets": {"id","name"}, "sheet_id": "..."}
Sin config, se genera la versión "pública" sin IDs de credenciales ni datos personales.
"""
import json, pathlib, sys

here = pathlib.Path(__file__).parent
out = pathlib.Path(sys.argv[1])
cfg = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")) if len(sys.argv) > 2 else {}

def nid(n):
    return f"c3000000-0000-4000-8000-{n:012d}"

def creds(key, cred_type):
    return {"credentials": {cred_type: cfg[key]}} if key in cfg else {}

def code(n, name, file, pos, mode="runOnceForEachItem"):
    return {"parameters": {"mode": mode, "jsCode": (here / file).read_text(encoding="utf-8")},
            "id": nid(n), "name": name, "type": "n8n-nodes-base.code", "typeVersion": 2, "position": pos}

def cond(n, left, op, right=""):
    return {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2},
            "conditions": [{"id": f"cond-{n}", "leftValue": left, "rightValue": right, "operator": op}],
            "combinator": "and"}

def if_node(n, name, left, op, right, pos):
    return {"parameters": {"conditions": cond(n, left, op, right), "options": {}},
            "id": nid(n), "name": name, "type": "n8n-nodes-base.if", "typeVersion": 2.2, "position": pos}

STR_EQ = {"type": "string", "operation": "equals"}

def to(*targets):
    """to(["A"], ["B","C"]) -> salida 0 va a A; salida 1 va a B y C."""
    return {"main": [[{"node": t, "type": "main", "index": 0} for t in group] for group in targets]}

nodes = [
    {"parameters": {"httpMethod": "POST", "path": "analyze", "responseMode": "responseNode", "options": {}},
     "id": nid(1), "name": "Webhook /analyze", "type": "n8n-nodes-base.webhook", "typeVersion": 2,
     "position": [0, 0], "webhookId": "c3000000-0000-4000-8000-0000000000aa"},
    code(2, "Validar y normalizar", "validar.js", [220, 0]),
    if_node(3, "¿Correo válido?", "={{ $json.valid }}", {"type": "boolean", "operation": "true", "singleValue": True}, "", [440, 0]),
    {"parameters": {"respondWith": "json", "responseBody": "={{ { \"valid\": false, \"errors\": $json.errors } }}",
                    "options": {"responseCode": 400}},
     "id": nid(13), "name": "Responder 400", "type": "n8n-nodes-base.respondToWebhook", "typeVersion": 1.1, "position": [660, 160]},
    code(4, "Extraer IoCs", "iocs.js", [660, -100]),
    code(5, "Motor de reglas", "reglas.js", [880, -100]),
    {"parameters": {"rules": {"values": [
        {"conditions": cond(21, "={{ $json.mode }}", STR_EQ, "ai"), "renameOutput": True, "outputKey": "Solo IA"},
        {"conditions": cond(22, "={{ $json.mode }}", STR_EQ, "rules"), "renameOutput": True, "outputKey": "Solo reglas"},
        {"conditions": cond(23, "={{ $json.mode }}", STR_EQ, "hybrid"), "renameOutput": True, "outputKey": "Híbrido"},
    ]}, "options": {}},
     "id": nid(20), "name": "Modo de análisis", "type": "n8n-nodes-base.switch", "typeVersion": 3.2, "position": [1100, -100]},
    code(6, "Preparar consultas VT", "vt_preparar.js", [1340, -260], mode="runOnceForAllItems"),
    if_node(7, "¿Consultar VT?", "={{ $json.status }}", STR_EQ, "query", [1560, -260]),
    {"parameters": {
        "url": "=https://www.virustotal.com/api/v3/{{ $json.vt_path }}",
        "authentication": "genericCredentialType", "genericAuthType": "httpHeaderAuth",
        "options": {"batching": {"batch": {"batchSize": 4, "batchInterval": 61000}},
                    "response": {"response": {"fullResponse": True, "neverError": True}}, "timeout": 20000}},
     "id": nid(8), "name": "Consultar VirusTotal", "type": "n8n-nodes-base.httpRequest", "typeVersion": 4.2,
     "position": [1780, -380], "retryOnFail": True, "maxTries": 3, "waitBetweenTries": 5000,
     **creds("vt", "httpHeaderAuth")},
    {"parameters": {}, "id": nid(9), "name": "Unir resultados VT", "type": "n8n-nodes-base.merge",
     "typeVersion": 3, "position": [2000, -260]},
    code(10, "Resumir VT", "vt_resumir.js", [2220, -260], mode="runOnceForAllItems"),
    if_node(24, "¿Usar IA?", "={{ $json.mode }}", {"type": "string", "operation": "notEquals"}, "rules", [2440, -260]),
    code(14, "Preparar prompt IA", "ia_prompt.js", [2660, -60]),
    {"parameters": {
        "promptType": "define", "text": "={{ $json.llm_prompt }}", "hasOutputParser": True,
        "messages": {"messageValues": [{"type": "SystemMessagePromptTemplate",
                                        "message": (here / "ia_system.txt").read_text(encoding="utf-8").strip()}]}},
     "id": nid(15), "name": "Análisis IA", "type": "@n8n/n8n-nodes-langchain.chainLlm", "typeVersion": 1.9,
     "position": [2880, -60], "retryOnFail": True, "maxTries": 3, "waitBetweenTries": 5000,
     "onError": "continueErrorOutput"},
    {"parameters": {"modelName": "models/gemini-3.5-flash-lite", "options": {"temperature": 0}},
     "id": nid(16), "name": "Gemini", "type": "@n8n/n8n-nodes-langchain.lmChatGoogleGemini", "typeVersion": 1.2,
     "position": [2800, 160], **creds("gemini", "googlePalmApi")},
    {"parameters": {"schemaType": "manual", "inputSchema": (here / "ia_schema.json").read_text(encoding="utf-8")},
     "id": nid(17), "name": "Esquema de salida IA", "type": "@n8n/n8n-nodes-langchain.outputParserStructured",
     "typeVersion": 1.3, "position": [3000, 160]},
    code(18, "Normalizar IA", "ia_normalizar.js", [3160, -60]),
    code(11, "Clasificación final", "clasif_final.js", [3400, -260]),
    {"parameters": {"respondWith": "firstIncomingItem", "options": {}},
     "id": nid(12), "name": "Responder 200", "type": "n8n-nodes-base.respondToWebhook", "typeVersion": 1.1,
     "position": [3640, -400]},
]

connections = {
    "Webhook /analyze": to(["Validar y normalizar"]),
    "Validar y normalizar": to(["¿Correo válido?"]),
    "¿Correo válido?": to(["Extraer IoCs"], ["Responder 400"]),
    "Extraer IoCs": to(["Motor de reglas"]),
    "Motor de reglas": to(["Modo de análisis"]),
    "Modo de análisis": to(["Preparar prompt IA"], ["Preparar consultas VT"], ["Preparar consultas VT"]),
    "Preparar consultas VT": to(["¿Consultar VT?"]),
    "¿Consultar VT?": {"main": [
        [{"node": "Consultar VirusTotal", "type": "main", "index": 0}],
        [{"node": "Unir resultados VT", "type": "main", "index": 1}],
    ]},
    "Consultar VirusTotal": to(["Unir resultados VT"]),
    "Unir resultados VT": to(["Resumir VT"]),
    "Resumir VT": to(["¿Usar IA?"]),
    "¿Usar IA?": to(["Preparar prompt IA"], ["Clasificación final"]),
    "Preparar prompt IA": to(["Análisis IA"]),
    "Análisis IA": to(["Normalizar IA"], ["Normalizar IA"]),  # 0 = éxito, 1 = error
    "Gemini": {"ai_languageModel": [[{"node": "Análisis IA", "type": "ai_languageModel", "index": 0}]]},
    "Esquema de salida IA": {"ai_outputParser": [[{"node": "Análisis IA", "type": "ai_outputParser", "index": 0}]]},
    "Normalizar IA": to(["Clasificación final"]),
    "Clasificación final": to(["Responder 200"]),
}

# ── Fase 5: alerta por Telegram si el riesgo es alto ─────────────
# n8n no publica un workflow con nodos sin credencial: en el despliegue local
# solo se agregan si la credencial existe. La versión pública siempre los trae.
if not cfg or "telegram" in cfg:
  nodes += [
    if_node(30, "¿Riesgo alto?", "={{ $json.risk.level === 'high' && $json.notify }}",
            {"type": "boolean", "operation": "true", "singleValue": True}, "", [3640, -160]),
    code(31, "Formatear alerta", "alerta.js", [3860, -260]),
    {"parameters": {
        "chatId": cfg.get("telegram_chat_id", "TU_CHAT_ID"),
        "text": "={{ $json.message }}",
        "additionalFields": {"appendAttribution": False, "parse_mode": "HTML", "disable_web_page_preview": True}},
     "id": nid(32), "name": "Enviar alerta Telegram", "type": "n8n-nodes-base.telegram", "typeVersion": 1.2,
     "position": [4080, -260], "retryOnFail": True, "maxTries": 2, "waitBetweenTries": 3000,
     "onError": "continueRegularOutput", **creds("telegram", "telegramApi")},
  ]
  connections["Clasificación final"] = to(["Responder 200", "¿Riesgo alto?"])
  connections["¿Riesgo alto?"] = to(["Formatear alerta"])
  connections["Formatear alerta"] = to(["Enviar alerta Telegram"])

# ── Fase 5: registro en Google Sheets ────────────────────────────
if not cfg or "sheets" in cfg:
  nodes += [
    code(40, "Preparar fila", "fila_sheets.js", [3860, 0]),
    {"parameters": {
        "authentication": "oAuth2", "resource": "sheet", "operation": "append",
        "documentId": {"__rl": True, "value": cfg.get("sheet_id", "TU_SHEET_ID"), "mode": "id"},
        "sheetName": {"__rl": True, "value": "resultados", "mode": "name"},
        "columns": {"mappingMode": "autoMapInputData", "value": {}, "matchingColumns": [], "schema": []},
        "options": {"cellFormat": "RAW"}},
     "id": nid(41), "name": "Registrar en Google Sheets", "type": "n8n-nodes-base.googleSheets", "typeVersion": 4.7,
     "position": [4080, 0], "retryOnFail": True, "maxTries": 2, "waitBetweenTries": 3000,
     "onError": "continueRegularOutput", **creds("sheets", "googleSheetsOAuth2Api")},
  ]
  connections["Clasificación final"]["main"][0].append({"node": "Preparar fila", "type": "main", "index": 0})
  connections["Preparar fila"] = to(["Registrar en Google Sheets"])

wf = {"id": "PhLab03Analyze0", "name": "03 - Analizador de correos", "nodes": nodes, "connections": connections,
      # Si una ejecución falla, n8n ejecuta el workflow 04 (aviso por Telegram)
      "settings": {"executionOrder": "v1", "errorWorkflow": "PhLab04ErrorNt0"}, "pinData": {}, "active": False}
out.write_text(json.dumps(wf, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print("ok", out)
