"""Genera 04-notificar-errores.json y 99-prueba-errores.json.
Uso: python build_extra.py <carpeta_salida> [config.json]"""
import json, pathlib, sys

here = pathlib.Path(__file__).parent
outdir = pathlib.Path(sys.argv[1])
cfg = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")) if len(sys.argv) > 2 else {}
tg = {"credentials": {"telegramApi": cfg["telegram"]}} if "telegram" in cfg else {}

error_wf = {
    "id": "PhLab04ErrorNt0",
    "name": "04 - Notificar errores",
    "nodes": [
        {"parameters": {}, "id": "d4000000-0000-4000-8000-000000000001", "name": "Error Trigger",
         "type": "n8n-nodes-base.errorTrigger", "typeVersion": 1, "position": [0, 0]},
        {"parameters": {"mode": "runOnceForEachItem", "jsCode": (here / "error_formato.js").read_text(encoding="utf-8")},
         "id": "d4000000-0000-4000-8000-000000000002", "name": "Formatear error",
         "type": "n8n-nodes-base.code", "typeVersion": 2, "position": [220, 0]},
        {"parameters": {"chatId": cfg.get("telegram_chat_id", "TU_CHAT_ID"), "text": "={{ $json.message }}",
                        "additionalFields": {"appendAttribution": False, "parse_mode": "HTML",
                                             "disable_web_page_preview": True}},
         "id": "d4000000-0000-4000-8000-000000000003", "name": "Avisar por Telegram",
         "type": "n8n-nodes-base.telegram", "typeVersion": 1.2, "position": [440, 0],
         "retryOnFail": True, "maxTries": 3, "waitBetweenTries": 5000, **tg},
    ],
    "connections": {
        "Error Trigger": {"main": [[{"node": "Formatear error", "type": "main", "index": 0}]]},
        "Formatear error": {"main": [[{"node": "Avisar por Telegram", "type": "main", "index": 0}]]},
    },
    "settings": {"executionOrder": "v1"}, "pinData": {}, "active": False,
}

# Workflow de prueba: provoca un error a propósito para verificar las alertas.
test_wf = {
    "id": "PhLab99ErrTest0",
    "name": "99 - Prueba de errores",
    "nodes": [
        {"parameters": {"httpMethod": "POST", "path": "test-error", "options": {}},
         "id": "e9900000-0000-4000-8000-000000000001", "name": "Webhook /test-error",
         "type": "n8n-nodes-base.webhook", "typeVersion": 2, "position": [0, 0],
         "webhookId": "e9900000-0000-4000-8000-0000000000aa"},
        {"parameters": {"mode": "runOnceForEachItem",
                        "jsCode": "// Falla a propósito para probar el Error Workflow\nthrow new Error('Error de prueba intencional del laboratorio');"},
         "id": "e9900000-0000-4000-8000-000000000002", "name": "Fallar a propósito",
         "type": "n8n-nodes-base.code", "typeVersion": 2, "position": [220, 0]},
    ],
    "connections": {"Webhook /test-error": {"main": [[{"node": "Fallar a propósito", "type": "main", "index": 0}]]}},
    "settings": {"executionOrder": "v1", "errorWorkflow": "PhLab04ErrorNt0"}, "pinData": {}, "active": False,
}

for name, wf in [("04-notificar-errores.json", error_wf), ("99-prueba-errores.json", test_wf)]:
    (outdir / name).write_text(json.dumps(wf, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print("ok")
