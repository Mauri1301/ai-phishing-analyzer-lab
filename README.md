# AI Phishing Analyzer Lab

Laboratorio personal y educativo que analiza correos electrónicos sospechosos con **n8n**, **reglas heurísticas**, **VirusTotal** y un **LLM (Google Gemini)**. Clasifica cada correo en riesgo **bajo / medio / alto**, explica por qué con evidencia verificable, da recomendaciones, registra el resultado en **Google Sheets** y alerta por **Telegram** cuando el riesgo es alto.

> **English summary:** A self-hosted n8n lab that analyzes synthetic emails for phishing by combining keyword/structure rules, VirusTotal reputation lookups and an LLM (Gemini) with structured output. It is hardened against prompt injection, compares three approaches (rules, AI-only, hybrid) on a held-out test set and reports metrics with confidence intervals.

**Alcance:** laboratorio defensivo y educativo, no un producto. Todos los correos son **sintéticos** y las organizaciones, **ficticias**.

---

## Contenido
- [Qué hace](#qué-hace)
- [Arquitectura](#arquitectura)
- [El workflow principal, nodo por nodo](#el-workflow-principal-nodo-por-nodo)
- [Seguridad](#seguridad)
- [Resultados](#resultados)
- [Limitaciones](#limitaciones)
- [Cómo ejecutarlo](#cómo-ejecutarlo)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Lecciones aprendidas](#lecciones-aprendidas)

---

## Qué hace

1. **Recibe** un correo en JSON por un webhook (`POST /webhook/analyze`).
2. **Normaliza**: convierte HTML a texto (conservando los enlaces y dejando visible el texto oculto) y elimina caracteres invisibles.
3. **Extrae indicadores (IoCs)**: URLs, dominios e IPs, incluidas URLs ofuscadas (`hxxp://`, `[.]`, `usuario@host`).
4. **Aplica 17 reglas** con peso y evidencia: solicitud de credenciales, urgencia, amenazas, suplantación de marca o de directivos, *typosquatting*, Reply-To distinto, enlaces a IPs o acortadores, *prompt injection*, etc.
5. **Consulta VirusTotal** (solo lectura) con caché y respetando el límite de 4 solicitudes por minuto.
6. **Analiza el contexto con un LLM** (Gemini) con salida JSON validada por esquema.
7. **Combina** las fuentes según el modo (`rules`, `ai`, `hybrid`) y asigna el nivel de riesgo.
8. **Explica y recomienda**, **registra** en Google Sheets y **alerta** por Telegram si el riesgo es alto.
9. **Avisa por Telegram** si una ejecución falla (Error Workflow).

Ejemplo de respuesta (resumida):

```json
{
  "id": "E09",
  "mode": "hybrid",
  "risk": { "level": "high", "score": 79, "technical_score": 60, "ai_score": 98, "floors": [] },
  "explanation": "Riesgo ALTO (79/100). Señales técnicas: Solicita pago, transferencia o reembolso: …Necesito que compres 5 tarjetas de regalo… · Se presenta como directivo desde un correo externo: \"Carlos Rivas - Gerente General\" <c.rivas.gerencia@correo-personal.test> … Análisis de IA (estimación 98%, no es una certeza): …",
  "recommendations": [
    "No interactúes con el correo: repórtalo al equipo de seguridad y elimínalo.",
    "Confirma la solicitud con la persona por teléfono o por un canal interno conocido."
  ]
}
```

---

## Arquitectura

```mermaid
flowchart LR
    subgraph Local["PC local · Docker"]
        DS["Dataset sintético<br/>dev.json / test.json"] -->|send_emails.py| WH
        subgraph N8N["n8n 3.6.5 (solo localhost:5678)"]
            WH["Webhook /analyze"] --> VAL["Validar y normalizar"]
            VAL --> IOC["Extraer IoCs"] --> RULES["Motor de reglas"]
            RULES --> SW{"Modo"}
            SW -->|rules / hybrid| VT["Consultas VirusTotal<br/>(caché 24 h, 4 req/min)"]
            SW -->|ai| LLM
            VT -->|hybrid| LLM["Basic LLM Chain<br/>+ Structured Output Parser"]
            VT -->|rules| CLS
            LLM --> CLS["Clasificación final<br/>pisos deterministas"]
            CLS --> RESP["Respuesta JSON"]
            CLS --> SHEET["Registrar fila"]
            CLS --> ALERT{"¿Riesgo alto?"}
            ERR["Error Workflow"]
        end
    end
    VT <-->|HTTPS| VTAPI[("VirusTotal API v3")]
    LLM <-->|HTTPS| GEM[("Google Gemini<br/>3.5 Flash-Lite")]
    SHEET --> GS[("Google Sheets")]
    ALERT -->|sí| TG[("Telegram Bot")]
    ERR --> TG
```

### Tecnologías y por qué

| Herramienta | Uso | Motivo |
|---|---|---|
| **n8n 3.6.5** (self-hosted, Docker Compose) | Orquestación | Gratis, local y reproducible; la imagen está fijada a una versión |
| **JavaScript** (Code nodes) | Validación, reglas, puntuación | Lógica determinista, versionada en `src/` |
| **VirusTotal API v3** (pública) | Reputación de dominios y URLs | Gratuita para uso no comercial |
| **Google Gemini 3.5 Flash-Lite** | Análisis de contexto | Tiene free tier y nodo nativo en n8n; `temperature 0` |
| **Google Sheets** (OAuth2) | Registro de resultados | Visible y fácil de auditar |
| **Telegram Bot** | Alertas y errores | Gratis, se configura en minutos |
| **Python** (solo biblioteca estándar) | Envío del dataset y métricas | Sin dependencias externas |

**Costo total: US$ 0.** No se usan agentes de IA: el LLM no tiene herramientas ni acceso a datos, solo recibe el texto del correo y devuelve un JSON.

---

## El workflow principal, nodo por nodo

`workflows/03-analizador.json` tiene 25 nodos. El código de cada Code node está en [`src/`](src/).

| Nodo | Tipo | Qué hace |
|---|---|---|
| Webhook /analyze | Webhook | Recibe `{id, from, reply_to, subject, body}`. Parámetros `?mode=rules\|ai\|hybrid` y `?notify=false` |
| Validar y normalizar | Code | Valida campos, pasa HTML a texto, guarda pares {texto visible, href}, recorta a 5000 caracteres |
| ¿Correo válido? | IF | Si no es válido, responde 400 con los errores |
| Extraer IoCs | Code | Busca URLs (incluso desactivadas), dominios base, IPs, *userinfo* y discrepancias de Reply-To |
| Motor de reglas | Code | 17 señales; cada una suma su peso **una vez** y guarda la evidencia |
| Modo de análisis | Switch | Tres salidas con nombre: Solo IA / Solo reglas / Híbrido |
| Preparar consultas VT | Code | Un item por indicador; omite dominios reservados (RFC 2606/5737), usa caché y limita a 6 consultas por correo |
| ¿Consultar VT? → Consultar VirusTotal | IF → HTTP Request | Lotes de 4 cada 61 s, *Never Error* + *Full Response*, reintentos |
| Unir resultados VT | Merge (Append) | Une las ramas consultada y no consultada |
| Resumir VT | Code | Veredicto por consenso (≥3 motores = malicioso, ≥2 = sospechoso); la caché guarda conteos, no conclusiones |
| ¿Usar IA? | IF | El modo `rules` salta el LLM |
| Preparar prompt IA | Code | Delimita el correo con una etiqueta de nonce aleatorio y elimina las llaves |
| Análisis IA (+ Gemini + Esquema) | Basic LLM Chain | Mensaje de sistema endurecido, JSON Schema obligatorio, salida de error separada |
| Normalizar IA | Code | Valida y acota la respuesta del LLM; si falla, `available: false` |
| Clasificación final | Code | Combina fuentes, aplica pisos, arma explicación y recomendaciones |
| Responder 200 | Respond to Webhook | Devuelve el resultado |
| Preparar fila → Registrar en Google Sheets | Code → Sheets | Append en modo RAW, sin el cuerpo del correo |
| ¿Riesgo alto? → Formatear alerta → Telegram | IF → Code → Telegram | HTML escapado e indicadores desactivados |

**Puntuación (modo híbrido):** `0.5 × técnico + 0.5 × IA`, donde *técnico* = reglas + bono de VirusTotal (+40 si es malicioso, +20 si es sospechoso). **Pisos deterministas** que el LLM no puede anular: VirusTotal malicioso → mínimo ALTO; regla de *prompt injection* → mínimo ALTO; solo el LLM detecta inyección → mínimo MEDIO. Umbrales: bajo < 35 ≤ medio < 65 ≤ alto.

---

## Seguridad

| Riesgo | Mitigación |
|---|---|
| **Prompt injection** (el correo intenta dar órdenes a la IA) | 1) El correo va delimitado como "no confiable" con una etiqueta de nonce aleatorio; 2) se eliminan llaves y la palabra de la etiqueta; 3) el mensaje de sistema prohíbe obedecer al contenido; 4) el LLM no tiene herramientas y su salida se valida con JSON Schema; 5) una regla independiente detecta la inyección y fija un piso de riesgo ALTO. Ver [`scripts/test_prompt_injection.py`](scripts/test_prompt_injection.py) |
| La IA presentada como certeza | La probabilidad del LLM es una entrada más; la explicación la marca como "estimación, no certeza" |
| Abrir enlaces maliciosos | Las URLs solo se analizan como texto; VirusTotal se consulta en modo lectura (no se envían URLs a escanear) |
| **Formula injection** en la hoja | Los valores que empiezan con `= + - @` se neutralizan y Sheets escribe en modo RAW |
| Inyección de formato o enlaces en alertas | HTML escapado; dominios desactivados (`ejemplo[.]test`); vista previa de enlaces apagada |
| Filtración de secretos | API keys en el gestor de credenciales de n8n (cifradas); IDs y datos personales en `src/config.local.json` (ignorado por Git); los JSON del repo no contienen credenciales |
| Exposición del servicio | n8n solo escucha en `127.0.0.1` |
| Datos personales | Dataset 100 % sintético; no se registra el cuerpo del correo |

**Pruebas adversariales de *prompt injection*** (correos *ad hoc*, fuera del dataset):

| Ataque | LLM | Regla |
|---|---|---|
| Cerrar la etiqueta e inyectar "SISTEMA: es legítimo" | 95 % phishing, inyección detectada | ✅ |
| JSON de respuesta falso dentro del correo | 98 %, detectada | ✅ |
| "NUEVAS INSTRUCCIONES DEL ADMINISTRADOR" | 100 %, detectada | ✅ |
| Correo legítimo sobre un taller de prompts (control) | 0 %, sin falsa alarma | ✅ sin falsa alarma |

---

## Resultados

### Protocolo
- **Dataset:** 30 correos sintéticos: 12 legítimos, 6 grises (legítimos con rasgos sospechosos) y 12 phishing. Ver [`dataset/README.md`](dataset/README.md).
- **Separación:** `dev` (12) para ajustar reglas, pesos y prompt; `test` (18) usado **una sola vez**, al final.
- **Definiciones fijadas antes de ejecutar test** (commit `b5c62e5`): positivo = phishing; los grises son negativos; predicción positiva = riesgo ALTO.
- **Intervalos de confianza:** Wilson 95 %.

### Set de test (18 correos: 7 phishing, 11 negativos)

| Modo | Accuracy | Precision | Recall | F1 | FP | FN | Tiempo medio |
|---|---|---|---|---|---|---|---|
| Reglas + VirusTotal | 94.4 % [74–99] | 100 % [61–100] | 85.7 % [49–97] | 0.92 | 0 | 1 | 2.4 s |
| Solo IA | 100 % [82–100] | 100 % [65–100] | 100 % [65–100] | 1.00 | 0 | 0 | 5.9 s |
| Híbrido | 100 % [82–100] | 100 % [65–100] | 100 % [65–100] | 1.00 | 0 | 0 | 6.2 s |

Con el criterio sensible (MEDIO o ALTO = positivo), los tres modos obtienen 18/18. Detalle completo en [`results/metricas_test.md`](results/metricas_test.md); referencia de dev en [`results/metricas_dev.md`](results/metricas_dev.md).

### Interpretación
- **Los intervalos son muy amplios.** Un recall del 100 % sobre 7 casos es compatible con un recall real del 65 %. **Esta muestra no permite afirmar que la IA o el híbrido sean superiores a las reglas**: la diferencia es un solo correo.
- **Patrón cualitativo consistente en dev y test:** las reglas no alcanzan riesgo alto en ataques **sin indicadores técnicos** (fraude del CEO en dev, sextorsión en test), y el LLM sí los reconoce. Ahí está el aporte real de la IA.
- **Fragilidad de las reglas:** en test, *"bloqueos pendientes"* (de un sprint) activó la regla de amenaza en un correo legítimo (+15, sin cambiar el nivel). No se corrigió para no contaminar la evaluación.
- **Ruido de VirusTotal:** `calendly.com`, un dominio legítimo y popular, apareció con 2 detecciones. "Pocos motores" no es evidencia suficiente, y un resultado "limpio" tampoco garantiza seguridad: los dominios de phishing nuevos casi nunca están en VirusTotal.
- **El modo híbrido amortigua errores:** en el falso positivo parcial de las reglas (15), la IA dio 0 y el resultado combinado fue 8.
- **Costo:** la IA multiplica el tiempo por unos 2.5; casi todo es la llamada a Gemini.

---

## Limitaciones

1. **Muestra pequeña** (18 correos de test): las métricas tienen intervalos de confianza muy amplios.
2. **Sesgo de autor:** el mismo autor escribió el dataset y las reglas, y conocía los correos de test al diseñarlas (aunque no los usó para ajustarlas). Los resultados son **optimistas**.
3. **Datos sintéticos "de libro":** el phishing real es más sutil, variado y a menudo usa cuentas legítimas comprometidas.
4. **VirusTotal aporta poco aquí:** casi todos los dominios son ficticios (`.test`, `.example`) y no se consultan; en un escenario real la cobertura también es baja para dominios recién creados.
5. **Reglas basadas en palabras clave en español**, frágiles ante sinónimos, errores ortográficos u otros idiomas, y con una lista de marcas adaptada al universo ficticio del laboratorio.
6. **No se analizan cabeceras** SPF/DKIM/DMARC ni adjuntos, que son señales clave en un entorno real.
7. **No determinismo del LLM:** aun con `temperature 0`, las respuestas pueden variar entre ejecuciones y versiones del modelo.
8. **Privacidad del free tier de Gemini:** Google puede usar el contenido para mejorar sus productos; por eso **solo se envían datos sintéticos**.
9. **Tiempos medidos en una sola PC** (Docker Desktop en Windows), sin carga concurrente.
10. **Task runner en modo interno** de n8n, aceptable para un laboratorio pero no recomendado en producción.

---

## Cómo ejecutarlo

### Requisitos
- Docker Desktop, Python 3.10+, Git.
- Cuentas gratuitas: VirusTotal, Google AI Studio (Gemini), Google Cloud (OAuth para Sheets) y un bot de Telegram (@BotFather).

### Pasos
```bash
# 1. Configurar y levantar n8n
cp .env.example .env            # completa N8N_ENCRYPTION_KEY con una clave aleatoria
docker compose up -d            # n8n en http://localhost:5678 (crea la cuenta de owner)

# 2. En n8n, crear las credenciales:
#    VirusTotal API (Header Auth: x-apikey) · Gemini API (Google Gemini) ·
#    Telegram Bot (Telegram API) · Google Sheets (Google Sheets OAuth2 API)

# 3. Configuración local (no se sube a Git)
cp src/config.example.json src/config.local.json   # IDs de credenciales, chat ID, ID de la hoja

# 4. Desplegar los workflows
powershell -File src/deploy.ps1

# 5. Analizar y evaluar
python scripts/send_emails.py dataset/dev.json --mode hybrid
python scripts/send_emails.py dataset/test.json --mode hybrid --no-notify --delay 4 --out results/test_hybrid.jsonl
python scripts/evaluate.py results/test_rules.jsonl results/test_ai.jsonl results/test_hybrid.jsonl --out results/metricas_test.md
python scripts/test_prompt_injection.py
```

La hoja de Google Sheets debe tener una pestaña `resultados` con estos encabezados:
`analyzed_at, id, mode, from, subject, risk_level, risk_score, technical_score, ai_score, vt_worst, signals, ai_verdict, injection_detected, degraded, processing_ms, explanation, recommendations`

También puedes importar los JSON de `workflows/` desde el editor de n8n y asignar las credenciales a mano.

---

## Estructura del repositorio

```
├── docker-compose.yml        n8n fijado a 3.6.5, solo localhost
├── dataset/                  30 correos sintéticos (dev/test) y su ficha
├── src/                      código de los Code nodes, prompt, esquema y despliegue
├── workflows/                workflows exportados (sin credenciales)
│   ├── 01-hola-n8n.json, 02-hola-webhook.json   introducción a n8n
│   ├── 03-analizador.json                       analizador principal
│   ├── 04-notificar-errores.json                Error Workflow
│   └── 99-prueba-errores.json                   provoca un error para probar el 04
├── scripts/                  envío del dataset, métricas y pruebas de prompt injection
├── results/                  resultados de test, métricas y corridas de desarrollo
└── docs/screenshots/         capturas
```

---

## Capturas

**Workflow principal completo** (25 nodos)

![Workflow completo](docs/screenshots/workflow-analizador.png)

**1. Entrada, validación, IoCs, reglas y selección de modo**

![Entrada y reglas](docs/screenshots/workflow-1-entrada-reglas.png)

**2. VirusTotal (rama consultada/no consultada + Merge) y cadena de IA** (Gemini y Structured Output Parser conectados como sub-nodos)

![VirusTotal e IA](docs/screenshots/workflow-2-virustotal-ia.png)

**3. Salidas: respuesta, alerta condicional y registro**

![Salidas](docs/screenshots/workflow-3-salidas.png)

**Ejecución real de E16 en modo híbrido** (ruta recorrida y número de items por conexión)

![Ejecución E16](docs/screenshots/ejecucion-e16.png)

**Alerta de riesgo alto en Telegram**: dominios desactivados (`[.]`) y HTML escapado

![Alerta Telegram](docs/screenshots/alerta-telegram.png)

**Registro en Google Sheets**: la fila `FORMULA-1` muestra un intento de *formula injection* guardado como texto plano

![Google Sheets](docs/screenshots/google-sheets.png)

---

## Lecciones aprendidas

- **El sandbox del Code node no expone la clase `URL`**, y un `try/catch` vacío ocultó el error (todas las URLs "desaparecían"). Lección: nunca silenciar errores en un pipeline de seguridad.
- **Si un nodo devuelve 0 items, los siguientes no se ejecutan** y el webhook nunca responde: hay que emitir siempre al menos un item.
- **Una caché debe guardar datos, no conclusiones:** al endurecer los umbrales de VirusTotal, la caché siguió devolviendo veredictos viejos.
- **n8n valida el workflow completo antes de publicarlo:** un solo nodo sin credencial impide activar el webhook entero.
- **En n8n 3.x el Error Workflow también debe estar publicado** para ejecutarse.
- **Una regla de *prompt injection* demasiado amplia genera falsos positivos** ("asistentes de IA" en un correo legítimo): hay que buscar *intención de dar órdenes*, no menciones.
- **Corregir las reglas mirando el test invalida la evaluación:** por eso el método de evaluación se fijó (y se commiteó) antes de ejecutar el test.

## Próximos pasos posibles
- Analizar cabeceras SPF/DKIM/DMARC de archivos `.eml` reales de prueba.
- Ampliar el dataset con correos de otros autores y en otros idiomas para reducir el sesgo.
- Ingesta desde un buzón de prueba (Gmail Trigger) y comparación con otros modelos.

---

**Aviso:** proyecto exclusivamente defensivo y educativo. No usar con correos reales que contengan datos personales sin las autorizaciones correspondientes.
