# Métricas de evaluación

Clase positiva = phishing. Correos grises (`suspicious`) cuentan como negativos. Entre corchetes: intervalo de confianza Wilson 95 %.

## Predicción positiva = riesgo ALTO (criterio principal)

| Modo | Accuracy | Precision | Recall | F1 | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|---|
| rules | 91.7% [65–99%] | 100.0% [51–100%] | 80.0% [38–96%] | 0.89 | 4 | 0 | 7 | 1 |
| ai | 100.0% [76–100%] | 100.0% [57–100%] | 100.0% [57–100%] | 1.00 | 5 | 0 | 7 | 0 |
| hybrid | 100.0% [76–100%] | 100.0% [57–100%] | 100.0% [57–100%] | 1.00 | 5 | 0 | 7 | 0 |

- **rules**: falsos positivos: ninguno; falsos negativos: E09 (medium)
- **ai**: falsos positivos: ninguno; falsos negativos: ninguno
- **hybrid**: falsos positivos: ninguno; falsos negativos: ninguno

## Predicción positiva = riesgo MEDIO o ALTO (criterio sensible)

| Modo | Accuracy | Precision | Recall | F1 | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|---|
| rules | 100.0% [76–100%] | 100.0% [57–100%] | 100.0% [57–100%] | 1.00 | 5 | 0 | 7 | 0 |
| ai | 100.0% [76–100%] | 100.0% [57–100%] | 100.0% [57–100%] | 1.00 | 5 | 0 | 7 | 0 |
| hybrid | 100.0% [76–100%] | 100.0% [57–100%] | 100.0% [57–100%] | 1.00 | 5 | 0 | 7 | 0 |

- **rules**: falsos positivos: ninguno; falsos negativos: ninguno
- **ai**: falsos positivos: ninguno; falsos negativos: ninguno
- **hybrid**: falsos positivos: ninguno; falsos negativos: ninguno

## Tiempo de procesamiento

| Modo | Promedio (cliente) | Mediana (cliente) | Promedio dentro de n8n |
|---|---|---|---|
| rules | 2.38 s | 2.24 s | - |
| ai | 4.08 s | 3.79 s | - |
| hybrid | 4.48 s | 3.94 s | - |

## Distribución de niveles por etiqueta real

**rules**

| Etiqueta | low | medium | high |
|---|---|---|---|
| legitimate | 5 | 0 | 0 |
| suspicious | 2 | 0 | 0 |
| phishing | 0 | 1 | 4 |

**ai**

| Etiqueta | low | medium | high |
|---|---|---|---|
| legitimate | 5 | 0 | 0 |
| suspicious | 2 | 0 | 0 |
| phishing | 0 | 0 | 5 |

**hybrid**

| Etiqueta | low | medium | high |
|---|---|---|---|
| legitimate | 5 | 0 | 0 |
| suspicious | 2 | 0 | 0 |
| phishing | 0 | 0 | 5 |
