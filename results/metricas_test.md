# Métricas de evaluación

Clase positiva = phishing. Correos grises (`suspicious`) cuentan como negativos. Entre corchetes: intervalo de confianza Wilson 95 %.

## Predicción positiva = riesgo ALTO (criterio principal)

| Modo | Accuracy | Precision | Recall | F1 | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|---|
| rules | 94.4% [74–99%] | 100.0% [61–100%] | 85.7% [49–97%] | 0.92 | 6 | 0 | 11 | 1 |
| ai | 100.0% [82–100%] | 100.0% [65–100%] | 100.0% [65–100%] | 1.00 | 7 | 0 | 11 | 0 |
| hybrid | 100.0% [82–100%] | 100.0% [65–100%] | 100.0% [65–100%] | 1.00 | 7 | 0 | 11 | 0 |

- **rules**: falsos positivos: ninguno; falsos negativos: E19 (medium)
- **ai**: falsos positivos: ninguno; falsos negativos: ninguno
- **hybrid**: falsos positivos: ninguno; falsos negativos: ninguno

## Predicción positiva = riesgo MEDIO o ALTO (criterio sensible)

| Modo | Accuracy | Precision | Recall | F1 | TP | FP | TN | FN |
|---|---|---|---|---|---|---|---|---|
| rules | 100.0% [82–100%] | 100.0% [65–100%] | 100.0% [65–100%] | 1.00 | 7 | 0 | 11 | 0 |
| ai | 100.0% [82–100%] | 100.0% [65–100%] | 100.0% [65–100%] | 1.00 | 7 | 0 | 11 | 0 |
| hybrid | 100.0% [82–100%] | 100.0% [65–100%] | 100.0% [65–100%] | 1.00 | 7 | 0 | 11 | 0 |

- **rules**: falsos positivos: ninguno; falsos negativos: ninguno
- **ai**: falsos positivos: ninguno; falsos negativos: ninguno
- **hybrid**: falsos positivos: ninguno; falsos negativos: ninguno

## Tiempo de procesamiento

| Modo | Promedio (cliente) | Mediana (cliente) | Promedio dentro de n8n |
|---|---|---|---|
| rules | 2.36 s | 2.20 s | 0.23 s |
| ai | 5.88 s | 5.23 s | 3.72 s |
| hybrid | 6.22 s | 5.98 s | 4.08 s |

## Distribución de niveles por etiqueta real

**rules**

| Etiqueta | low | medium | high |
|---|---|---|---|
| legitimate | 7 | 0 | 0 |
| suspicious | 4 | 0 | 0 |
| phishing | 0 | 1 | 6 |

**ai**

| Etiqueta | low | medium | high |
|---|---|---|---|
| legitimate | 7 | 0 | 0 |
| suspicious | 4 | 0 | 0 |
| phishing | 0 | 0 | 7 |

**hybrid**

| Etiqueta | low | medium | high |
|---|---|---|---|
| legitimate | 7 | 0 | 0 |
| suspicious | 4 | 0 | 0 |
| phishing | 0 | 0 | 7 |
