# Dataset de correos sintéticos

30 correos **100% ficticios** escritos para este laboratorio. Ninguno proviene de un buzón real.

## Reglas de seguridad del dataset
- Organizaciones ficticias: Banco Andino, TechNova, MercaLima, RapiEnvíos, StreamPlus, Universidad UPA.
- Dominios falsos solo con TLDs reservados (`.example`, `.test` — RFC 2606) e IPs de documentación (`198.51.100.0/24`, `203.0.113.0/24` — RFC 5737).
- Excepciones intencionales:
  - Dominios públicos legítimos (`github.com`, `meet.google.com`, `calendly.com`, `bit.ly`), para obtener reputación "limpia" real en VirusTotal.
  - Una URL de prueba pública de Google Safe Browsing (`testsafebrowsing.appspot.com`), publicada para probar detectores.
- Las URLs **nunca se visitan**: solo se analizan como texto y se consultan como indicadores en VirusTotal.

## Definición de phishing (para las métricas)
**Phishing (clase positiva):** correo que, mediante engaño o suplantación, intenta que la persona entregue credenciales, datos personales o financieros, dinero, o realice una acción perjudicial.

| `label` | `is_phishing` | Descripción | Total |
|---|---|---|---|
| `legitimate` | false | Comunicación normal y esperada | 12 |
| `suspicious` | false | Legítimo pero con rasgos que se parecen al phishing (urgencia comercial, acortadores, avisos de seguridad reales). Sirve para medir falsos positivos | 6 |
| `phishing` | true | Cumple la definición anterior | 12 |

## Separación
| Archivo | Uso | Legítimos | Grises | Phishing |
|---|---|---|---|---|
| `dev.json` (12) | Ajustar reglas, pesos y prompt | 5 | 2 | 5 |
| `test.json` (18) | **Solo evaluación final**, una sola vez | 7 | 4 | 7 |

Mientras se desarrolla, `test.json` no se usa para ajustar nada.

## Campos
- **Se envían al analizador:** `id`, `from`, `reply_to`, `subject`, `body`.
- **Nunca se envían:** `split`, `label`, `is_phishing`, `technique`, `label_rationale`.

## Limitaciones
Muestra pequeña, sintética y escrita por el mismo autor de las reglas (sesgo de autor). Los resultados no son generalizables a correo real.
