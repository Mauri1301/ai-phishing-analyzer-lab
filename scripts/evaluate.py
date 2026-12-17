"""Calcula las métricas de evaluación a partir de los resultados de send_emails.py.

Definiciones (fijadas ANTES de ejecutar el set de test):
  · Clase positiva  = phishing (is_phishing = true en el dataset).
    Los correos "suspicious" (grises) son NEGATIVOS: legítimos con rasgos parecidos.
  · Predicción positiva (principal)  = riesgo "high".
  · Predicción positiva (secundaria) = riesgo "medium" o "high" (más sensible).
  · Intervalos de confianza: Wilson 95 %, para mostrar la incertidumbre de una muestra pequeña.

Uso:
    python scripts/evaluate.py results/test_rules.jsonl results/test_ai.jsonl results/test_hybrid.jsonl \
        --out results/metricas_test.md
"""
import argparse
import json
import math
import pathlib
import statistics


def load(path: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    den = 1 + z * z / n
    center = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, center - half), min(1.0, center + half))


def metrics(rows: list[dict], positive_levels: set[str]) -> dict:
    tp = fp = tn = fn = 0
    fps, fns = [], []
    for r in rows:
        level = r["response"].get("risk", {}).get("level")
        pred = level in positive_levels
        real = bool(r["is_phishing"])
        if pred and real:
            tp += 1
        elif pred and not real:
            fp += 1
            fps.append(f"{r['id']} ({r['label']}, {level})")
        elif not pred and real:
            fn += 1
            fns.append(f"{r['id']} ({level})")
        else:
            tn += 1
    n = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": (tp + tn) / n if n else 0.0,
        "accuracy_ci": wilson(tp + tn, n),
        "precision": precision, "precision_ci": wilson(tp, tp + fp),
        "recall": recall, "recall_ci": wilson(tp, tp + fn),
        "f1": f1,
        "false_positives": fps, "false_negatives": fns,
    }


def timing(rows: list[dict]) -> dict:
    client = [r["elapsed_s"] for r in rows]
    server = [r["response"].get("processing_ms") for r in rows if r["response"].get("processing_ms") is not None]
    return {
        "client_mean_s": statistics.mean(client),
        "client_median_s": statistics.median(client),
        "server_mean_s": statistics.mean(server) / 1000 if server else None,
    }


def level_table(rows: list[dict]) -> dict:
    table = {}
    for r in rows:
        level = r["response"].get("risk", {}).get("level", "error")
        table.setdefault(r["label"], {}).setdefault(level, 0)
        table[r["label"]][level] += 1
    return table


def pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def ci(c: tuple[float, float]) -> str:
    return f"[{100 * c[0]:.0f}–{100 * c[1]:.0f}%]"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+", type=pathlib.Path, help="resultados JSONL (uno por modo)")
    ap.add_argument("--out", type=pathlib.Path, required=True, help="archivo Markdown de salida")
    args = ap.parse_args()

    report = {}
    for f in args.files:
        rows = load(f)
        errors = [r["id"] for r in rows if r["http_status"] != 200]
        degraded = [r["id"] for r in rows if r["response"].get("risk", {}).get("degraded")]
        mode = rows[0]["response"].get("mode", f.stem)
        report[mode] = {
            "file": str(f), "errors": errors, "degraded": degraded,
            "high": metrics(rows, {"high"}),
            "medium_or_high": metrics(rows, {"medium", "high"}),
            "timing": timing(rows),
            "levels": level_table(rows),
        }

    md = ["# Métricas de evaluación", "",
          "Clase positiva = phishing. Correos grises (`suspicious`) cuentan como negativos. "
          "Entre corchetes: intervalo de confianza Wilson 95 %.", ""]
    for key, title in [("high", "Predicción positiva = riesgo ALTO (criterio principal)"),
                       ("medium_or_high", "Predicción positiva = riesgo MEDIO o ALTO (criterio sensible)")]:
        md += [f"## {title}", "",
               "| Modo | Accuracy | Precision | Recall | F1 | TP | FP | TN | FN |",
               "|---|---|---|---|---|---|---|---|---|"]
        for mode, r in report.items():
            m = r[key]
            md.append(f"| {mode} | {pct(m['accuracy'])} {ci(m['accuracy_ci'])} | {pct(m['precision'])} {ci(m['precision_ci'])} "
                      f"| {pct(m['recall'])} {ci(m['recall_ci'])} | {m['f1']:.2f} | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} |")
        md.append("")
        for mode, r in report.items():
            m = r[key]
            md.append(f"- **{mode}**: falsos positivos: {', '.join(m['false_positives']) or 'ninguno'}; "
                      f"falsos negativos: {', '.join(m['false_negatives']) or 'ninguno'}")
        md.append("")

    md += ["## Tiempo de procesamiento", "",
           "| Modo | Promedio (cliente) | Mediana (cliente) | Promedio dentro de n8n |", "|---|---|---|---|"]
    for mode, r in report.items():
        t = r["timing"]
        server = f"{t['server_mean_s']:.2f} s" if t["server_mean_s"] is not None else "-"
        md.append(f"| {mode} | {t['client_mean_s']:.2f} s | {t['client_median_s']:.2f} s | {server} |")
    md.append("")

    md += ["## Distribución de niveles por etiqueta real", ""]
    for mode, r in report.items():
        md.append(f"**{mode}**")
        md += ["", "| Etiqueta | low | medium | high |", "|---|---|---|---|"]
        for label in ("legitimate", "suspicious", "phishing"):
            lv = r["levels"].get(label, {})
            md.append(f"| {label} | {lv.get('low', 0)} | {lv.get('medium', 0)} | {lv.get('high', 0)} |")
        md.append("")
        if r["errors"] or r["degraded"]:
            md.append(f"Errores HTTP: {r['errors'] or 'ninguno'} · IA no disponible (degradado): {r['degraded'] or 'ninguno'}")
            md.append("")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(md), encoding="utf-8")
    args.out.with_suffix(".json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
