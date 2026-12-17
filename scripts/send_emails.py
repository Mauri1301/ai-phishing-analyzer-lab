"""Envía los correos de un archivo del dataset al webhook /analyze de n8n.

Solo se envían los campos que tendría un correo real (id, from, reply_to,
subject, body). Las etiquetas (label, is_phishing, ...) NUNCA se envían, para
que el analizador no pueda "ver la respuesta". El script guarda la respuesta
de n8n junto a la etiqueta real y el tiempo de procesamiento, para calcular
métricas después.

Uso:
    python scripts/send_emails.py dataset/dev.json
    python scripts/send_emails.py dataset/dev.json --mode rules --out results/dev_rules.jsonl
"""
import argparse
import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

SENT_FIELDS = ("id", "from", "reply_to", "subject", "body")


def post_json(url: str, payload: dict, timeout: float) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", type=pathlib.Path, help="archivo JSON del dataset (dev.json / test.json)")
    ap.add_argument("--url", default="http://localhost:5678/webhook/analyze")
    ap.add_argument("--mode", choices=["rules", "ai", "hybrid"], default=None,
                    help="modo de análisis (se usará desde la Fase 3)")
    ap.add_argument("--out", type=pathlib.Path, default=None, help="guardar resultados en JSON Lines")
    ap.add_argument("--no-notify", action="store_true", help="no enviar alertas de Telegram (evaluaciones)")
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--delay", type=float, default=0,
                    help="segundos de espera entre correos (respeta el límite de 4 req/min de VirusTotal)")
    args = ap.parse_args()

    emails = json.loads(args.dataset.read_text(encoding="utf-8"))
    params = []
    if args.mode:
        params.append(f"mode={args.mode}")
    if args.no_notify:
        params.append("notify=false")
    url = args.url + ("?" + "&".join(params) if params else "")
    out_f = args.out.open("w", encoding="utf-8") if args.out else None
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)

    print(f"Enviando {len(emails)} correos a {url}\n")
    times = []
    for n, e in enumerate(emails):
        if n and args.delay:
            time.sleep(args.delay)
        payload = {k: e.get(k) for k in SENT_FIELDS}
        t0 = time.perf_counter()
        status, resp = post_json(url, payload, args.timeout)
        elapsed = time.perf_counter() - t0
        times.append(elapsed)

        iocs = resp.get("iocs", {})
        summary = f"urls={iocs.get('url_count', '-')} dominios={[d['domain'] for d in iocs.get('domains', [])]}"
        if "risk" in resp:
            signals = [s["id"] for s in resp.get("rules", {}).get("signals", [])]
            vt = resp.get("vt", {}).get("worst", "-")
            ai = resp.get("ai", {})
            ai_txt = (f"ia={ai.get('probability'):>3}% {ai.get('verdict'):<10}" + (" INJ" if ai.get("injection_detected") else "    ")
                      if ai.get("available") else f"ia=N/D ({str(ai.get('error', '-'))[:40]})" if ai else "")
            summary = f"riesgo={resp['risk'].get('level'):<6} score={resp['risk'].get('score'):>3} {ai_txt} vt={vt} señales={signals}"
        print(f"[{e['id']}] HTTP {status} {elapsed:5.2f}s  real={e.get('label', '?'):<10} {summary}")

        if out_f:
            out_f.write(json.dumps({
                "id": e["id"], "label": e.get("label"), "is_phishing": e.get("is_phishing"),
                "http_status": status, "elapsed_s": round(elapsed, 3), "response": resp,
            }, ensure_ascii=False) + "\n")

    if out_f:
        out_f.close()
        print(f"\nResultados guardados en {args.out}")
    print(f"Tiempo promedio: {sum(times) / len(times):.2f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
