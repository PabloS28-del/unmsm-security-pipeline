#!/usr/bin/env python3
"""
gemini_analysis.py
Analiza el reporte JSON de OWASP ZAP con Gemini 2.0 Flash.
Genera: reports/analisis-gemini.txt
        reports/analisis-gemini.html
        reports/gemini_summary.txt  (usado por el comentario de PR)

Llamado desde: .github/workflows/security-scan.yml (step "Gemini AI")
También puede ejecutarse manualmente:
    export GEMINI_API_KEY='tu-clave'
    python3 scripts/gemini_analysis.py
"""

import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

BASE_DIR    = Path(__file__).parent.parent
REPORTS_DIR = BASE_DIR / "reports"

RISK_COLORS = {"critical": "#dc2626", "high": "#ea580c",
               "medium":   "#ca8a04", "low":  "#2563eb"}
RISK_LABELS = {"critical": "🔴 Crítica", "high": "🟠 Alta",
               "medium":   "🟡 Media",   "low":  "🔵 Baja"}


# ── Helpers ──────────────────────────────────────────────────────────────────

def load_stats() -> dict:
    report_path = REPORTS_DIR / "reporte-sum-datos.json"
    if not report_path.exists():
        print("⚠️  Reporte JSON no encontrado — saltando análisis Gemini")
        sys.exit(0)

    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    stats    = {"critical": 0, "high": 0, "medium": 0, "low": 0, "alerts": []}
    risk_map = {"3": "critical", "2": "high", "1": "medium", "0": "low"}

    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            cat   = risk_map.get(str(alert.get("riskcode", -1)), "low")
            count = int(alert.get("count", 1))
            stats[cat] += count
            stats["alerts"].append({
                "name":        alert.get("name", ""),
                "risk":        alert.get("riskdesc", ""),
                "riskcode":    alert.get("riskcode", 0),
                "solution":    alert.get("solution", ""),
                "description": alert.get("desc", ""),
                "count":       count,
            })
    return stats


def build_prompt(stats: dict) -> str:
    alertas = ""
    for a in sorted(stats["alerts"], key=lambda x: x["count"], reverse=True):
        alertas += f"\n- [{a['risk']}] {a['name']} (x{a['count']})"
        if a.get("solution"):
            alertas += f"\n  Solución: {a['solution'][:200]}"

    return f"""Eres un experto en ciberseguridad. Analiza estas vulnerabilidades encontradas por OWASP ZAP
en los portales web de la Universidad Nacional Mayor de San Marcos (UNMSM) durante una auditoría académica.

RESUMEN NUMÉRICO:
- Críticas: {stats['critical']}
- Altas:    {stats['high']}
- Medias:   {stats['medium']}
- Bajas:    {stats['low']}

VULNERABILIDADES DETECTADAS:
{alertas}

Genera en español:
1. RESUMEN EJECUTIVO (2-3 oraciones simples)
2. TOP 3 RIESGOS MÁS URGENTES (lenguaje claro, sin tecnicismos excesivos)
3. RECOMENDACIONES CONCRETAS (pasos específicos para corregir cada riesgo)
4. CONCLUSIÓN (una oración final)

Máximo 400 palabras. Usa encabezados numerados claros para cada sección."""


# ── Guardar TXT ───────────────────────────────────────────────────────────────

def save_txt(texto: str, now: str):
    path = REPORTS_DIR / "analisis-gemini.txt"
    with open(path, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("ANÁLISIS DE VULNERABILIDADES — GEMINI AI\n")
        f.write(f"Generado: {now}\n")
        f.write("=" * 60 + "\n\n")
        f.write(texto)
    print(f"✅ TXT guardado: {path.name}")

    # gemini_summary.txt → usado por el step "Comentar en PR" del workflow
    summary_path = REPORTS_DIR / "gemini_summary.txt"
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write(texto)
    print(f"✅ Summary guardado: {summary_path.name}")


# ── Guardar HTML ──────────────────────────────────────────────────────────────

def save_html(stats: dict, texto: str, now: str):
    # Tarjetas resumen
    cards_html = ""
    for key in ["critical", "high", "medium", "low"]:
        count = stats.get(key, 0)
        color = RISK_COLORS[key]
        label = RISK_LABELS[key]
        cards_html += f"""
        <div class="card" style="border-left:5px solid {color};">
          <div class="card-count" style="color:{color};">{count}</div>
          <div class="card-label">{label}</div>
        </div>"""

    # Filas de la tabla de alertas
    rows_html = ""
    for a in sorted(stats.get("alerts", []), key=lambda x: int(x.get("riskcode", 0)), reverse=True):
        rc    = int(a.get("riskcode", 0))
        cat   = {3: "critical", 2: "high", 1: "medium", 0: "low"}.get(rc, "low")
        color = RISK_COLORS[cat]
        sol   = a.get("solution", "N/A")[:260]
        rows_html += f"""
        <tr>
          <td><span class="badge" style="background:{color};">{a.get('risk','')}</span></td>
          <td><strong>{a.get('name','')}</strong></td>
          <td style="text-align:center;">{a.get('count','')}</td>
          <td class="sol-cell">{sol}</td>
        </tr>"""

    # Convertir texto de Gemini a HTML
    gemini_html = texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    gemini_html = gemini_html.replace("\n\n", "</p><p>").replace("\n", "<br>")
    gemini_html = f"<p>{gemini_html}</p>"
    gemini_html = re.sub(
        r'(\d+\.\s+[A-ZÁÉÍÓÚÑ][A-ZÁÉÍÓÚÑa-záéíóúñ ]{2,})',
        r'<h3>\1</h3>',
        gemini_html
    )

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Auditoría UNMSM — Análisis Gemini AI</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
          background:#f1f5f9;color:#1e293b;line-height:1.6}}
    header{{background:linear-gradient(135deg,#1e1b4b,#4c1d95);
            color:#fff;padding:2.5rem 2rem;text-align:center}}
    header h1{{font-size:1.75rem;margin-bottom:.3rem}}
    header p{{opacity:.8;font-size:.93rem}}
    .badge-gen{{display:inline-block;margin-top:.7rem;background:rgba(255,255,255,.15);
                border-radius:999px;padding:.25rem .9rem;font-size:.82rem}}
    .container{{max-width:1100px;margin:2rem auto;padding:0 1.5rem}}
    h2{{font-size:1.1rem;color:#4c1d95;margin:2rem 0 .8rem;
        border-bottom:2px solid #e2e8f0;padding-bottom:.35rem}}

    /* Cards */
    .cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem}}
    @media(max-width:600px){{.cards{{grid-template-columns:repeat(2,1fr)}}}}
    .card{{background:#fff;border-radius:10px;padding:1.2rem;
           text-align:center;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
    .card-count{{font-size:2.2rem;font-weight:700}}
    .card-label{{font-size:.82rem;color:#64748b;margin-top:.15rem}}

    /* Gemini box */
    .gemini-box{{background:#fff;border-radius:10px;padding:1.8rem;
                 box-shadow:0 1px 4px rgba(0,0,0,.08);border-top:4px solid #7c3aed}}
    .gemini-box p{{margin:.55rem 0;color:#334155}}
    .gemini-box h3{{color:#7c3aed;margin:1.1rem 0 .4rem;font-size:1rem}}

    /* Tabla */
    .table-wrap{{background:#fff;border-radius:10px;overflow:hidden;
                 box-shadow:0 1px 4px rgba(0,0,0,.08)}}
    table{{width:100%;border-collapse:collapse;font-size:.88rem}}
    th{{background:#1e1b4b;color:#fff;padding:.75rem 1rem;text-align:left;font-weight:600}}
    td{{padding:.65rem 1rem;border-bottom:1px solid #f1f5f9;vertical-align:top}}
    tr:hover td{{background:#f8fafc}}
    .badge{{color:#fff;padding:.18rem .65rem;border-radius:999px;
            font-size:.76rem;font-weight:600;white-space:nowrap}}
    .sol-cell{{color:#475569;font-size:.80rem;max-width:360px}}

    footer{{text-align:center;padding:2rem;color:#94a3b8;font-size:.8rem}}
  </style>
</head>
<body>

<header>
  <h1>🔒 Auditoría UNMSM — Pipeline de Seguridad</h1>
  <p>Proyecto Final · Grupo 01 · Auditoría y Seguridad de Sistemas de Información</p>
  <span class="badge-gen">🤖 Análisis por Gemini 2.0 Flash · {now}</span>
</header>

<div class="container">

  <h2>📊 Resumen de Vulnerabilidades</h2>
  <div class="cards">{cards_html}</div>

  <h2>🤖 Análisis de Gemini AI</h2>
  <div class="gemini-box">{gemini_html}</div>

  <h2>📋 Detalle de Alertas — OWASP ZAP</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Severidad</th>
          <th>Vulnerabilidad</th>
          <th style="text-align:center">Ocurrencias</th>
          <th>Solución Recomendada</th>
        </tr>
      </thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>

</div>

<footer>Universidad Nacional Mayor de San Marcos · OWASP ZAP + Gemini 2.0 Flash · {now}</footer>
</body>
</html>"""

    path = REPORTS_DIR / "analisis-gemini.html"
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"✅ HTML guardado: {path.name}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("⚠️  GEMINI_API_KEY no configurada — saltando análisis Gemini")
        print("   Ejecuta: export GEMINI_API_KEY='tu-clave'")
        sys.exit(0)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stats = load_stats()

    print(f"📊 Vulnerabilidades: Críticas={stats['critical']} | "
          f"Altas={stats['high']} | Medias={stats['medium']} | Bajas={stats['low']}")
    print("🤖 Llamando a Gemini 2.0 Flash...")

    try:
        import google.generativeai as genai
    except ImportError:
        import subprocess
        subprocess.run([sys.executable, "-m", "pip", "install",
                        "google-generativeai", "-q"], check=True)
        import google.generativeai as genai

    genai.configure(api_key=api_key)
    model    = genai.GenerativeModel("gemini-2.0-flash")
    response = model.generate_content(build_prompt(stats))
    texto    = response.text
    now      = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    save_txt(texto, now)
    save_html(stats, texto, now)

    print("\n" + "=" * 55)
    print("   ANÁLISIS DE GEMINI AI")
    print("=" * 55)
    print(texto)
    print("=" * 55 + "\n")


if __name__ == "__main__":
    main()