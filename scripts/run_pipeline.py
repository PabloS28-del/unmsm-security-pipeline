#!/usr/bin/env python3
"""
Pipeline de Seguridad UNMSM - OWASP ZAP + Gemini AI
Proyecto Final — Auditoría y Seguridad de Sistemas de Información
"""

import subprocess
import sys
import json
import time
import os
from pathlib import Path
from datetime import datetime

RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
BLUE    = "\033[94m"
MAGENTA = "\033[95m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

BASE_DIR     = Path(__file__).parent.parent
REPORTS_DIR  = BASE_DIR / "reports"
COMPOSE_FILE = BASE_DIR / "docker-compose.yml"

MAX_CRITICAL = 0
MAX_HIGH     = 0


def log(msg, level="INFO"):
    colors = {"INFO": CYAN, "OK": GREEN, "WARN": YELLOW,
              "ERROR": RED, "SECTION": BOLD + MAGENTA, "STEP": BOLD + BLUE}
    prefix = {"INFO": "ℹ", "OK": "✅", "WARN": "⚠",
              "ERROR": "❌", "SECTION": "═", "STEP": "▶"}.get(level, "•")
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{colors.get(level, RESET)}[{ts}] {prefix}  {msg}{RESET}")


def run_cmd(cmd, capture=False):
    log(f"CMD: {' '.join(cmd)}", "INFO")
    return subprocess.run(cmd, capture_output=capture, text=True, cwd=str(BASE_DIR))


def check_dependencies():
    log("Verificando dependencias...", "STEP")
    for tool in [["docker", "--version"], ["docker", "compose", "version"]]:
        r = run_cmd(tool, capture=True)
        if r.returncode != 0:
            log(f"'{tool[0]}' no encontrado.", "ERROR")
            sys.exit(1)
    log("Docker OK", "OK")


def create_reports_dir():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def build_and_start():
    log("Construyendo imagen de la app...", "STEP")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "build", "vulnerable-app"])
    log("Iniciando contenedores...", "STEP")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d", "vulnerable-app"])
    log("Contenedores iniciados.", "OK")


def wait_for_target(url="http://localhost:5000/health", timeout=60):
    log("Esperando que la app este lista...", "STEP")
    import urllib.request
    start = time.time()
    while time.time() - start < timeout:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    log("App lista!", "OK")
                    return True
        except Exception:
            pass
        print(".", end="", flush=True)
        time.sleep(2)
    print()
    log("Timeout: la app no respondio.", "ERROR")
    return False


def run_zap():
    log("Lanzando OWASP ZAP Scanner...", "SECTION")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "run", "--rm", "zap-scanner"])
    log("ZAP finalizado.", "OK")


def parse_report():
    report_path = REPORTS_DIR / "reporte-sum-datos.json"
    if not report_path.exists():
        log("Reporte JSON no encontrado.", "WARN")
        return {}

    with open(report_path) as f:
        data = json.load(f)

    stats = {"critical": 0, "high": 0, "medium": 0, "low": 0, "alerts": []}
    risk_map = {"3": "critical", "2": "high", "1": "medium", "0": "low"}

    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            cat = risk_map.get(str(alert.get("riskcode", -1)), "low")
            count = int(alert.get("count", 1))
            stats[cat] += count
            stats["alerts"].append({
                "name":        alert.get("name"),
                "risk":        alert.get("riskdesc"),
                "riskcode":    alert.get("riskcode", 0),
                "solution":    alert.get("solution", ""),
                "description": alert.get("desc", ""),
                "reference":   alert.get("reference", ""),
                "count":       count,
            })
    return stats


def _ensure_gemini():
    """Instala google-generativeai si no está disponible."""
    try:
        import google.generativeai as genai
        return genai
    except ImportError:
        log("Instalando libreria google-generativeai...", "INFO")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "google-generativeai", "-q"],
            check=True
        )
        import google.generativeai as genai
        return genai


def analizar_con_gemini(stats: dict):
    """Llama a Gemini 2.0 Flash, genera resumen ejecutivo y guarda TXT + HTML."""
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        log("GEMINI_API_KEY no encontrada — saltando analisis IA.", "WARN")
        log("Ejecuta: export GEMINI_API_KEY='tu-clave'", "WARN")
        return None

    if not stats:
        log("Sin datos de vulnerabilidades para analizar.", "WARN")
        return None

    log("Analizando vulnerabilidades con Gemini 2.0 Flash...", "SECTION")
    genai = _ensure_gemini()

    alertas_texto = ""
    for a in sorted(stats.get("alerts", []), key=lambda x: x["count"], reverse=True):
        alertas_texto += f"\n- [{a['risk']}] {a['name']} (x{a['count']})"
        if a.get("solution"):
            alertas_texto += f"\n  Solucion: {a['solution'][:200]}"

    prompt = f"""Eres un experto en ciberseguridad. Analiza estas vulnerabilidades encontradas por OWASP ZAP
en los portales web de la Universidad Nacional Mayor de San Marcos (UNMSM) durante una auditoria academica.

RESUMEN NUMERICO:
- Criticas: {stats.get('critical', 0)}
- Altas: {stats.get('high', 0)}
- Medias: {stats.get('medium', 0)}
- Bajas: {stats.get('low', 0)}

VULNERABILIDADES DETECTADAS:
{alertas_texto}

Genera en espanol:
1. RESUMEN EJECUTIVO (2-3 oraciones simples)
2. TOP 3 RIESGOS MAS URGENTES (lenguaje claro, sin tecnicismos excesivos)
3. RECOMENDACIONES CONCRETAS (pasos especificos para corregir cada riesgo)
4. CONCLUSION (una oracion final)

Maximo 400 palabras. Usa encabezados claros para cada seccion."""

    try:
        genai.configure(api_key=api_key)
        # ✅ Modelo actualizado: gemini-2.0-flash (gemini-1.5-flash fue deprecado)
        model = genai.GenerativeModel("gemini-2.0-flash")
        respuesta = model.generate_content(prompt)
        texto = respuesta.text

        # ── Guardar TXT ──────────────────────────────────────────────────────
        txt_path = REPORTS_DIR / "analisis-gemini.txt"
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n")
            f.write("ANALISIS DE VULNERABILIDADES - GEMINI AI\n")
            f.write(f"Generado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 60 + "\n\n")
            f.write(texto)
        log(f"TXT guardado: {txt_path.name}", "OK")

        # ── Guardar HTML enriquecido ─────────────────────────────────────────
        html_path = REPORTS_DIR / "analisis-gemini.html"
        _generar_html(stats, texto, html_path)
        log(f"HTML guardado: {html_path.name}", "OK")

        # ── Mostrar en consola ───────────────────────────────────────────────
        print(f"\n{BOLD}{CYAN}{'='*60}")
        print("   ANALISIS DE GEMINI AI")
        print(f"{'='*60}{RESET}")
        print(texto)
        print(f"{BOLD}{CYAN}{'='*60}{RESET}\n")

        return texto

    except Exception as e:
        log(f"Error al llamar a Gemini: {e}", "ERROR")
        return None


def _generar_html(stats: dict, analisis_texto: str, output_path: Path):
    """Genera un reporte HTML profesional con los resultados de ZAP + Gemini."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    risk_colors = {"critical": "#dc2626", "high": "#ea580c",
                   "medium": "#ca8a04", "low": "#2563eb"}
    risk_labels = {"critical": "🔴 Crítica", "high": "🟠 Alta",
                   "medium": "🟡 Media", "low": "🔵 Baja"}

    # Tarjetas de resumen
    cards_html = ""
    for key in ["critical", "high", "medium", "low"]:
        count = stats.get(key, 0)
        color = risk_colors[key]
        label = risk_labels[key]
        cards_html += f"""
        <div class="card" style="border-left: 5px solid {color};">
            <div class="card-count" style="color:{color};">{count}</div>
            <div class="card-label">{label}</div>
        </div>"""

    # Tabla de alertas
    rows_html = ""
    for a in sorted(stats.get("alerts", []), key=lambda x: int(x.get("riskcode", 0)), reverse=True):
        rc = int(a.get("riskcode", 0))
        cat = {3: "critical", 2: "high", 1: "medium", 0: "low"}.get(rc, "low")
        color = risk_colors[cat]
        rows_html += f"""
        <tr>
            <td><span class="badge" style="background:{color};">{a.get('risk','')}</span></td>
            <td><strong>{a.get('name','')}</strong></td>
            <td style="text-align:center;">{a.get('count','')}</td>
            <td class="solution-cell">{a.get('solution','N/A')[:250]}</td>
        </tr>"""

    # Convertir texto de Gemini a HTML básico
    gemini_html = analisis_texto.replace("\n\n", "</p><p>").replace("\n", "<br>")
    gemini_html = f"<p>{gemini_html}</p>"
    # Resaltar encabezados numerados tipo "1. RESUMEN"
    import re
    gemini_html = re.sub(
        r'(\d+\.\s+[A-ZÁÉÍÓÚÑ ]{3,})',
        r'<h3 style="color:#7c3aed;margin-top:1.2em;">\1</h3>',
        gemini_html
    )

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Auditoría UNMSM — Análisis Gemini AI</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      background: #f1f5f9; color: #1e293b; line-height: 1.6;
    }}
    header {{
      background: linear-gradient(135deg, #1e1b4b 0%, #4c1d95 100%);
      color: white; padding: 2.5rem 2rem; text-align: center;
    }}
    header h1 {{ font-size: 1.8rem; margin-bottom: .4rem; }}
    header p  {{ opacity: .8; font-size: .95rem; }}
    .badge-header {{
      display: inline-block; margin-top: .8rem;
      background: rgba(255,255,255,.15); border-radius: 999px;
      padding: .3rem 1rem; font-size: .85rem;
    }}
    .container {{ max-width: 1100px; margin: 2rem auto; padding: 0 1.5rem; }}
    h2 {{
      font-size: 1.2rem; color: #4c1d95; margin: 2rem 0 1rem;
      border-bottom: 2px solid #e2e8f0; padding-bottom: .4rem;
    }}

    /* Cards */
    .cards {{ display: grid; grid-template-columns: repeat(4,1fr); gap: 1rem; }}
    @media(max-width:640px){{ .cards{{ grid-template-columns: repeat(2,1fr); }} }}
    .card {{
      background: white; border-radius: 10px; padding: 1.2rem;
      text-align: center; box-shadow: 0 1px 4px rgba(0,0,0,.08);
    }}
    .card-count {{ font-size: 2.4rem; font-weight: 700; }}
    .card-label {{ font-size: .85rem; color: #64748b; margin-top: .2rem; }}

    /* Gemini */
    .gemini-box {{
      background: white; border-radius: 10px; padding: 2rem;
      box-shadow: 0 1px 4px rgba(0,0,0,.08);
      border-top: 4px solid #7c3aed;
    }}
    .gemini-box p {{ margin: .6rem 0; color: #334155; }}

    /* Tabla */
    .table-wrap {{
      background: white; border-radius: 10px; overflow: hidden;
      box-shadow: 0 1px 4px rgba(0,0,0,.08);
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
    th {{
      background: #1e1b4b; color: white; padding: .8rem 1rem;
      text-align: left; font-weight: 600;
    }}
    td {{ padding: .7rem 1rem; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
    tr:hover td {{ background: #f8fafc; }}
    .badge {{
      color: white; padding: .2rem .7rem; border-radius: 999px;
      font-size: .78rem; font-weight: 600; white-space: nowrap;
    }}
    .solution-cell {{ color: #475569; font-size: .82rem; max-width: 380px; }}

    footer {{
      text-align: center; padding: 2rem; color: #94a3b8; font-size: .82rem;
    }}
  </style>
</head>
<body>

<header>
  <h1>🔒 Auditoría UNMSM — Pipeline de Seguridad</h1>
  <p>Proyecto Final · Grupo 01 · Auditoría y Seguridad de Sistemas de Información</p>
  <span class="badge-header">🤖 Análisis generado por Gemini 2.0 Flash · {now}</span>
</header>

<div class="container">

  <h2>📊 Resumen de Vulnerabilidades</h2>
  <div class="cards">{cards_html}</div>

  <h2>🤖 Análisis de Gemini AI</h2>
  <div class="gemini-box">
    {gemini_html}
  </div>

  <h2>📋 Detalle de Alertas Detectadas por OWASP ZAP</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Severidad</th>
          <th>Vulnerabilidad</th>
          <th style="text-align:center;">Ocurrencias</th>
          <th>Solución Recomendada</th>
        </tr>
      </thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>

</div>

<footer>
  Universidad Nacional Mayor de San Marcos · OWASP ZAP + Gemini 2.0 Flash · {now}
</footer>

</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def print_summary(stats):
    if not stats:
        return
    print(f"\n{BOLD}{'='*50}{RESET}")
    print(f"{BOLD}   VULNERABILIDADES DETECTADAS POR ZAP{RESET}")
    print(f"{BOLD}{'='*50}{RESET}")
    print(f"  {RED}{BOLD}Criticas: {stats.get('critical', 0)}{RESET}")
    print(f"  {RED}Altas:     {stats.get('high', 0)}{RESET}")
    print(f"  {YELLOW}Medias:    {stats.get('medium', 0)}{RESET}")
    print(f"  {CYAN}Bajas:     {stats.get('low', 0)}{RESET}")
    print(f"{BOLD}{'='*50}{RESET}\n")


def quality_gate(stats):
    log("Aplicando Quality Gate...", "SECTION")
    c = stats.get("critical", 0)
    h = stats.get("high", 0)
    if c > MAX_CRITICAL or h > MAX_HIGH:
        log(f"QUALITY GATE FALLIDO — Criticas: {c}, Altas: {h}", "ERROR")
        return False
    log("Quality Gate PASADO", "OK")
    return True


def cleanup():
    log("Limpiando entorno Docker...", "STEP")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "down", "--remove-orphans"])
    log("Entorno limpio.", "OK")


def main():
    print(f"\n{BOLD}{MAGENTA}")
    print("╔══════════════════════════════════════════════════════╗")
    print("║   UNMSM Security Pipeline — ZAP + Gemini AI         ║")
    print("║   Proyecto Final · Auditoría y Seguridad de SI       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print(f"{RESET}")

    start = time.time()
    passed = False

    try:
        check_dependencies()
        create_reports_dir()
        build_and_start()

        if not wait_for_target():
            sys.exit(1)

        run_zap()

        stats = parse_report()
        print_summary(stats)

        # Gemini analiza y genera TXT + HTML
        analizar_con_gemini(stats)

        passed = quality_gate(stats)

        log("Reportes generados:", "OK")
        for f in sorted(REPORTS_DIR.glob("*")):
            log(f"  {f.name}", "INFO")

    except KeyboardInterrupt:
        log("Interrumpido por el usuario.", "WARN")
    finally:
        elapsed = time.time() - start
        log(f"Tiempo total: {elapsed:.1f}s ({elapsed/60:.1f} min)", "INFO")
        cleanup()

    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()