#!/usr/bin/env python3
"""Envía alertas de seguridad DevSecOps a Telegram usando solo la biblioteca estándar.

Lee el reporte JSON generado por VulnMiner y las variables de entorno del workflow
de GitHub Actions, construye un mensaje HTML escapado (máximo 4096 caracteres, sin
fragmentos de código ni secretos) y lo publica en la API de Telegram con timeout
de 10 s y 1 reintento. Ante cualquier fallo de red, credenciales o API termina con
código 0 sin exponer el token ni la URL completa.
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

MAX_TELEGRAM_LENGTH = 4096
HTTP_TIMEOUT_SECONDS = 10
MAX_RETRIES = 1

STATUS_REJECTED = "Integración rechazada"
STATUS_ERROR = "Error de ejecución del análisis"


def _clean_text(value: Any, fallback: str = "N/A", max_chars: int = 180) -> str:
    """Convierte un valor externo en texto limpio, truncado antes de escapar HTML."""
    if value is None:
        raw = fallback
    else:
        raw = str(value).strip()
        if not raw:
            raw = fallback
    raw = " ".join(raw.splitlines()).strip()
    if len(raw) > max_chars:
        raw = raw[: max_chars - 1] + "…"
    return html.escape(raw, quote=True)


def _short_sha(raw_sha: Any) -> str:
    if raw_sha is None:
        return "N/A"
    text = str(raw_sha).strip()
    if not text:
        return "N/A"
    return html.escape(text[:7], quote=True)


def _resolve_run_url() -> str | None:
    explicit = os.environ.get("RUN_URL", "").strip()
    if explicit.startswith(("https://", "http://")):
        return explicit

    server = os.environ.get("GITHUB_SERVER_URL", "").strip().rstrip("/")
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
    if server.startswith(("https://", "http://")) and repo and run_id:
        return f"{server}/{repo}/actions/runs/{run_id}"
    return None


def _load_report(report_path: Path) -> tuple[dict[str, Any] | None, str | None]:
    if not report_path.is_file():
        return None, "No se encontró el archivo de reporte analisis.json."
    try:
        content = report_path.read_text(encoding="utf-8")
        data = json.loads(content)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "El archivo analisis.json es ilegible o tiene formato JSON inválido."

    if not isinstance(data, dict):
        return None, "La raíz de analisis.json no corresponde a un objeto JSON válido."
    return data, None


def build_telegram_message(report_path: Path) -> str:
    report, load_error = _load_report(report_path)

    is_execution_error = (
        load_error is not None
        or report is None
        or str(report.get("overall_result", "")).upper() == "ERROR"
        or report.get("exit_code") == 2
    )
    status_label = STATUS_ERROR if is_execution_error else STATUS_REJECTED
    icon = "⚠️" if is_execution_error else "🚨"

    repo_fallback = report.get("project_name") if isinstance(report, dict) else None
    pr_fallback = report.get("pr_number") if isinstance(report, dict) else None
    sha_fallback = report.get("commit") if isinstance(report, dict) else None
    src_fallback = report.get("branch_source") if isinstance(report, dict) else None
    dst_fallback = report.get("branch_target") if isinstance(report, dict) else None

    repo = _clean_text(os.environ.get("GITHUB_REPOSITORY") or repo_fallback)
    actor = _clean_text(
        os.environ.get("PR_AUTHOR") or os.environ.get("GITHUB_ACTOR"),
        fallback="N/A",
    )
    pr_raw = os.environ.get("PR_NUMBER") or pr_fallback
    pr_display = f"#{_clean_text(pr_raw, max_chars=30)}" if pr_raw not in (None, "") else "N/A"
    short_commit = _short_sha(
        os.environ.get("COMMIT_SHA") or os.environ.get("GITHUB_SHA") or sha_fallback
    )
    branch_src = _clean_text(
        os.environ.get("BRANCH_SOURCE") or os.environ.get("GITHUB_HEAD_REF") or src_fallback,
        max_chars=120,
    )
    branch_dst = _clean_text(
        os.environ.get("BRANCH_TARGET") or os.environ.get("GITHUB_BASE_REF") or dst_fallback,
        max_chars=120,
    )

    findings: list[dict[str, Any]] = []
    if isinstance(report, dict) and isinstance(report.get("findings"), list):
        findings = [f for f in report["findings"] if isinstance(f, dict)]

    blocking_findings = [f for f in findings if bool(f.get("blocking"))]
    relevant_for_services = blocking_findings if blocking_findings else findings

    affected_services = sorted(
        {
            str(f.get("microservice")).strip()
            for f in relevant_for_services
            if f.get("microservice") and str(f.get("microservice")).strip()
        }
    )
    if affected_services:
        services_display = ", ".join(_clean_text(svc, max_chars=80) for svc in affected_services)
    else:
        services_display = "N/A" if is_execution_error else "Ninguno"

    if is_execution_error and report is None:
        vuln_count_display = "No disponible (fallo del análisis)"
    else:
        total_count = int(report.get("findings_count", len(findings))) if report else 0
        blocking_count = (
            int(report.get("blocking_findings_count", len(blocking_findings)))
            if report
            else 0
        )
        vuln_count_display = f"{blocking_count} bloqueantes ({total_count} totales)"

    header_lines = [
        f"{icon} <b>Alerta DevSecOps — {html.escape(status_label)}</b>",
        "",
        f"<b>Estado:</b> {html.escape(status_label)}",
        f"<b>Repositorio:</b> <code>{repo}</code>",
        f"<b>Desarrollador:</b> <code>{actor}</code>",
        f"<b>Pull Request:</b> {pr_display}",
        f"<b>Commit:</b> <code>{short_commit}</code>",
        f"<b>Integración:</b> <code>{branch_src} -&gt; {branch_dst}</code>",
        f"<b>Microservicios afectados:</b> {services_display}",
        f"<b>Vulnerabilidades:</b> {html.escape(vuln_count_display)}",
    ]

    item_lines: list[str] = []
    if is_execution_error:
        header_lines.append("")
        header_lines.append("<b>Detalle:</b>")
        err_reason = load_error or "El scanner finalizó con estado ERROR (código 2)."
        item_lines.append(f"• {_clean_text(err_reason, max_chars=240)}")
    elif findings:
        header_lines.append("")
        header_lines.append("<b>Categorías y severidades detectadas:</b>")
        # Priorizar bloqueantes primero y agrupar por (severidad, categoría, bloqueante)
        severity_rank = {"Crítica": 0, "Alta": 1, "Media": 2, "Baja": 3}
        grouped: collections.Counter[tuple[str, str, bool]] = collections.Counter()
        for f in findings:
            sev = str(f.get("severity") or "Desconocida").strip()
            cat = str(f.get("category") or "Sin categoría").strip()
            blk = bool(f.get("blocking"))
            grouped[(sev, cat, blk)] += 1

        ordered = sorted(
            grouped.items(),
            key=lambda entry: (
                0 if entry[0][2] else 1,
                severity_rank.get(entry[0][0], 99),
                entry[0][1],
            ),
        )
        for (sev, cat, blk), count in ordered:
            sev_esc = _clean_text(sev, max_chars=30)
            cat_esc = _clean_text(cat, max_chars=120)
            tag = " [BLOQUEANTE]" if blk else ""
            suffix_count = f" (x{count})" if count > 1 else ""
            item_lines.append(f"• <b>[{sev_esc}]</b> {cat_esc}{html.escape(suffix_count)}{html.escape(tag)}")

    run_url = _resolve_run_url()
    if run_url:
        escaped_url = html.escape(run_url, quote=True)
        footer = f"\n\n🔗 <a href=\"{escaped_url}\">Ver ejecución en GitHub Actions</a>"
    else:
        footer = "\n\n🔗 <b>Ejecución:</b> N/A"

    prefix = "\n".join(header_lines)
    if not item_lines:
        base_msg = prefix + footer
        return base_msg[:MAX_TELEGRAM_LENGTH]

    kept_lines: list[str] = []
    total_items = len(item_lines)
    for idx, line in enumerate(item_lines):
        remaining = total_items - (idx + 1)
        candidate_lines = kept_lines + [line]
        if remaining > 0:
            trunc_note = f"• <i>… y {remaining} categoría(s) adicional(es) en el reporte.</i>"
            candidate_body = "\n".join(candidate_lines + [trunc_note])
        else:
            candidate_body = "\n".join(candidate_lines)

        full_candidate = f"{prefix}\n{candidate_body}{footer}"
        if len(full_candidate) <= MAX_TELEGRAM_LENGTH:
            kept_lines.append(line)
        else:
            omitted = total_items - len(kept_lines)
            trunc_note = f"• <i>… ({omitted} categoría(s) omitida(s) por límite de longitud).</i>"
            with_note = (
                f"{prefix}\n"
                + ("\n".join(kept_lines + [trunc_note]) if kept_lines else trunc_note)
                + footer
            )
            if len(with_note) <= MAX_TELEGRAM_LENGTH:
                return with_note
            break

    final_body = "\n".join(kept_lines)
    result = (f"{prefix}\n{final_body}{footer}" if final_body else f"{prefix}{footer}")
    return result[:MAX_TELEGRAM_LENGTH]


def _sanitize_error_detail(detail: str, secrets_to_scrub: list[str]) -> str:
    sanitized = detail
    for secret in secrets_to_scrub:
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    sanitized = sanitized.replace("api.telegram.org/bot", "api.telegram.org/bot[REDACTED]/")
    return " ".join(sanitized.splitlines())[:200]


def send_telegram_message(message: str, token: str, chat_id: str) -> None:
    endpoint = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")

    secrets_list = [token, chat_id]
    total_attempts = 1 + MAX_RETRIES

    for attempt in range(1, total_attempts + 1):
        req = urllib.request.Request(
            endpoint,
            data=payload,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
                status_code = getattr(resp, "status", 200)
                if 200 <= status_code < 300:
                    print("Notificación enviada a Telegram correctamente.")
                    return
                print(
                    f"[WARN] Respuesta inesperada de Telegram API (HTTP {status_code}) "
                    f"en intento {attempt}/{total_attempts}.",
                    file=sys.stderr,
                )
        except urllib.error.HTTPError as exc:
            # Nunca registrar exc.url ni el cuerpo completo por higiene de secretos.
            print(
                f"[WARN] Error HTTP {exc.code} al contactar Telegram API "
                f"(intento {attempt}/{total_attempts}).",
                file=sys.stderr,
            )
            if 400 <= exc.code < 500 and exc.code != 429:
                return
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc.__class__.__name__)
            safe_reason = _sanitize_error_detail(str(reason), secrets_list)
            print(
                f"[WARN] Error de red al contactar Telegram API "
                f"(intento {attempt}/{total_attempts}): {safe_reason}",
                file=sys.stderr,
            )

        if attempt < total_attempts:
            time.sleep(2)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Envía notificaciones DevSecOps a Telegram a partir de analisis.json."
    )
    parser.add_argument(
        "report_path",
        nargs="?",
        default="./reportes/analisis.json",
        help="Ruta al archivo analisis.json generado por VulnMiner (por defecto: ./reportes/analisis.json).",
    )
    parser.add_argument(
        "--report",
        dest="report_flag",
        default=None,
        help="Ruta alternativa al archivo analisis.json.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Imprime el mensaje HTML en stdout en lugar de enviarlo a Telegram.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target_path = Path(args.report_flag if args.report_flag else args.report_path)

    message = build_telegram_message(target_path)

    if args.dry_run:
        print(message)
        return 0

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        print(
            "[WARN] TELEGRAM_BOT_TOKEN o TELEGRAM_CHAT_ID no están configurados; "
            "se omite el envío de la notificación.",
            file=sys.stderr,
        )
        return 0

    try:
        send_telegram_message(message, token=token, chat_id=chat_id)
    except Exception as exc:  # noqa: BLE001 — garantía fail-open para no bloquear CI
        safe_name = exc.__class__.__name__
        print(
            f"[WARN] Fallo inesperado al enviar notificación a Telegram ({safe_name}).",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
