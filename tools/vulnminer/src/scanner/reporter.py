"""
Módulo de Reportes de Seguridad (Consola, JSON y HTML)
Genera las salidas requeridas con clasificaciones OWASP, recomendaciones y control de privacidad.
"""

import json
import os
from html import escape
from typing import Any, Dict, List

DEFAULT_RECOMMENDATION = (
    "Validar estrictamente las entradas, aplicar controles de acceso de mínimo privilegio "
    "y remediar el hallazgo conforme a las guías oficiales de OWASP."
)

RECOMMENDATIONS_BY_CWE: Dict[str, str] = {
    "CWE-89": (
        "Usar consultas parametrizadas o sentencias preparadas (PreparedStatements/ORM binding) "
        "y nunca concatenar parámetros del usuario en SQL."
    ),
    "CWE-78": (
        "Evitar invocar intérpretes de comandos del sistema; usar APIs nativas o listas de argumentos "
        "con shell=False validando entradas contra listas blancas."
    ),
    "CWE-639": (
        "Verificar en cada endpoint que el identificador del recurso solicitado pertenezca al "
        "usuario autenticado antes de leer o modificar datos."
    ),
    "CWE-862": (
        "Aplicar middlewares o decoradores de autorización basada en roles (RBAC) en todos los "
        "endpoints administrativos o sensibles."
    ),
    "CWE-287": (
        "Validar firma, emisor y expiración de los tokens JWT con algoritmos robustos (RS256/ES256) "
        "y rechazar tokens sin firma."
    ),
    "CWE-327": (
        "Reemplazar algoritmos débiles (MD5, SHA1, DES, ECB) por Argon2id/bcrypt para contraseñas "
        "y AES-GCM o SHA-256+ según corresponda."
    ),
    "CWE-798": (
        "Eliminar secretos y credenciales del código fuente; inyectarlos mediante variables de "
        "entorno o un gestor de secretos seguro."
    ),
    "CWE-16": (
        "Desactivar el modo depuración en producción, restringir orígenes CORS permitidos y "
        "ejecutar contenedores con usuarios sin privilegios root."
    ),
    "CWE-918": (
        "Validar URLs de destino contra una lista blanca de dominios permitidos y bloquear rangos "
        "de red interna o metadatos (RFC 1918, localhost, 169.254.169.254)."
    ),
    "CWE-770": (
        "Configurar limitación de tasa (rate limiting), cuotas por cliente, límites de tamaño de "
        "payload y paginación obligatoria en los endpoints expuestos."
    ),
    "CWE-915": (
        "Definir DTOs o esquemas de validación con listas blancas explícitas de campos permitidos "
        "evitando enlazar directamente el cuerpo completo de la petición."
    ),
    "CWE-703": (
        "Capturar excepciones específicas, registrar el detalle únicamente en logs internos y "
        "devolver respuestas de error genéricas sin trazas de pila."
    ),
    "CWE-778": (
        "Registrar intentos fallidos de autenticación, rechazos de autorización y operaciones "
        "críticas en logs estructurados sin exponer datos sensibles."
    ),
    "CWE-120": (
        "Validar el tamaño de entrada y usar APIs con límites explícitos; preferir contenedores "
        "seguros que administren su propia capacidad."
    ),
    "CWE-134": (
        "Usar una cadena de formato constante y pasar el texto variable como argumento de datos."
    ),
    "CWE-416": (
        "No reutilizar punteros después de liberar memoria; preferir RAII y tipos de propiedad "
        "que administren el ciclo de vida."
    ),
    "CWE-22": (
        "Normalizar y resolver la ruta final, comprobar que permanezca dentro del directorio "
        "permitido y rechazar segmentos de traversal."
    ),
    "CWE-129": (
        "Validar el índice contra el tamaño del contenedor antes de leer o escribir y usar APIs "
        "con comprobación de límites."
    ),
    "CWE-338": (
        "Generar códigos de acceso con un CSPRNG del sistema operativo y suficiente entropía."
    ),
    "CWE-502": (
        "Evitar deserializar datos externos con pickle, ObjectInputStream u otras APIs inseguras; "
        "usar formatos con esquemas y validación explícita."
    ),
    "CWE-347": (
        "Validar la firma JWT con un algoritmo explícito y una clave confiable; rechazar tokens "
        "sin firma o con la verificación desactivada."
    ),
    "CWE-295": (
        "Mantener la validación TLS predeterminada y confiar solo en certificados verificados; "
        "no aceptar todos los certificados."
    ),
    "CWE-79": (
        "Escapar la salida según el contexto o usar plantillas y APIs que codifiquen "
        "automáticamente los datos insertados en HTML."
    ),
}

RECOMMENDATIONS_BY_OWASP: Dict[str, str] = {
    "A01:2025": (
        "Reforzar el control de acceso verificando permisos por rol y pertenencia del objeto en "
        "el servidor, y restringir peticiones salientes a destinos autorizados."
    ),
    "A02:2025": (
        "Endurecer la configuración de seguridad: deshabilitar debug, restringir CORS y aplicar "
        "mínimo privilegio en servicios y contenedores."
    ),
    "A03:2025": (
        "Fijar versiones verificadas de dependencias, auditar paquetes de terceros y validar la "
        "integridad de artefactos en el pipeline CI/CD."
    ),
    "A04:2025": (
        "Proteger secretos fuera del repositorio y emplear algoritmos criptográficos modernos "
        "(Argon2id/bcrypt y AES-GCM)."
    ),
    "A05:2025": (
        "Parametrizar consultas y comandos evitando concatenar entradas externas en intérpretes "
        "SQL, NoSQL o del sistema operativo."
    ),
    "A06:2025": (
        "Incorporar límites de consumo (rate limiting), paginación y DTOs estrictos desde el "
        "diseño de los contratos del servicio."
    ),
    "A07:2025": (
        "Exigir autenticación robusta, verificación estricta de firmas/expiración de sesiones o "
        "JWT y protección contra fuerza bruta."
    ),
    "A08:2025": (
        "Validar firmas e integridad de datos serializados, artefactos y actualizaciones antes "
        "de procesarlos."
    ),
    "A09:2025": (
        "Centralizar trazas de auditoría de eventos de seguridad y configurar alertas tempranas "
        "sin filtrar secretos en los logs."
    ),
    "A10:2025": (
        "Manejar condiciones excepcionales de forma explícita y segura sin silenciar errores ni "
        "exponer stack traces al cliente."
    ),
    "API1:2023": (
        "Validar autorización a nivel de objeto (BOLA) comprobando que el sujeto autenticado sea "
        "propietario o tenga permiso sobre el ID solicitado."
    ),
    "API2:2023": (
        "Proteger flujos de autenticación de API, externalizar secretos de firma y validar "
        "estrictamente tokens en cada solicitud."
    ),
    "API3:2023": (
        "Restringir propiedades legibles y modificables mediante esquemas/DTOs explícitos para "
        "prevenir asignación masiva y exposición excesiva."
    ),
    "API4:2023": (
        "Aplicar rate limiting, timeouts, límites de memoria/payload y paginación para evitar "
        "agotamiento de recursos."
    ),
    "API5:2023": (
        "Implementar validación centralizada de roles y permisos a nivel de función/endpoint "
        "denegando el acceso por defecto."
    ),
    "API6:2023": (
        "Proteger flujos de negocio sensibles mediante controles anti-automatización y límites "
        "transaccionales."
    ),
    "API7:2023": (
        "Restringir peticiones HTTP salientes con listas blancas de hosts/esquemas y bloquear "
        "direcciones IP internas."
    ),
    "API8:2023": (
        "Aplicar configuraciones seguras en cabeceras HTTP, CORS, TLS y desactivar modos de "
        "diagnóstico en entornos productivos."
    ),
    "API9:2023": (
        "Mantener actualizado el inventario de versiones y rutas expuestas retirando endpoints "
        "obsoletos o de depuración."
    ),
    "API10:2023": (
        "Validar y sanitizar toda respuesta proveniente de APIs externas antes de confiar en sus "
        "datos."
    ),
}


def _extract_owasp_code(raw_value: Any) -> str:
    if not raw_value:
        return ""
    token = str(raw_value).strip().split()[0]
    return token if token != "N/A" else ""


def resolve_recommendation(finding: Dict[str, Any]) -> str:
    cwe = str(finding.get("cwe") or "").strip().upper()
    if cwe in RECOMMENDATIONS_BY_CWE:
        return RECOMMENDATIONS_BY_CWE[cwe]

    for field in ("owasp_top10", "owasp_api", "category"):
        code = _extract_owasp_code(finding.get(field))
        if code in RECOMMENDATIONS_BY_OWASP:
            return RECOMMENDATIONS_BY_OWASP[code]

    return DEFAULT_RECOMMENDATION


def format_finding_for_output(
    finding: Dict[str, Any], include_snippets: bool = False
) -> Dict[str, Any]:
    raw_service = finding.get("microservice") or finding.get("service")
    microservice = (
        "(raíz)"
        if not raw_service or str(raw_service).strip() in {"", "infrastructure"}
        else str(raw_service)
    )
    description = str(finding.get("description") or finding.get("problem") or "")
    owasp_top10 = str(finding.get("owasp_top10") or "N/A")
    owasp_api = str(finding.get("owasp_api") or "N/A")
    category = str(
        finding.get("category")
        or (owasp_top10 if owasp_top10 != "N/A" else owasp_api)
    )
    recommendation = resolve_recommendation(finding)

    formatted: Dict[str, Any] = {
        "id": finding.get("id", ""),
        "microservice": microservice,
        "service": microservice,
        "file": str(finding.get("file", "")).replace("\\", "/"),
        "line": int(finding.get("line", 1)),
        "category": category,
        "cwe": str(finding.get("cwe", "CWE-000")),
        "owasp_top10": owasp_top10,
        "owasp_api": owasp_api,
        "severity": str(finding.get("severity", "Media")),
        "confidence": float(finding.get("confidence", 0.0)),
        "description": description,
        "problem": description,
        "recommendation": recommendation,
        "blocking": bool(finding.get("blocking", False)),
        "status": str(finding.get("status", "Requiere verificación")),
    }
    if "technical_category" in finding:
        formatted["technical_category"] = finding["technical_category"]
    if "detection_method" in finding:
        formatted["detection_method"] = finding["detection_method"]
    if include_snippets and finding.get("evidence") is not None:
        formatted["evidence"] = str(finding["evidence"])
    return formatted


def render_console_summary(scan_result: Dict[str, Any]) -> None:
    """
    Imprime el resumen del análisis en stdout sin exponer código fuente ni secretos.
    """
    findings = scan_result.get("findings", [])
    overall_result = scan_result.get("overall_result", "PASS")
    blocking_count = scan_result.get(
        "blocking_findings_count",
        sum(1 for f in findings if f.get("blocking")),
    )
    fail_on = scan_result.get("fail_on")

    print("========================================")
    print("VULNMINER - SECURITY SCAN")
    print("========================================")
    print(f"Proyecto: {scan_result.get('project_name', '')}")
    print(f"Microservicios identificados: {scan_result.get('microservices_count', 0)}")
    print(f"Archivos analizados: {scan_result.get('files_analyzed_count', 0)}")
    print(f"Hallazgos potenciales: {len(findings)}")
    print(f"Hallazgos bloqueantes: {blocking_count} (política: {fail_on or 'modo informativo'})")
    print(f"Estado global: {overall_result}")

    for idx, raw_f in enumerate(findings, 1):
        f = format_finding_for_output(raw_f, include_snippets=False)
        print("----------------------------------------")
        print(f"HALLAZGO {idx:03d}")
        print(f"Microservicio: {f['microservice']}")
        print(f"Archivo: {f['file']}")
        print(f"Linea: {f['line']}")
        print(f"Categoría: {f['category']}")
        print(f"OWASP Top 10: {f['owasp_top10']}")
        print(f"OWASP API: {f['owasp_api']}")
        print("Problema potencial:")
        print(f"{f['description']}")
        print(f"Confianza del modelo: {f['confidence']:.2f}")
        print(f"Severidad estimada: {f['severity']}")
        print(f"Bloqueante: {'Sí' if f['blocking'] else 'No'}")
        print(f"Estado: {f['status']}")

    print("----------------------------------------")
    print("REPORTES GENERADOS")
    for r in scan_result.get("reports_generated", []):
        print(r)
    print("========================================")


def generate_json_report(scan_result: Dict[str, Any], output_path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    include_snippets = bool(scan_result.get("include_snippets", False))
    payload = dict(scan_result)
    payload["findings"] = [
        format_finding_for_output(f, include_snippets=include_snippets)
        for f in scan_result.get("findings", [])
    ]
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def generate_html_report(scan_result: Dict[str, Any], output_path: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    include_snippets = bool(scan_result.get("include_snippets", False))
    raw_findings: List[Dict[str, Any]] = scan_result.get("findings", [])
    findings = [format_finding_for_output(f, include_snippets=include_snippets) for f in raw_findings]

    p_name = escape(str(scan_result.get("project_name", "proyecto")))
    n_services = scan_result.get("microservices_count", len(scan_result.get("microservices", [])))
    n_files = scan_result.get("files_analyzed_count", 0)
    n_vulns = len(findings)
    overall_result = str(scan_result.get("overall_result", "PASS"))
    escaped_overall = escape(overall_result)
    error_message = scan_result.get("error")

    overall_color = {
        "PASS": "#00b894",
        "FAIL": "#d63031",
        "ERROR": "#e17055",
    }.get(overall_result, "#0984e3")

    sev_counts = {"Crítica": 0, "Alta": 0, "Media": 0, "Baja": 0}
    for f in findings:
        s = f.get("severity", "Media")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    error_banner = ""
    if error_message:
        error_banner = (
            f'<div class="error-banner"><strong>Error durante el análisis:</strong> '
            f"{escape(str(error_message))}</div>"
        )

    findings_rows = ""
    for idx, f in enumerate(findings, 1):
        sev_badge_color = {
            "Crítica": "#d63031",
            "Alta": "#e17055",
            "Media": "#fdcb6e; color: #2d3436;",
            "Baja": "#00b894",
        }.get(f["severity"], "#0984e3")

        safe = {
            key: escape(str(f.get(key, "")))
            for key in [
                "severity",
                "category",
                "owasp_top10",
                "owasp_api",
                "cwe",
                "confidence",
                "microservice",
                "file",
                "line",
                "description",
                "recommendation",
            ]
        }

        blocking_badge = (
            '<span class="badge" style="background-color: #d63031">BLOQUEANTE</span>'
            if f.get("blocking")
            else '<span class="badge" style="background-color: #636e72">NO BLOQUEANTE</span>'
        )

        snippet_section = ""
        if include_snippets and f.get("evidence"):
            escaped_evidence = escape(str(f["evidence"]))
            snippet_section = f"""
                <details>
                    <summary>Ver Evidencia Técnica (Fragmento de Código)</summary>
                    <pre><code>{escaped_evidence}</code></pre>
                </details>"""

        findings_rows += f"""
        <div class="finding-card">
            <div class="finding-header">
                <div>
                    <span class="finding-id">HALLAZGO #{idx:03d}</span>
                    <span class="badge" style="background-color: {sev_badge_color}">{safe['severity']}</span>
                    {blocking_badge}
                    <span class="badge badge-owasp">{safe['owasp_top10']}</span>
                    <span class="badge badge-api">{safe['owasp_api']}</span>
                    <span class="badge badge-cwe">{safe['cwe']}</span>
                </div>
                <div class="confidence">Confianza Modelo: <strong>{f['confidence']*100:.1f}%</strong></div>
            </div>
            <div class="finding-body">
                <p><strong>Microservicio:</strong> <code>{safe['microservice']}</code> | <strong>Archivo:</strong> <code>{safe['file']}</code> (Línea: {safe['line']})</p>
                <p><strong>Categoría:</strong> {safe['category']}</p>
                <p><strong>Descripción:</strong> {safe['description']}</p>
                <p><strong>Recomendación:</strong> {safe['recommendation']}</p>{snippet_section}
            </div>
        </div>
        """

    html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reporte de Vulnerabilidades - {p_name}</title>
    <style>
        :root {{
            --primary: #2d3436;
            --secondary: #0984e3;
            --bg: #f8f9fa;
            --card-bg: #ffffff;
            --text: #2d3436;
            --border: #dfe6e9;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text);
            margin: 0;
            padding: 30px 20px;
        }}
        .container {{
            max-width: 1100px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(135deg, #1e3799, #0c2461);
            color: white;
            padding: 35px;
            border-radius: 12px;
            box-shadow: 0 4px 15px rgba(0,0,0,0.1);
            margin-bottom: 30px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 16px;
        }}
        .header h1 {{ margin: 0 0 10px 0; font-size: 28px; }}
        .header p {{ margin: 0; opacity: 0.9; }}
        .overall-pill {{
            padding: 10px 22px;
            border-radius: 999px;
            font-size: 20px;
            font-weight: 800;
            color: white;
            letter-spacing: 0.5px;
            background-color: {overall_color};
        }}
        .error-banner {{
            background: #ffeaa7;
            border-left: 5px solid #d63031;
            padding: 15px 20px;
            border-radius: 8px;
            margin-bottom: 25px;
        }}
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .metric-card {{
            background: var(--card-bg);
            padding: 20px;
            border-radius: 10px;
            border: 1px solid var(--border);
            text-align: center;
            box-shadow: 0 2px 8px rgba(0,0,0,0.05);
        }}
        .metric-value {{
            font-size: 32px;
            font-weight: bold;
            color: var(--secondary);
            margin-bottom: 5px;
        }}
        .metric-label {{ font-size: 14px; color: #636e72; text-transform: uppercase; }}
        .finding-card {{
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 10px;
            margin-bottom: 20px;
            overflow: hidden;
            box-shadow: 0 2px 8px rgba(0,0,0,0.05);
        }}
        .finding-header {{
            background: #f1f2f6;
            padding: 15px 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border);
            flex-wrap: wrap;
            gap: 8px;
        }}
        .finding-id {{ font-weight: bold; font-size: 16px; margin-right: 10px; }}
        .finding-body {{ padding: 20px; }}
        .badge {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
            color: white;
            margin-right: 6px;
        }}
        .badge-owasp {{ background-color: #6c5ce7; }}
        .badge-api {{ background-color: #00cec9; color: #2d3436; }}
        .badge-cwe {{ background-color: #b2bec3; color: #2d3436; }}
        code {{ background: #f1f2f6; padding: 2px 6px; border-radius: 4px; font-family: monospace; }}
        pre {{
            background: #ffffff;
            color: #000000;
            padding: 15px;
            border-radius: 8px;
            overflow-x: auto;
            font-size: 13px;
        }}
        pre code {{
            background: transparent;
            color: inherit;
            padding: 0;
        }}
        summary {{ cursor: pointer; color: var(--secondary); font-weight: bold; margin-top: 10px; }}
        .footer {{
            text-align: center;
            margin-top: 40px;
            color: #74b9ff;
            font-size: 13px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>VulnMiner: Reporte de Auditoría y Seguridad de Microservicios</h1>
                <p><strong>Proyecto Analizado:</strong> {p_name} | <strong>Estándares:</strong> OWASP Top 10:2025 &amp; OWASP API Security Top 10:2023</p>
                <p><strong>Motor de Minería de Datos:</strong> Clasificador Supervisado SEMMA (Sin LLMs)</p>
            </div>
            <div class="overall-pill">{escaped_overall}</div>
        </div>

        {error_banner}

        <div class="metrics-grid">
            <div class="metric-card">
                <div class="metric-value" style="color: {overall_color};">{escaped_overall}</div>
                <div class="metric-label">Resultado Global</div>
            </div>
            <div class="metric-card">
                <div class="metric-value">{n_services}</div>
                <div class="metric-label">Microservicios</div>
            </div>
            <div class="metric-card">
                <div class="metric-value">{n_files}</div>
                <div class="metric-label">Archivos Analizados</div>
            </div>
            <div class="metric-card">
                <div class="metric-value" style="color: #d63031;">{n_vulns}</div>
                <div class="metric-label">Hallazgos Potenciales</div>
            </div>
            <div class="metric-card">
                <div class="metric-value" style="color: #e17055;">{sev_counts['Crítica'] + sev_counts['Alta']}</div>
                <div class="metric-label">Críticos / Altos</div>
            </div>
        </div>

        <h2>Detalle de Hallazgos Clasificados</h2>
        {findings_rows if findings_rows else '<p>No se identificaron patrones de vulnerabilidad con la confianza requerida.</p>'}

        <div class="footer">
            <p>Generado automáticamente por VulnMiner CLI | Universidad de las Fuerzas Armadas ESPE</p>
        </div>
    </div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(line.rstrip() for line in html_content.splitlines()) + "\n")
