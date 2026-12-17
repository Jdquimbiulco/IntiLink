"""
Módulo de Extracción de Fragmentos de Código y Bloques de Configuración
Segmenta los archivos en bloques contextuales con números de línea para análisis del modelo.
"""

import os
import re
from typing import List, Dict, Any

def extract_code_candidates(file_info: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Lee un archivo fuente o configuración y extrae bloques candidatos con contexto de línea.
    """
    candidates = []
    file_path = file_info["absolute_path"]

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        return candidates

    if not lines:
        return candidates

    total_lines = len(lines)

    # 1. Ventana deslizante para capturar construcciones multilínea (1 a 5 líneas)
    window_size = 4
    step = 2

    for i in range(0, total_lines, step):
        chunk_lines = lines[i:i + window_size]
        chunk_text = "".join(chunk_lines).strip()

        # Filtrar fragmentos vacíos o puramente comentarios triviales
        if not chunk_text or len(chunk_text) < 15:
            continue

        first_non_empty = next((offset for offset, raw in enumerate(chunk_lines) if raw.strip()), 0)
        start_line = int(i + first_non_empty + 1)

        candidates.append({
            "service": file_info["service"],
            "file": str(file_info["relative_path"]).replace("\\", "/"),
            "start_line": start_line,
            "snippet_start_line": start_line,
            "snippet": chunk_text
        })

    # 2. Análisis por patrones clave directos para no perder declaraciones puntuales
    for idx, line in enumerate(lines):
        line_clean = line.strip()
        if not line_clean or line_clean.startswith("//") or line_clean.startswith("#"):
            continue

        # Si contiene palabras clave de interés en seguridad y endpoints de microservicios
        if re.search(
            r'(execute|query|password|secret|key|system|exec|popen|sprintf|snprintf|mysql_query|sqlite3_exec|'
            r'shell_exec|passthru|proc_open|subprocess|strcpy|strcat|gets|printf|rand|delete|ifstream|ofstream|'
            r'std::array|scores|index|md5|sha1|cors|debug|openStream|axios|fetch|pass|jwt|'
            r'pickle|unserialize|marshal|objectinputstream|binaryformatter|insecureskipverify|'
            r'servercertificate|rejectunauthorized|innerhtml|chmod|autoindex|privileged|cidr_blocks|'
            r'allow_origins|enableCors|include-stacktrace|exposure|USER\s+root|createStatement|createNativeQuery|'
            r'PreAuthorize|UseGuards|RolesGuard|@GetMapping|@PostMapping|@PutMapping|@DeleteMapping|@PatchMapping|'
            r'@Get\(|@Post\(|@Put\(|@Delete\(|@app\.|@router\.|requests\.|urllib|setattr|copyProperties|'
            r'findById|traceback|except\s+Exception|catch\s*\(|proxy_pass|API_KEY|TOKEN|MessageDigest|'
            r'Process\.Start|Runtime\.getRuntime|HttpClient|curl_exec)',
            line_clean,
            re.IGNORECASE,
        ):
            # Tomar línea con 1 anterior y 2 posteriores como contexto para capturar sentencias multilínea
            ctx_start = max(0, idx - 1)
            ctx_end = min(total_lines, idx + 3)
            context_lines = lines[ctx_start:ctx_end]
            context_snippet = "".join(context_lines).strip()
            first_context_line = next(
                (offset for offset, raw in enumerate(context_lines) if raw.strip()),
                0,
            )

            candidates.append({
                "service": file_info["service"],
                "file": str(file_info["relative_path"]).replace("\\", "/"),
                "start_line": int(idx + 1),
                "snippet_start_line": int(ctx_start + first_context_line + 1),
                "evidence_line": int(idx + 1),
                "snippet": context_snippet
            })

    return candidates
