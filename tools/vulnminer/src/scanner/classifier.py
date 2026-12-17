"""
Módulo de Clasificación e Inferencia con Modelos de Minería de Datos
Utiliza el pipeline y modelo serializados de SEMMA para clasificar patrones y asociar estándares OWASP.
"""

import os
import json
import re
import joblib
import numpy as np
from typing import List, Dict, Any

from src.semma.modify import CodeSecurityFeatureExtractor

# Mapeo descriptivo amigable para el reporte
CATEGORY_DESCRIPTIONS = {
    "SQL_INJECTION": "Inyección SQL mediante concatenación directa de parámetros en consulta",
    "COMMAND_INJECTION": "Inyección de comandos del sistema operativo sin sanitización",
    "BOLA_IDOR": "Autorización insuficiente a nivel de objeto (BOLA/IDOR)",
    "MISSING_FUNCTION_AUTH": "Falta de control de acceso a nivel de función o endpoint privilegiado",
    "BROKEN_AUTHENTICATION": "Mecanismo defectuoso de autenticación o verificación de token JWT insegura",
    "WEAK_CRYPTO_HASH": "Uso de algoritmo criptográfico débil u obsoleto (MD5/SHA1/DES)",
    "HARDCODED_SECRET": "Credenciales, secretos JWT o llaves privadas embebidas en código/configuración",
    "SECURITY_MISCONFIG": "Configuración de seguridad incorrecta o modo depuración activo",
    "SSRF": "Falsificación de solicitudes del lado del servidor (SSRF) con URL no neutralizada",
    "RATE_LIMIT_ABSENCE": "Ausencia de límite de consumo de recursos o rate limiting en endpoint",
    "MASS_ASSIGNMENT": "Modificación no controlada de propiedades del objeto (Mass Assignment)",
    "EXCEPTIONAL_HANDLING": "Manejo inadecuado de excepciones o silenciamiento de fallas críticas",
    "BUFFER_OVERFLOW": "Copia potencialmente insegura hacia un búfer de tamaño fijo",
    "FORMAT_STRING": "Uso de una cadena controlable como formato de salida",
    "USE_AFTER_FREE": "Acceso a memoria después de liberarla",
    "PATH_TRAVERSAL": "Construcción de rutas con datos externos sin validación",
    "OUT_OF_BOUNDS_READ": "Acceso a un array con un índice sin validar",
    "WEAK_RANDOM": "Uso de un generador pseudoaleatorio no criptográfico para un código sensible",
    "UNSAFE_DESERIALIZATION": "Deserialización de datos no confiables con una API insegura",
    "JWT_SIGNATURE_VALIDATION": "Aceptación de tokens JWT sin validar su firma",
    "TLS_CERTIFICATE_VALIDATION_DISABLED": "Validación del certificado TLS desactivada",
    "XSS": "Inserción de datos no confiables en contenido HTML sin escape",
}

EVIDENCE_PATTERNS = {
    "SQL_INJECTION": (
        r"\b(select|insert|update|delete)\b.*(\+|f[\"']|\$\{|%s|\.format)|"
        r"\b(query|executequery|mysql_query|sqlite3_exec|sqlite3_prepare_v2)\s*\(|"
        r"\b(sprintf|snprintf)\s*\([^)]*\b(select|insert|update|delete)\b"
    ),
    "COMMAND_INJECTION": (
        r"\b(?:os\.system\s*\(|subprocess(?:\.\w+)?\s*\(|execsync\s*\(|runtime\.getruntime\s*\(|"
        r"processbuilder\s*\(|system\s*\(|popen\s*\(|execve\s*\(|shell_exec\s*\(|passthru\s*\(|"
        r"proc_open\s*\(|process\.start\s*\()"
    ),
    "WEAK_CRYPTO_HASH": r"\b(md5|sha1|des|ecb)\b",
    "HARDCODED_SECRET": r"(password|secret|api[_-]?key|private[_-]?key)\s*[:=]",
    "SECURITY_MISCONFIG": r"(debug\s*=\s*true|origin\s*:\s*['\"]\*|csrf\(\)\.disable|user root)",
    "SSRF": r"\b(requests\.get|urllib\.request|urlopen|openstream|axios\.get|fetch|curl_exec)\s*\(",
    "MASS_ASSIGNMENT": r"\b(setattr|copyproperties|findbyidandupdate|req\.body)\b",
    "EXCEPTIONAL_HANDLING": r"(except\s+exception|catch\s*\(|traceback\.format_exc)",
}

C_FORMATTED_SQL_PATTERN = re.compile(
    r"\b(?:sprintf|snprintf|asprintf)\s*\([^;]*\b(select|insert|update|delete)\b[^;]*%s"
    r"[^;]*\)\s*;?[\s\S]{0,500}\b(?:mysql_query|sqlite3_exec|sqlite3_prepare_v2|"
    r"pqexec|sqlexecdirect)\s*\(",
    re.IGNORECASE,
)
MULTILANGUAGE_SQL_INJECTION_PATTERN = re.compile(
    r"""['"`]?\s*(?P<location>\b(?:select|insert|update|delete)\b)"""
    r"""[\s\S]{0,220}(?:\+\s*\$?\w+|\.\s*\$?\w+|\$\{[^}]+\}|#\{[^}]+\}|%s)""",
    re.IGNORECASE,
)
MULTILANGUAGE_COMMAND_INJECTION_PATTERN = re.compile(
    r"(?P<location>\bsubprocess\.(?:run|call|Popen|check_output)\s*\([^)]*\bshell\s*=\s*true|"
    r"\bexec\.Command\s*\(\s*[\"'](?:sh|bash)[\"'][\s\S]{0,80}?[\"']-c[\"']\s*,\s*\w+|"
    r"\bProcess\.Start\s*\([^;\n]*\+\s*\w+|"
    r"\b(?:os\.)?system\s*\(\s*\w+\s*\)|"
    r"\bshell_exec\s*\(\s*\$\w+|"
    r"\beval\s+[\"']?\$\w+)",
    re.IGNORECASE,
)
STATIC_SIGNATURE_CONFIDENCE = 0.80
STATIC_SIGNATURES = (
    (
        "UNSAFE_DESERIALIZATION",
        re.compile(
            r"(?P<location>\b(?:pickle\.(?:loads?|Unpickler)|unserialize|Marshal\.load)\s*\(|"
            r"\bnew\s+ObjectInputStream\s*\(|\.\s*readObject\s*\(|"
            r"\b(?:BinaryFormatter|LosFormatter)\b[\s\S]{0,160}\.Deserialize\s*\()",
            re.IGNORECASE,
        ),
    ),
    ("COMMAND_INJECTION", MULTILANGUAGE_COMMAND_INJECTION_PATTERN),
    (
        "JWT_SIGNATURE_VALIDATION",
        re.compile(
            r"""(?P<location>\bjwt\.decode\s*\([^)]*(?:["']?verify_signature["']?\s*:\s*false|"""
            r"""verify\s*=\s*false))""",
            re.IGNORECASE,
        ),
    ),
    (
        "TLS_CERTIFICATE_VALIDATION_DISABLED",
        re.compile(
            r"(?P<location>ServerCertificateCustomValidationCallback\s*=\s*[^;\n]*=>\s*true|"
            r"InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|"
            r"\bverify\s*=\s*false\b|VERIFY_NONE)",
            re.IGNORECASE,
        ),
    ),
    ("SQL_INJECTION", MULTILANGUAGE_SQL_INJECTION_PATTERN),
    ("SQL_INJECTION", C_FORMATTED_SQL_PATTERN),
    (
        "WEAK_CRYPTO_HASH",
        re.compile(
            r"""(?P<location>\b(?:MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|"""
            r"""Digest::(?:MD5|SHA1)\.\w+|crypto\.createHash\s*\(\s*["'](?:md5|sha1)["']|"""
            r"""MD5\.Create\s*\(|md5(?:_sum|_init)?\s*\(|sha1\s*\())""",
            re.IGNORECASE,
        ),
    ),
    (
        "HARDCODED_SECRET",
        re.compile(
            r"""(?P<location>\b\w*(?:password|passwd|secret|token|api[_-]?key)\w*"""
            r"""\s*[:=]\s*["'][^"'$\r\n]{8,}["'])""",
            re.IGNORECASE,
        ),
    ),
    (
        "SECURITY_MISCONFIG",
        re.compile(
            r"(?P<location>\bprivileged\s*:\s*true\b|"
            r"\bcidr_blocks\s*=\s*\[[^\]]*0\.0\.0\.0/0|"
            r"\bautoindex\s+on\b|\bchmod\s+0?777\b|"
            r"\bsslmode\s*=\s*disabled\b|\bpermissions\s*:\s*write-all\b|"
            r"\bUSER\s+root\b|\bdebug\s*=\s*true\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "XSS",
        re.compile(
            r"""(?P<location>\.innerHTML\s*=\s*(?:[^;\n]*\+|`[^`]*\$\{)|"""
            r"""fmt\.Fprintf\s*\([^,\n]+,\s*["'][^"']*<[^"']*%s)""",
            re.IGNORECASE,
        ),
    ),
    (
        "PATH_TRAVERSAL",
        re.compile(
            r"(?P<location>(?:Path|Paths)\.get\s*\([^)]*\b(?:filename|fileName|relativePath)\b|"
            r"\.resolve\s*\(\s*(?:filename|fileName|relativePath)\b|"
            r"path\.join\s*\([^)]*\b(?:filename|fileName|reportName)\b|"
            r"__DIR__\s*\.\s*['\"][^'\"]*['\"]\s*\.\s*\$(?:filename|fileName))",
            re.IGNORECASE,
        ),
    ),
    (
        "BUFFER_OVERFLOW",
        re.compile(
            r"\b(?:char|wchar_t)\s+\w+\s*\[\s*\d+\s*\][\s\S]{0,200}"
            r"(?P<location>\b(?:strcpy|strcat)\s*\()\s*\w+\s*,\s*\w+",
            re.IGNORECASE,
        ),
    ),
    ("FORMAT_STRING", re.compile(r"\bprintf\s*\(\s*[A-Za-z_]\w*\s*\)", re.IGNORECASE)),
    (
        "USE_AFTER_FREE",
        re.compile(r"\bdelete\s+(?P<pointer>\w+)\s*;[\s\S]{0,200}\*\s*(?P=pointer)\b", re.IGNORECASE),
    ),
    (
        "PATH_TRAVERSAL",
        re.compile(
            r"\b(?:std::)?(?:ifstream|ofstream)\s+\w+\s*\(\s*[\"'][^\"']*[/\\][\"']\s*\+\s*\w+",
            re.IGNORECASE,
        ),
    ),
    (
        "OUT_OF_BOUNDS_READ",
        re.compile(
            r"\bstd::array\s*<[^>]+,\s*\d+\s*>\s*(?P<array>\w+)"
            r"[\s\S]{0,200}(?P<location>\b(?P=array)\s*\[\s*(?:index|idx|position)\s*\])",
            re.IGNORECASE,
        ),
    ),
    (
        "WEAK_RANDOM",
        re.compile(
            r"\b\w*(?:access|auth|verification|reset|session)\w*\s*\([^)]*\)"
            r"[\s\S]{0,160}(?P<location>\brand\s*\()",
            re.IGNORECASE,
        ),
    ),
)

OWASP_CATEGORY_NAMES = {
    "A01:2025": "A01:2025 Broken Access Control",
    "A02:2025": "A02:2025 Security Misconfiguration",
    "A03:2025": "A03:2025 Software Supply Chain Failures",
    "A04:2025": "A04:2025 Cryptographic Failures",
    "A05:2025": "A05:2025 Injection",
    "A06:2025": "A06:2025 Insecure Design",
    "A07:2025": "A07:2025 Authentication Failures",
    "A08:2025": "A08:2025 Software or Data Integrity Failures",
    "A09:2025": "A09:2025 Security Logging and Alerting Failures",
    "A10:2025": "A10:2025 Mishandling of Exceptional Conditions",
    "API1:2023": "API1:2023 Broken Object Level Authorization",
    "API2:2023": "API2:2023 Broken Authentication",
    "API3:2023": "API3:2023 Broken Object Property Level Authorization",
    "API4:2023": "API4:2023 Unrestricted Resource Consumption",
    "API5:2023": "API5:2023 Broken Function Level Authorization",
    "API6:2023": "API6:2023 Unrestricted Access to Sensitive Business Flows",
    "API7:2023": "API7:2023 Server Side Request Forgery",
    "API8:2023": "API8:2023 Security Misconfiguration",
    "API9:2023": "API9:2023 Improper Inventory Management",
    "API10:2023": "API10:2023 Unsafe Consumption of APIs",
}

class VulnerabilityClassifierEngine:
    def __init__(self, model_dir: str = None, data_dir: str = None):
        base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
        if model_dir is None:
            model_dir = os.path.join(base_dir, "models")
        if data_dir is None:
            data_dir = os.path.join(base_dir, "data", "processed")

        self.model_dir = model_dir
        self.pipeline_path = os.path.join(model_dir, "feature_pipeline.joblib")
        self.encoder_path = os.path.join(model_dir, "label_encoder.joblib")
        self.model_path = os.path.join(model_dir, "vulnerability_classifier.joblib")
        self.mapping_path = os.path.join(data_dir, "cwe_owasp_mapping.json")
        self.catalog_path = os.path.join(base_dir, "data", "reference", "owasp_catalog.json")

        self._load_artifacts()

    def _load_artifacts(self):
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"Modelo no encontrado en {self.model_path}. Ejecute el pipeline SEMMA primero.")

        self.pipeline = joblib.load(self.pipeline_path)
        self.label_encoder = joblib.load(self.encoder_path)
        self.model = joblib.load(self.model_path)

        with open(self.mapping_path, "r", encoding="utf-8") as f:
            mapping_data = json.load(f)
            self.mappings = {m["cwe"]: m for m in mapping_data["mappings"]}

        self.owasp_names = dict(OWASP_CATEGORY_NAMES)
        if os.path.exists(self.catalog_path):
            try:
                with open(self.catalog_path, "r", encoding="utf-8") as f:
                    catalog_data = json.load(f)
                for entry in catalog_data.get("categories", []):
                    cat_id = entry.get("id")
                    cat_name = entry.get("name")
                    if cat_id and cat_name:
                        self.owasp_names[cat_id] = f"{cat_id} {cat_name}"
            except (OSError, json.JSONDecodeError):
                pass

        # Mapeo por categoría técnica
        self.cat_to_cwe = {
            "SQL_INJECTION": "CWE-89",
            "COMMAND_INJECTION": "CWE-78",
            "BOLA_IDOR": "CWE-639",
            "MISSING_FUNCTION_AUTH": "CWE-862",
            "BROKEN_AUTHENTICATION": "CWE-287",
            "WEAK_CRYPTO_HASH": "CWE-327",
            "HARDCODED_SECRET": "CWE-798",
            "SECURITY_MISCONFIG": "CWE-16",
            "SSRF": "CWE-918",
            "RATE_LIMIT_ABSENCE": "CWE-770",
            "MASS_ASSIGNMENT": "CWE-915",
            "EXCEPTIONAL_HANDLING": "CWE-703",
            "BUFFER_OVERFLOW": "CWE-120",
            "FORMAT_STRING": "CWE-134",
            "USE_AFTER_FREE": "CWE-416",
            "PATH_TRAVERSAL": "CWE-22",
            "OUT_OF_BOUNDS_READ": "CWE-129",
            "WEAK_RANDOM": "CWE-338",
            "UNSAFE_DESERIALIZATION": "CWE-502",
            "JWT_SIGNATURE_VALIDATION": "CWE-347",
            "TLS_CERTIFICATE_VALIDATION_DISABLED": "CWE-295",
            "XSS": "CWE-79",
        }

    def predict_candidates(
        self,
        candidates: List[Dict[str, Any]],
        confidence_threshold: float = 0.60,
        standards: set[str] | None = None,
    ) -> List[Dict[str, Any]]:
        if not candidates:
            return []

        snippets = [c["snippet"] for c in candidates]
        X = self.pipeline.transform(snippets)

        predictions = self.model.predict(X)
        probabilities = self.model.predict_proba(X)

        findings = []
        finding_counter = 1
        seen_locations = set()

        for idx, (pred_idx, probas) in enumerate(zip(predictions, probabilities)):
            predicted_class = self.label_encoder.inverse_transform([pred_idx])[0]
            confidence = float(np.max(probas))
            detection_method = "ml"
            snippet = candidates[idx]["snippet"]

            static_match = next(
                (
                    (category, match)
                    for category, pattern in STATIC_SIGNATURES
                    if (match := pattern.search(snippet))
                ),
                None,
            )
            if static_match:
                if STATIC_SIGNATURE_CONFIDENCE < confidence_threshold:
                    continue
                predicted_class = static_match[0]
                confidence = STATIC_SIGNATURE_CONFIDENCE
                detection_method = "static_signature"
            elif predicted_class == "SAFE_CODE" or confidence < confidence_threshold:
                continue

            cand = candidates[idx]
            evidence_pattern = EVIDENCE_PATTERNS.get(predicted_class)
            if (
                detection_method == "ml"
                and evidence_pattern
                and not re.search(evidence_pattern, cand["snippet"], re.IGNORECASE | re.DOTALL)
            ):
                continue
            if detection_method == "static_signature" and static_match:
                snippet_start_line = int(cand.get("snippet_start_line", cand["start_line"]))
                match = static_match[1]
                match_start = match.start("location") if "location" in match.re.groupindex else match.start()
                finding_line = snippet_start_line + snippet.count("\n", 0, match_start)
            else:
                finding_line = int(cand.get("evidence_line", cand["start_line"]))
            rel_file = str(cand["file"]).replace("\\", "/")
            loc_key = (rel_file, finding_line, predicted_class)
            if loc_key in seen_locations:
                continue
            seen_locations.add(loc_key)

            cwe_id = self.cat_to_cwe.get(predicted_class, "CWE-000")
            cwe_info = self.mappings.get(cwe_id, {})

            owasp_top10 = cwe_info.get("owasp_top10_2025", "N/A")
            owasp_api = cwe_info.get("owasp_api_2023", "N/A")
            enabled_standards = standards or {"owasp2025", "api2023"}
            if "owasp2025" not in enabled_standards:
                owasp_top10 = "N/A"
            if "api2023" not in enabled_standards:
                owasp_api = "N/A"
            if owasp_top10 == "N/A" and owasp_api == "N/A":
                continue

            if owasp_top10 != "N/A":
                owasp_category = self.owasp_names.get(owasp_top10, owasp_top10)
            else:
                owasp_category = self.owasp_names.get(owasp_api, owasp_api)

            raw_service = cand.get("service")
            microservice = (
                "(raíz)"
                if not raw_service or str(raw_service).strip() in {"", "infrastructure"}
                else str(raw_service)
            )
            severity = cwe_info.get("severity", "Media")
            recommendation = cwe_info.get("recommendation", "Revisar y corregir conforme a guías OWASP.")
            problem_desc = CATEGORY_DESCRIPTIONS.get(predicted_class, cwe_info.get("description", "Vulnerabilidad potencial detectada"))

            finding = {
                "id": f"HALLAZGO_{finding_counter:03d}",
                "microservice": microservice,
                "service": microservice,
                "file": rel_file,
                "line": finding_line,
                "category": owasp_category,
                "technical_category": predicted_class,
                "cwe": cwe_id,
                "owasp_top10": owasp_top10,
                "owasp_api": owasp_api,
                "description": problem_desc,
                "problem": problem_desc,
                "confidence": round(confidence, 2),
                "severity": severity,
                "status": "Requiere verificación",
                "evidence": cand["snippet"],
                "recommendation": recommendation,
                "blocking": False,
                "detection_method": detection_method,
            }
            findings.append(finding)
            finding_counter += 1

        return findings
