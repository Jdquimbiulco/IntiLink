"""
Módulo de Descubrimiento Automático de Microservicios y Archivos
Identifica la estructura de directorios, microservicios, tecnologías y archivos a analizar.
Soporta arquitecturas heterogéneas (API Gateway, NestJS, Spring Boot, FastAPI, Docker)
tanto en subcarpetas directas (nivel 1) como agrupadas (nivel 2).
"""

import json
import os
from typing import Any, Dict, List

SUPPORTED_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".c": "c",
    ".h": "c_header",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp_header",
    ".hpp": "cpp_header",
    ".hxx": "cpp_header",
    ".cs": "csharp",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".scala": "scala",
    ".go": "go",
    ".rs": "rust",
    ".php": "php",
    ".rb": "ruby",
    ".swift": "swift",
    ".dart": "dart",
    ".m": "objective_c",
    ".mm": "objective_cpp",
    ".lua": "lua",
    ".pl": "perl",
    ".ex": "elixir",
    ".exs": "elixir",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".tf": "terraform",
    ".hcl": "hcl",
    ".gradle": "gradle",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".properties": "properties",
    ".json": "json",
    ".xml": "xml",
    ".toml": "toml",
    ".ini": "ini",
    ".html": "html",
    ".htm": "html",
    ".vue": "vue",
    ".conf": "config",
}

SUPPORTED_FILENAMES = {
    "dockerfile": "dockerfile",
    "docker-compose.yml": "yaml",
    "docker-compose.yaml": "yaml",
    "package.json": "dependency_manifest",
    "requirements.txt": "dependency_manifest",
    "pyproject.toml": "dependency_manifest",
    "pipfile": "dependency_manifest",
    "pom.xml": "dependency_manifest",
    "build.gradle": "dependency_manifest",
    "build.gradle.kts": "dependency_manifest",
    "nest-cli.json": "config",
    "nginx.conf": "api_gateway_config",
    "openapi.json": "api_definition",
    "swagger.json": "api_definition",
    "openapi.yaml": "api_definition",
    "openapi.yml": "api_definition",
    "swagger.yaml": "api_definition",
    "swagger.yml": "api_definition",
}

IGNORED_DIRS = {
    "node_modules",
    "venv",
    ".venv",
    "env",
    ".git",
    "__pycache__",
    "target",
    "build",
    ".idea",
    ".vscode",
    "reports",
    "reportes",
    "dist",
    "coverage",
    ".next",
    ".pytest_cache",
    ".mypy_cache",
    "keys",
    ".env",
    ".trusted",
}

IGNORED_FILENAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pipfile.lock",
}

GENERIC_NON_SERVICE_DIRS = {
    "src",
    "app",
    "apps",
    "services",
    "microservices",
    "backend",
    "packages",
    "modules",
    "tests",
    "test",
    "docs",
    "doc",
    "scripts",
    "config",
    "data",
    "models",
    "notebooks",
    "entregables",
    "k8s",
    "infra",
    "deploy",
    "nginx",
    "keys",
}

SERVICE_INDICATORS = {
    "package.json": "Node.js / Express / NestJS",
    "tsconfig.json": "Node.js / TypeScript",
    "nest-cli.json": "Node.js / NestJS (TypeScript)",
    "requirements.txt": "Python / FastAPI / Flask",
    "pyproject.toml": "Python / FastAPI / Flask",
    "Pipfile": "Python / FastAPI / Flask",
    "pom.xml": "Java / Spring Boot (Maven)",
    "build.gradle": "Java / Spring Boot (Gradle)",
    "build.gradle.kts": "Java / Spring Boot (Gradle)",
    "Dockerfile": "Containerized Service",
    "application.yml": "Spring Boot / Microservice Config",
    "application.yaml": "Spring Boot / Microservice Config",
    "application.properties": "Spring Boot / Microservice Config",
    "nginx.conf": "API Gateway (Nginx)",
}

NESTED_SERVICE_MARKERS = {
    os.path.join("src", "main", "resources", "application.yml"): "Java / Spring Boot",
    os.path.join("src", "main", "resources", "application.yaml"): "Java / Spring Boot",
    os.path.join("src", "main", "resources", "application.properties"): "Java / Spring Boot",
    os.path.join("src", "main", "java"): "Java / Spring Boot",
    os.path.join("app", "main.py"): "Python / FastAPI / Flask",
    os.path.join("src", "main.py"): "Python / FastAPI / Flask",
    os.path.join("src", "app.module.ts"): "Node.js / NestJS (TypeScript)",
    os.path.join("src", "main.ts"): "Node.js / TypeScript",
    os.path.join("src", "index.ts"): "Node.js / TypeScript",
    os.path.join("src", "server.ts"): "Node.js / TypeScript",
    os.path.join("src", "app.ts"): "Node.js / TypeScript",
}


def _read_text_safe(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read(65536)
    except OSError:
        return ""


def _refine_technologies(service_path: str, techs: List[str]) -> List[str]:
    refined = set(techs)

    pkg_path = os.path.join(service_path, "package.json")
    if os.path.exists(pkg_path):
        try:
            pkg = json.loads(_read_text_safe(pkg_path) or "{}")
            deps = {}
            deps.update(pkg.get("dependencies") or {})
            deps.update(pkg.get("devDependencies") or {})
            if "@nestjs/core" in deps or "@nestjs/common" in deps:
                refined.discard("Node.js / Express / NestJS")
                refined.add("Node.js / NestJS (TypeScript)")
            elif "express" in deps:
                refined.discard("Node.js / Express / NestJS")
                refined.add("Node.js / Express")
            elif "fastify" in deps:
                refined.discard("Node.js / Express / NestJS")
                refined.add("Node.js / Fastify")
        except json.JSONDecodeError:
            pass

    for py_manifest in ("requirements.txt", "pyproject.toml", "Pipfile"):
        manifest_path = os.path.join(service_path, py_manifest)
        if os.path.exists(manifest_path):
            content = _read_text_safe(manifest_path).lower()
            if "fastapi" in content:
                refined.discard("Python / FastAPI / Flask")
                refined.add("Python / FastAPI")
            elif "flask" in content:
                refined.discard("Python / FastAPI / Flask")
                refined.add("Python / Flask")

    return sorted(refined)


def _detect_service_technologies(service_path: str) -> List[str]:
    techs: List[str] = []

    for ind_file, tech_name in SERVICE_INDICATORS.items():
        if os.path.exists(os.path.join(service_path, ind_file)):
            techs.append(tech_name)

    for rel_marker, tech_name in NESTED_SERVICE_MARKERS.items():
        if os.path.exists(os.path.join(service_path, rel_marker)):
            techs.append(tech_name)

    if not techs:
        return []

    return _refine_technologies(service_path, techs)


def _is_analyzable_filename(filename: str) -> bool:
    fname_lower = filename.lower()
    if fname_lower in IGNORED_FILENAMES:
        return False
    if fname_lower == ".env" or fname_lower.startswith(".env."):
        return False
    ext = os.path.splitext(filename)[1].lower()
    return (
        ext in SUPPORTED_EXTENSIONS
        or fname_lower in SUPPORTED_FILENAMES
        or fname_lower.startswith("dockerfile")
    )


def _contains_direct_code_files(service_path: str) -> bool:
    try:
        for entry in os.scandir(service_path):
            if entry.is_file() and _is_analyzable_filename(entry.name):
                return True
    except OSError:
        pass
    return False


def _register_service(microservices: Dict[str, Any], name: str, path: str, techs: List[str]) -> None:
    key = name
    if key in microservices:
        key = f"{os.path.basename(os.path.dirname(path))}/{name}"
    microservices[key] = {
        "path": path,
        "technologies": techs,
        "files": [],
    }


def discover_project_structure(root_path: str) -> Dict[str, Any]:
    root_path = os.path.abspath(root_path)
    project_name = os.path.basename(root_path)

    microservices: Dict[str, Any] = {}
    all_files: List[Dict[str, Any]] = []

    # 1. Buscar microservicios en subdirectorios directos (nivel 1) o agrupados (nivel 2)
    level1_dirs = [
        entry
        for entry in os.scandir(root_path)
        if entry.is_dir() and not entry.name.startswith(".") and entry.name not in IGNORED_DIRS
    ]

    unclaimed_level1: List[os.DirEntry] = []
    for entry in sorted(level1_dirs, key=lambda e: e.name):
        techs = _detect_service_technologies(entry.path)
        if techs:
            _register_service(microservices, entry.name, entry.path, techs)
        else:
            unclaimed_level1.append(entry)

    # Revisar nivel 2 dentro de carpetas agrupadoras (ej: services/user-service, apps/api-gateway)
    for parent_entry in unclaimed_level1:
        found_nested = False
        try:
            sub_entries = sorted(
                (
                    sub
                    for sub in os.scandir(parent_entry.path)
                    if sub.is_dir() and not sub.name.startswith(".") and sub.name not in IGNORED_DIRS
                ),
                key=lambda e: e.name,
            )
        except OSError:
            sub_entries = []

        for sub_entry in sub_entries:
            sub_techs = _detect_service_technologies(sub_entry.path)
            if sub_techs:
                _register_service(microservices, sub_entry.name, sub_entry.path, sub_techs)
                found_nested = True

        # Si ya hay otros microservicios hermanos y esta carpeta nivel 1 contiene archivos de código
        # (ej. api-gateway sin package.json o sin Dockerfile), registrarla como servicio
        if (
            not found_nested
            and microservices
            and parent_entry.name.lower() not in GENERIC_NON_SERVICE_DIRS
            and _contains_direct_code_files(parent_entry.path)
        ):
            _register_service(microservices, parent_entry.name, parent_entry.path, ["Microservice / Gateway"])

    # Si no se identificaron subcarpetas de servicios, tratar la raíz como un microservicio único
    # únicamente si contiene indicadores explícitos de servicio.
    if not microservices:
        root_techs = _detect_service_technologies(root_path)
        if root_techs:
            microservices[project_name] = {
                "path": root_path,
                "technologies": root_techs,
                "files": [],
            }

    # Ordenar de ruta más específica (más larga) a más general para asignar archivos correctamente
    ordered_services = sorted(
        microservices.items(),
        key=lambda item: len(item[1]["path"]),
        reverse=True,
    )

    # 2. Recorrer y asociar archivos a cada microservicio o a nivel de infraestructura
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in sorted(dirnames) if d not in IGNORED_DIRS]

        for f in sorted(filenames):
            if not _is_analyzable_filename(f):
                continue

            ext = os.path.splitext(f)[1].lower()
            fname_lower = f.lower()
            full_path = os.path.join(dirpath, f)
            rel_path = os.path.relpath(full_path, root_path)

            assigned_service = "(raíz)"
            for s_name, s_info in ordered_services:
                try:
                    common = os.path.commonpath([s_info["path"], full_path])
                    if common == s_info["path"]:
                        assigned_service = s_name
                        break
                except ValueError:
                    pass

            file_info = {
                "name": f,
                "relative_path": rel_path.replace("\\", "/"),
                "absolute_path": full_path,
                "service": assigned_service,
                "extension": SUPPORTED_FILENAMES.get(fname_lower, ext or fname_lower),
            }
            all_files.append(file_info)
            if assigned_service in microservices:
                microservices[assigned_service]["files"].append(file_info)

    return {
        "project_name": project_name,
        "root_path": root_path,
        "microservices": microservices,
        "analyzable_files": all_files,
        "total_files": len(all_files),
        "total_services": len(microservices),
    }
