"""Genera evidencia de evaluación funcional sobre un proyecto externo al dataset."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.scanner.classifier import VulnerabilityClassifierEngine
from src.scanner.discovery import discover_project_structure
from src.scanner.extractor import extract_code_candidates
from src.scanner.reporter import generate_html_report, generate_json_report


def assess_external_project(target: Path, output_dir: Path) -> dict:
    structure = discover_project_structure(str(target.resolve()))
    candidates = [
        candidate
        for file_info in structure["analyzable_files"]
        for candidate in extract_code_candidates(file_info)
    ]
    findings = VulnerabilityClassifierEngine().predict_candidates(candidates)
    result = {
        "project_name": structure["project_name"],
        "root_path": str(target.resolve()),
        "microservices_count": structure["total_services"],
        "microservices": list(structure["microservices"]),
        "files_analyzed_count": structure["total_files"],
        "findings_count": len(findings),
        "findings": findings,
        "evaluation_type": "external_functional_scan_without_ground_truth",
        "reports_generated": ["analisis.json", "analisis.html"],
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    generate_json_report(result, str(output_dir / "analisis.json"))
    generate_html_report(result, str(output_dir / "analisis.html"))
    (output_dir / "external_evaluation.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Evalúa VulnMiner sobre un repositorio externo no usado en entrenamiento.")
    parser.add_argument("path", type=Path, help="Ruta al repositorio externo autorizado")
    parser.add_argument("--output", type=Path, default=Path("reports/external"))
    arguments = parser.parse_args()
    assess_external_project(arguments.path, arguments.output)


if __name__ == "__main__":
    main()
