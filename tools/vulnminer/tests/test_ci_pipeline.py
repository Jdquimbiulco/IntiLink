"""
Pruebas de integración de VulnMiner CLI para pipelines CI/CD (GitHub Actions).
Cubre códigos de salida (0, 1, 2), política --fail-on / --no-fail, análisis incremental
con --diff-base / --changed-files, metadatos PR/commit, privacidad de snippets y contrato JSON/HTML.

Nota sobre el ejemplo vulnerable utilizado (escenarios 2, 5, 7 y 8):
Se utiliza una inyección SQL por interpolación directa en TypeScript:
    const sqlQuery = `SELECT id, balance FROM accounts WHERE user_id = ${id}`;
    return await this.dataSource.query(sqlQuery);
El clasificador SEMMA (LinearSVC calibrado + FeatureUnion TF-IDF/rasgos de dominio)
la clasifica de forma determinista como CWE-89 -> "A05:2025 Injection" con severidad "Alta"
y confianza ~0.60-0.67.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from src.cli import main, run_scan
from src.scanner.reporter import DEFAULT_RECOMMENDATION, resolve_recommendation

VULNERABLE_TS_SNIPPET = """\
export class UserRepository {

  async findByIdRaw(id: string) {
    const sqlQuery = `SELECT id, balance FROM accounts WHERE user_id = ${id}`;
    return await this.dataSource.query(sqlQuery);
  }

}
"""

CLEAN_TS_SNIPPET = """\
export interface HealthStatus {
  status: string;
  uptimeSeconds: number;
}

export function getHealthStatus(uptimeSeconds: number): HealthStatus {
  return { status: "ok", uptimeSeconds };
}
"""

BORDERLINE_CONFIDENCE_TS_SNIPPET = """\
import fs from "fs";
import jwt from "jsonwebtoken";

export function verifyToken(token: string): any {
  const publicKey = fs.readFileSync("/etc/keys/pub.pem");
  return jwt.verify(token, publicKey, { algorithms: ["RS256"] });
}
"""


def _create_clean_project(root: Path) -> Path:
    svc = root / "auth-service"
    (svc / "src").mkdir(parents=True)
    (svc / "package.json").write_text(
        json.dumps({"name": "auth-service", "dependencies": {"express": "^4.18.0"}}),
        encoding="utf-8",
    )
    (svc / "src" / "health.ts").write_text(CLEAN_TS_SNIPPET, encoding="utf-8")
    return root


def _create_vulnerable_project(root: Path) -> Path:
    _create_clean_project(root)
    vuln_file = root / "auth-service" / "src" / "users.ts"
    vuln_file.write_text(VULNERABLE_TS_SNIPPET, encoding="utf-8")
    return root


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.email", "ci@example.com")
    _git(repo, "config", "user.name", "CI Bot")


# 1. Proyecto limpio -> código 0 y overall_result: PASS
def test_clean_project_returns_0_and_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    project_dir = _create_clean_project(tmp_path / "clean_proj")
    out_dir = tmp_path / "out"

    with pytest.raises(SystemExit) as exc_info:
        main(["scan", str(project_dir), "--format", "json,html", "--output", str(out_dir)])

    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "RESULTADO: PASS (código 0)" in captured.out

    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "PASS"
    assert report["exit_code"] == 0
    assert report["findings_count"] == 0
    assert report["blocking_findings_count"] == 0
    assert report["error"] is None

    html = (out_dir / "analisis.html").read_text(encoding="utf-8")
    assert "PASS" in html


# 2. Proyecto con vulnerabilidad obvia -> código 1 y blocking_findings_count >= 1
def test_vulnerable_project_returns_1_and_fail_without_leaking_snippets(tmp_path: Path) -> None:
    project_dir = _create_vulnerable_project(tmp_path / "vuln_proj")
    out_dir = tmp_path / "out"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "src.cli",
            "scan",
            str(project_dir),
            "--format",
            "json,html",
            "--output",
            str(out_dir),
        ],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 1
    assert "RESULTADO: FAIL (código 1)" in proc.stdout
    assert "SELECT id, balance FROM accounts" not in proc.stdout

    report_text = (out_dir / "analisis.json").read_text(encoding="utf-8")
    report = json.loads(report_text)
    assert report["overall_result"] == "FAIL"
    assert report["exit_code"] == 1
    assert report["blocking_findings_count"] >= 1
    assert report["findings_count"] >= 1
    assert "SELECT id, balance FROM accounts" not in report_text
    assert all("evidence" not in f for f in report["findings"])

    html_text = (out_dir / "analisis.html").read_text(encoding="utf-8")
    assert "FAIL" in html_text
    assert "SELECT id, balance FROM accounts" not in html_text


# 3. Ruta inexistente -> código 2 y JSON con ERROR
def test_nonexistent_path_returns_2_and_writes_error_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing_path = tmp_path / "ruta_que_no_existe"
    out_dir = tmp_path / "out_error"

    with pytest.raises(SystemExit) as exc_info:
        main(["scan", str(missing_path), "--format", "json", "--output", str(out_dir)])

    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert "[ERROR]" in captured.err
    assert "RESULTADO: ERROR (código 2)" in captured.out

    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "ERROR"
    assert report["exit_code"] == 2
    assert report["error"] is not None and len(report["error"]) > 0


# 4. --standards inválido -> código 2
def test_invalid_standards_returns_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    project_dir = _create_clean_project(tmp_path / "proj")
    out_dir = tmp_path / "out_invalid_std"

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                str(project_dir),
                "--standards",
                "owasp1999",
                "--format",
                "json",
                "--output",
                str(out_dir),
            ]
        )

    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert "[ERROR]" in captured.err
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "ERROR"
    assert report["exit_code"] == 2


# 5. --diff-base en un repo git temporal: dos commits, solo analiza el archivo cambiado
def test_diff_base_analyzes_only_changed_file_preserving_microservices(tmp_path: Path) -> None:
    repo = _create_clean_project(tmp_path / "git_proj")
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "commit inicial limpio")
    base_sha = _git(repo, "rev-parse", "HEAD")

    vuln_file = repo / "auth-service" / "src" / "users.ts"
    vuln_file.write_text(VULNERABLE_TS_SNIPPET, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "agrega consulta vulnerable")
    head_sha = _git(repo, "rev-parse", "HEAD")

    out_dir = tmp_path / "out_diff"
    code = run_scan(
        str(repo),
        formats="json",
        output_dir=str(out_dir),
        diff_base=base_sha,
    )

    assert code == 1
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["commit"] == head_sha
    assert report["microservices"] == ["auth-service"]
    assert report["files_analyzed_count"] == 1
    assert report["blocking_findings_count"] >= 1
    assert {f["file"] for f in report["findings"]} == {"auth-service/src/users.ts"}
    assert {f["microservice"] for f in report["findings"]} == {"auth-service"}


def test_diff_base_includes_new_root_files_but_excludes_unchanged_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _create_clean_project(tmp_path / "git_root_changes")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "existing.yml").write_text("name: existing\n", encoding="utf-8")
    (repo / "tools" / "native").mkdir(parents=True)
    (repo / "tools" / "native" / "existing.c").write_text("int existing() { return 0; }\n", encoding="utf-8")
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base con archivos raiz")
    base_sha = _git(repo, "rev-parse", "HEAD")

    workflow_file = repo / ".github" / "workflows" / "security.yml"
    workflow_file.write_text("name: security scan\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "agrega workflow")

    additions = {
        "tools/native/new.c": "int added() { return 1; }\n",
        "tools/native/JavaService.java": "class JavaService { String value = \"added\"; }\n",
    }
    expected_paths = {".github/workflows/security.yml", *additions}
    for relative_path, content in additions.items():
        file_path = repo / relative_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "agrega archivos de raiz")

    class EmptyClassifier:
        def predict_candidates(self, candidates, confidence_threshold=0.60, standards=None):
            return []

    analyzed_files = []
    monkeypatch.setattr(
        "src.cli.extract_code_candidates",
        lambda file_info: analyzed_files.append(file_info["relative_path"]) or [],
    )
    monkeypatch.setattr("src.cli.VulnerabilityClassifierEngine", EmptyClassifier)
    out_dir = tmp_path / "out_root_changes"
    code = run_scan(str(repo), formats="json", output_dir=str(out_dir), diff_base=base_sha)

    assert code == 0
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["files_analyzed_count"] == len(expected_paths)
    assert set(analyzed_files) == expected_paths
    assert report["overall_result"] == "PASS"


def test_diff_base_with_no_analyzable_changes_returns_0(tmp_path: Path) -> None:
    repo = _create_vulnerable_project(tmp_path / "git_no_code_change")
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    (repo / "README.md").write_text("# Solo documentación\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "docs")

    out_dir = tmp_path / "out_empty_diff"
    code = run_scan(str(repo), formats="json", output_dir=str(out_dir), diff_base=base_sha)

    assert code == 0
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "PASS"
    assert report["files_analyzed_count"] == 0
    assert report["findings_count"] == 0


# 6. --diff-base con ref inexistente (o maliciosa con '-') -> código 2
def test_diff_base_nonexistent_or_unsafe_ref_returns_2(tmp_path: Path) -> None:
    repo = _create_clean_project(tmp_path / "git_bad_ref")
    _init_git_repo(repo)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "inicial")

    out_missing = tmp_path / "out_missing_ref"
    code_missing = run_scan(
        str(repo),
        formats="json",
        output_dir=str(out_missing),
        diff_base="origin/rama-inexistente",
    )
    assert code_missing == 2
    rep_missing = json.loads((out_missing / "analisis.json").read_text(encoding="utf-8"))
    assert rep_missing["overall_result"] == "ERROR"

    out_flag = tmp_path / "out_flag_ref"
    code_flag = run_scan(
        str(repo),
        formats="json",
        output_dir=str(out_flag),
        diff_base="--output=/tmp/pwn",
    )
    assert code_flag == 2


# 7. --fail-on Critica sobre un hallazgo Alta -> código 0 y hallazgo con blocking: false
def test_fail_on_critica_does_not_block_alta_finding(tmp_path: Path) -> None:
    project_dir = _create_vulnerable_project(tmp_path / "vuln_alta")
    out_dir = tmp_path / "out_critica"

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                str(project_dir),
                "--fail-on",
                "Critica",
                "--format",
                "json",
                "--output",
                str(out_dir),
            ]
        )

    assert exc_info.value.code == 0
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "PASS"
    assert report["exit_code"] == 0
    assert report["fail_on"] == "Crítica"
    assert report["findings_count"] >= 1
    assert report["blocking_findings_count"] == 0
    for finding in report["findings"]:
        assert finding["severity"] == "Alta"
        assert finding["blocking"] is False


# 8. El JSON contiene todas las claves del contrato (más metadatos PR, raíz y recomendaciones)
def test_json_report_contains_all_contract_keys(tmp_path: Path) -> None:
    project_dir = _create_vulnerable_project(tmp_path / "contract_proj")
    # Agregar un archivo vulnerable suelto en la raíz para verificar "(raíz)"
    (project_dir / "root_query.ts").write_text(VULNERABLE_TS_SNIPPET, encoding="utf-8")
    out_dir = tmp_path / "out_contract"

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                str(project_dir),
                "--commit",
                "a8c42f1000",
                "--branch-source",
                "feature/login",
                "--branch-target",
                "dev",
                "--pr-number",
                "25",
                "--fail-on",
                "Alta",
                "--format",
                "json",
                "--output",
                str(out_dir),
            ]
        )

    assert exc_info.value.code == 1
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))

    expected_top_keys = {
        "tool",
        "version",
        "commit",
        "branch_source",
        "branch_target",
        "pr_number",
        "overall_result",
        "exit_code",
        "fail_on",
        "min_confidence",
        "project_name",
        "microservices",
        "files_analyzed_count",
        "findings_count",
        "blocking_findings_count",
        "findings",
        "error",
    }
    assert expected_top_keys.issubset(report.keys())
    assert report["tool"] == "vulnminer"
    assert report["version"] == "1.0.0"
    assert report["commit"] == "a8c42f1000"
    assert report["branch_source"] == "feature/login"
    assert report["branch_target"] == "dev"
    assert report["pr_number"] == 25
    assert report["min_confidence"] == 0.6
    assert report["error"] is None

    expected_finding_keys = {
        "microservice",
        "file",
        "line",
        "category",
        "owasp_top10",
        "owasp_api",
        "severity",
        "confidence",
        "description",
        "recommendation",
        "blocking",
    }
    assert len(report["findings"]) >= 2
    microservices_seen = set()
    for finding in report["findings"]:
        assert expected_finding_keys.issubset(finding.keys())
        assert isinstance(finding["line"], int) and not isinstance(finding["line"], bool)
        assert isinstance(finding["confidence"], float)
        assert isinstance(finding["blocking"], bool)
        assert "\\" not in finding["file"]
        assert not finding["file"].startswith("/")
        assert finding["recommendation"]
        microservices_seen.add(finding["microservice"])

    assert {"auth-service", "(raíz)"}.issubset(microservices_seen)
    assert resolve_recommendation({"cwe": "CWE-9999", "owasp_top10": "N/A"}) == DEFAULT_RECOMMENDATION


def test_no_fail_returns_0_even_with_high_findings(tmp_path: Path) -> None:
    project_dir = _create_vulnerable_project(tmp_path / "no_fail_proj")
    out_dir = tmp_path / "out_no_fail"

    code = run_scan(str(project_dir), formats="json", output_dir=str(out_dir), no_fail=True)
    assert code == 0
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "PASS"
    assert report["exit_code"] == 0
    assert report["findings_count"] >= 1
    assert report["blocking_findings_count"] == 0


def test_changed_files_and_include_snippets_options(tmp_path: Path) -> None:
    project_dir = _create_vulnerable_project(tmp_path / "changed_list_proj")
    changed_list = tmp_path / "changed.txt"
    changed_list.write_text("auth-service/src/health.ts\n", encoding="utf-8")

    out_clean = tmp_path / "out_only_health"
    code_clean = run_scan(
        str(project_dir),
        formats="json",
        output_dir=str(out_clean),
        changed_files=str(changed_list),
    )
    assert code_clean == 0
    rep_clean = json.loads((out_clean / "analisis.json").read_text(encoding="utf-8"))
    assert rep_clean["files_analyzed_count"] == 1
    assert rep_clean["findings_count"] == 0

    changed_list.write_text("auth-service/src/users.ts\n", encoding="utf-8")
    out_snippets = tmp_path / "out_with_snippets"
    code_vuln = run_scan(
        str(project_dir),
        formats="json,html",
        output_dir=str(out_snippets),
        changed_files=str(changed_list),
        include_snippets=True,
    )
    assert code_vuln == 1
    rep_vuln = json.loads((out_snippets / "analisis.json").read_text(encoding="utf-8"))
    assert all("evidence" in f for f in rep_vuln["findings"])
    html = (out_snippets / "analisis.html").read_text(encoding="utf-8")
    assert "Ver Evidencia Técnica (Fragmento de Código)" in html
    assert "SELECT id, balance FROM accounts" in html
    assert f"Línea: {rep_vuln['findings'][0]['line']}" in html


def test_min_confidence_filters_borderline_finding(tmp_path: Path) -> None:
    project_dir = tmp_path / "borderline_proj"
    svc = project_dir / "auth-service"
    svc.mkdir(parents=True)
    (svc / "package.json").write_text(
        json.dumps({"name": "auth-service", "dependencies": {"express": "^4.18.0"}}),
        encoding="utf-8",
    )
    (svc / "jwt.ts").write_text(BORDERLINE_CONFIDENCE_TS_SNIPPET, encoding="utf-8")

    out_055 = tmp_path / "out_055"
    with pytest.raises(SystemExit) as exc_055:
        main(
            [
                "scan",
                str(project_dir),
                "--min-confidence",
                "0.55",
                "--format",
                "json",
                "--output",
                str(out_055),
            ]
        )
    assert exc_055.value.code == 1
    rep_055 = json.loads((out_055 / "analisis.json").read_text(encoding="utf-8"))
    assert rep_055["min_confidence"] == 0.55
    assert rep_055["findings_count"] >= 1
    assert all(0.55 <= f["confidence"] < 0.60 for f in rep_055["findings"])

    out_060 = tmp_path / "out_060"
    with pytest.raises(SystemExit) as exc_060:
        main(
            [
                "scan",
                str(project_dir),
                "--min-confidence",
                "0.60",
                "--format",
                "json",
                "--output",
                str(out_060),
            ]
        )
    assert exc_060.value.code == 0
    rep_060 = json.loads((out_060 / "analisis.json").read_text(encoding="utf-8"))
    assert rep_060["min_confidence"] == 0.60
    assert rep_060["overall_result"] == "PASS"
    assert rep_060["findings_count"] == 0


@pytest.mark.parametrize("bad_value", ["-0.1", "1.5", "abc"])
def test_min_confidence_invalid_value_returns_2(tmp_path: Path, bad_value: str) -> None:
    project_dir = _create_clean_project(tmp_path / f"proj_{bad_value}")
    out_dir = tmp_path / f"out_{bad_value}"

    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "scan",
                str(project_dir),
                f"--min-confidence={bad_value}",
                "--format",
                "json",
                "--output",
                str(out_dir),
            ]
        )

    assert exc_info.value.code == 2
    report = json.loads((out_dir / "analisis.json").read_text(encoding="utf-8"))
    assert report["overall_result"] == "ERROR"
    assert report["exit_code"] == 2


