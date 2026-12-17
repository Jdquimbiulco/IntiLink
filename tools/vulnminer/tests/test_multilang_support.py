from pathlib import Path

from src.scanner.classifier import VulnerabilityClassifierEngine
from src.scanner.extractor import extract_code_candidates
from src.scanner.reporter import format_finding_for_output
from src.semma.modify import CodeSecurityFeatureExtractor


def test_extracts_c_security_candidates(tmp_path: Path) -> None:
    source = tmp_path / "handler.c"
    source.write_text(
        'void find_user(char *user_id) {\n'
        '  char query[256];\n'
        '  sprintf(query, "SELECT id FROM users WHERE id=%s", user_id);\n'
        '  sqlite3_exec(db, query, callback, 0, 0);\n'
        '  system(user_id);\n'
        '}\n',
        encoding="utf-8",
    )

    candidates = extract_code_candidates(
        {
            "absolute_path": str(source),
            "relative_path": "src/handler.c",
            "service": "(raíz)",
        }
    )

    assert candidates
    assert any("sprintf" in candidate["snippet"] for candidate in candidates)
    assert any("system(user_id)" in candidate["snippet"] for candidate in candidates)

    engine = VulnerabilityClassifierEngine()
    findings = engine.predict_candidates(candidates, confidence_threshold=0.60)
    signature_finding = next(
        (
            finding
            for finding in findings
            if finding["technical_category"] == "SQL_INJECTION"
            and finding["detection_method"] == "static_signature"
        ),
        None,
    )
    assert signature_finding is not None
    assert format_finding_for_output(signature_finding)["detection_method"] == "static_signature"
    assert not any(
        finding.get("detection_method") == "static_signature"
        for finding in engine.predict_candidates(candidates, confidence_threshold=0.81)
    )


def test_security_features_recognize_c_sql_and_command_patterns() -> None:
    snippet = (
        'sprintf(query, "SELECT id FROM users WHERE id=%s", user_id);\n'
        "sqlite3_exec(db, query, callback, 0, 0);\n"
        "system(user_id);"
    )

    features = CodeSecurityFeatureExtractor()._extract_single(snippet)

    assert features[1] == 1
    assert features[2] == 1


def test_static_signatures_cover_native_memory_and_input_samples() -> None:
    samples = {
        "BUFFER_OVERFLOW": (
            "void print_label(const char *label) {\n"
            "  char buffer[32];\n"
            "  strcpy(buffer, label);\n"
            "  puts(buffer);\n"
            "}"
        ),
        "FORMAT_STRING": "void log_message(const char *message) {\n  printf(message);\n}",
        "USE_AFTER_FREE": (
            "auto *title = new std::string(\"catalog\");\n"
            "delete title;\n"
            "return *title;"
        ),
        "PATH_TRAVERSAL": 'std::ifstream file("notes/" + name);\n',
        "OUT_OF_BOUNDS_READ": (
            "const std::array<int, 4> scores = {10, 20, 30, 40};\n"
            "return scores[index];"
        ),
        "WEAK_RANDOM": (
            "unsigned int issue_access_code(void) {\n"
            "  return 100000u + (unsigned int)rand() % 900000u;\n"
            "}"
        ),
    }
    candidates = [
        {
            "file": f"native/{category.lower()}",
            "start_line": 1,
            "service": "(raíz)",
            "snippet": snippet,
        }
        for category, snippet in samples.items()
    ]

    findings = VulnerabilityClassifierEngine().predict_candidates(candidates, confidence_threshold=0.60)

    assert {
        finding["technical_category"]
        for finding in findings
        if finding["detection_method"] == "static_signature"
    } == set(samples)


def test_native_signature_is_reported_once_at_the_vulnerable_line(tmp_path: Path) -> None:
    source = tmp_path / "label.c"
    source.write_text(
        "#include <string.h>\n"
        "void print_label(const char *label) {\n"
        "  char buffer[32];\n"
        "  strcpy(buffer, label);\n"
        "  puts(buffer);\n"
        "}\n",
        encoding="utf-8",
    )
    candidates = extract_code_candidates(
        {
            "absolute_path": str(source),
            "relative_path": "label.c",
            "service": "(raíz)",
        }
    )

    findings = VulnerabilityClassifierEngine().predict_candidates(candidates, confidence_threshold=0.60)
    buffer_findings = [finding for finding in findings if finding["technical_category"] == "BUFFER_OVERFLOW"]

    assert len(buffer_findings) == 1
    assert buffer_findings[0]["line"] == 4


def test_native_signature_deduplicates_overlapping_windows(tmp_path: Path) -> None:
    source = tmp_path / "scores.cpp"
    source.write_text(
        "#include <array>\n"
        "\n"
        "int read_score(unsigned int index) {\n"
        "    const std::array<int, 4> scores = {10, 20, 30, 40};\n"
        "    return scores[index];\n"
        "}\n",
        encoding="utf-8",
    )
    candidates = extract_code_candidates(
        {
            "absolute_path": str(source),
            "relative_path": "scores.cpp",
            "service": "(raíz)",
        }
    )

    findings = VulnerabilityClassifierEngine().predict_candidates(candidates, confidence_threshold=0.60)
    bounds_findings = [
        finding for finding in findings if finding["technical_category"] == "OUT_OF_BOUNDS_READ"
    ]

    assert len(bounds_findings) == 1
    assert bounds_findings[0]["line"] == 5


def test_static_signatures_cover_multilanguage_vulnerability_samples(tmp_path: Path) -> None:
    samples = {
        "deserialize.py": ("pickle.loads(untrusted_payload)", "UNSAFE_DESERIALIZATION"),
        "command.py": (
            'subprocess.run(f"convert {user_file}", shell=True)',
            "COMMAND_INJECTION",
        ),
        "command.go": ('exec.Command("sh", "-c", userCommand).Run()', "COMMAND_INJECTION"),
        "command.cs": ('Process.Start("cmd.exe", "/c " + reportName);', "COMMAND_INJECTION"),
        "jwt.py": ('jwt.decode(token, options={"verify_signature": False})', "JWT_SIGNATURE_VALIDATION"),
        "tls.cs": (
            "handler.ServerCertificateCustomValidationCallback = (m, c, chain, errors) => true;",
            "TLS_CERTIFICATE_VALIDATION_DISABLED",
        ),
        "tls.go": (
            "transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}",
            "TLS_CERTIFICATE_VALIDATION_DISABLED",
        ),
        "sql.cs": (
            'command.CommandText = "SELECT id FROM users WHERE email=\'" + email + "\'";',
            "SQL_INJECTION",
        ),
        "hash.java": ('MessageDigest.getInstance("MD5")', "WEAK_CRYPTO_HASH"),
        "secret.cs": ('private const string AdminPassword = "LabOnly_Password_8271";', "HARDCODED_SECRET"),
        "container.yaml": ("privileged: true", "SECURITY_MISCONFIG"),
        "view.js": ("container.innerHTML = `<p>${message}</p>`;", "XSS"),
        "path.java": ("Path target = base.resolve(filename);", "PATH_TRAVERSAL"),
    }

    candidates = []
    for filename, (snippet, _) in samples.items():
        source = tmp_path / filename
        source.write_text(snippet + "\n", encoding="utf-8")
        candidates.extend(
            extract_code_candidates(
                {
                    "absolute_path": str(source),
                    "relative_path": filename,
                    "service": "(raíz)",
                }
            )
        )

    findings = VulnerabilityClassifierEngine().predict_candidates(candidates, confidence_threshold=0.60)
    static_findings = {
        (finding["file"], finding["technical_category"])
        for finding in findings
        if finding["detection_method"] == "static_signature"
    }

    assert static_findings == {
        (filename, category) for filename, (_, category) in samples.items()
    }


def test_static_signatures_do_not_flag_safe_multilanguage_examples(tmp_path: Path) -> None:
    safe_samples = {
        "deserialize.py": "records = json.loads(validated_json)",
        "command.py": 'subprocess.run(["convert", validated_file], shell=False)',
        "command.go": 'exec.Command("convert", validatedFile).Run()',
        "tls.go": "transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}",
        "sql.cs": 'command.CommandText = "SELECT id FROM users WHERE email = @email";',
        "view.js": "container.textContent = message;",
    }
    candidates = []
    for filename, snippet in safe_samples.items():
        source = tmp_path / filename
        source.write_text(snippet + "\n", encoding="utf-8")
        candidates.extend(
            extract_code_candidates(
                {
                    "absolute_path": str(source),
                    "relative_path": filename,
                    "service": "(raíz)",
                }
            )
        )

    findings = VulnerabilityClassifierEngine().predict_candidates(candidates, confidence_threshold=0.60)

    assert not any(finding["detection_method"] == "static_signature" for finding in findings)


def test_system_namespace_is_not_command_injection_evidence() -> None:
    finding_candidates = [
        {
            "file": "safe/Repository.cs",
            "start_line": 1,
            "service": "(raíz)",
            "snippet": "using System.Data.Common;\npublic class Repository { }",
        }
    ]

    findings = VulnerabilityClassifierEngine().predict_candidates(finding_candidates, confidence_threshold=0.60)

    assert not any(finding["technical_category"] == "COMMAND_INJECTION" for finding in findings)
