import tempfile
import unittest
from pathlib import Path

from src.scanner.discovery import discover_project_structure


class DiscoveryTests(unittest.TestCase):
    def test_discovers_common_programming_languages_and_root_tooling(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            samples = {
                "main.c": "int main() { return 0; }\n",
                "native.cpp": "int native() { return 0; }\n",
                "Header.hpp": "#pragma once\n",
                "Managed.cs": "class Managed {}\n",
                "Service.java": "class Service {}\n",
                "worker.go": "package worker\n",
                "lib.rs": "fn main() {}\n",
                "service.php": "<?php echo 'ok';\n",
                "script.ps1": "Write-Output 'ok'\n",
                "infra/main.tf": 'resource "example" "service" {}\n',
                ".github/workflows/check.yml": "name: check\n",
                "tools/vulnminer/scan.py": "print('scan')\n",
            }
            for relative_path, content in samples.items():
                file_path = root / relative_path
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text(content, encoding="utf-8")

            result = discover_project_structure(str(root))
            files = {file_info["relative_path"] for file_info in result["analyzable_files"]}

        self.assertEqual(set(samples), files)

    def test_includes_dependency_manifests_and_api_definitions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            service = root / "service"
            service.mkdir()
            for filename in ["package.json", "requirements.txt", "pom.xml", "openapi.json", "swagger.yaml"]:
                (service / filename).write_text("{}", encoding="utf-8")

            files = discover_project_structure(str(root))["analyzable_files"]
            names = {file_info["name"] for file_info in files}

        self.assertTrue({"package.json", "requirements.txt", "pom.xml", "openapi.json", "swagger.yaml"} <= names)

    def test_discovers_heterogeneous_microservices_and_nested_springboot_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            # 1. API Gateway (Express / Nginx)
            gw = root / "api-gateway"
            gw.mkdir()
            (gw / "package.json").write_text('{"dependencies": {"express": "^4.18.0"}}', encoding="utf-8")
            (gw / "gateway.js").write_text("console.log('gw');", encoding="utf-8")

            # 2. User Service (NestJS)
            users = root / "user-service"
            (users / "src").mkdir(parents=True)
            (users / "package.json").write_text('{"dependencies": {"@nestjs/core": "^10.0.0"}}', encoding="utf-8")
            (users / "nest-cli.json").write_text("{}", encoding="utf-8")
            (users / "src" / "users.controller.ts").write_text("export class UsersController {}", encoding="utf-8")

            # 3. Product Service (Spring Boot con application.yml en src/main/resources)
            products = root / "product-service"
            (products / "src" / "main" / "java" / "com" / "espe").mkdir(parents=True)
            (products / "src" / "main" / "resources").mkdir(parents=True)
            (products / "pom.xml").write_text("<project></project>", encoding="utf-8")
            (products / "src" / "main" / "resources" / "application.yml").write_text("server:\n  port: 8080\n", encoding="utf-8")
            (products / "src" / "main" / "java" / "com" / "espe" / "ProductController.java").write_text("class ProductController {}", encoding="utf-8")

            # 4. Order Service (FastAPI con pyproject.toml y app/main.py)
            orders = root / "order-service"
            (orders / "app").mkdir(parents=True)
            (orders / "pyproject.toml").write_text('[project]\ndependencies = ["fastapi"]', encoding="utf-8")
            (orders / "app" / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8")

            # Archivos ignorados (node_modules, lockfiles)
            (users / "node_modules" / "pkg").mkdir(parents=True)
            (users / "node_modules" / "pkg" / "index.js").write_text("bad()", encoding="utf-8")
            (users / "package-lock.json").write_text("{}", encoding="utf-8")

            result = discover_project_structure(str(root))
            services = result["microservices"]
            file_names = {f["name"] for f in result["analyzable_files"]}

        self.assertEqual({"api-gateway", "user-service", "product-service", "order-service"}, set(services.keys()))
        self.assertIn("Node.js / Express", services["api-gateway"]["technologies"])
        self.assertIn("Node.js / NestJS (TypeScript)", services["user-service"]["technologies"])
        self.assertIn("Java / Spring Boot (Maven)", services["product-service"]["technologies"])
        self.assertIn("Python / FastAPI", services["order-service"]["technologies"])
        self.assertIn("application.yml", file_names)
        self.assertNotIn("package-lock.json", file_names)
        self.assertNotIn("index.js", file_names)

    def test_discovers_level2_grouped_microservices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "services" / "auth-service").mkdir(parents=True)
            (root / "services" / "auth-service" / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
            (root / "services" / "auth-service" / "main.py").write_text("app = None", encoding="utf-8")

            (root / "apps" / "api-gateway").mkdir(parents=True)
            (root / "apps" / "api-gateway" / "nginx.conf").write_text("server {}", encoding="utf-8")

            result = discover_project_structure(str(root))

        self.assertEqual({"auth-service", "api-gateway"}, set(result["microservices"].keys()))


if __name__ == "__main__":
    unittest.main()
