import unittest

try:
    from src.web.app import app
except ModuleNotFoundError as error:
    app = None
    FLASK_IMPORT_ERROR = error
else:
    FLASK_IMPORT_ERROR = None


@unittest.skipIf(FLASK_IMPORT_ERROR is not None, "Flask no está instalado en el entorno de prueba")
class WebSecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_desktop_control_endpoints_do_not_exist(self):
        self.assertEqual(404, self.client.post("/api/open-folder").status_code)
        self.assertEqual(404, self.client.post("/api/select-folder").status_code)

    def test_scan_rejects_paths_outside_project(self):
        response = self.client.post("/api/scan", json={"path": "../", "standards": "owasp2025"})
        self.assertEqual(400, response.status_code)


if __name__ == "__main__":
    unittest.main()
