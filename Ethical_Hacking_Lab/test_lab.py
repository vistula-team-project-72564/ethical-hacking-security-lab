import json
import threading
import unittest
from http.client import HTTPConnection
from http.server import HTTPServer

import lab
import server


class SecurityRegressionTests(unittest.TestCase):
    def test_sql_query_boundary(self):
        result = lab.check_sql()
        self.assertTrue(result["vulnerable"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["extra"]["before_count"], 3)
        self.assertEqual(result["extra"]["after_count"], 0)

    def test_html_output_encoding(self):
        result = lab.check_xss()
        self.assertTrue(result["vulnerable"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["extra"], {"before_markup": 1, "after_markup": 0})

    def test_authorization_policy(self):
        result = lab.check_access()
        self.assertTrue(result["vulnerable"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["extra"], {"before_code": 200, "after_code": 403})

    def test_password_storage_and_verification(self):
        result = lab.check_password()
        self.assertTrue(result["vulnerable"])
        self.assertTrue(result["verified"])

    def test_login_throttling_and_recovery(self):
        result = lab.check_rate()
        self.assertTrue(result["vulnerable"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["extra"]["before_attempts"], [401] * 6)
        self.assertEqual(result["extra"]["after_attempts"], [401] * 3 + [429] * 3)

    def test_structured_logging(self):
        result = lab.check_logging()
        self.assertTrue(result["vulnerable"])
        self.assertTrue(result["verified"])
        self.assertEqual(len(result["extra"]["security_events"]), 3)

    def test_full_audit(self):
        results = lab.run_all()
        self.assertEqual(len(results), 6)
        self.assertTrue(all(r["vulnerable"] and r["verified"] for r in results))


class LocalApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = HTTPServer(("127.0.0.1", 0), server.Handler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.httpd.server_port
        cls.origin = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join()

    def request(self, method, path, valid=True, body=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {}
        if method == "POST":
            headers = {"Origin": self.origin if valid else "https://other.invalid",
                       "X-Lab-Token": server.TOKEN}
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        code = response.status
        conn.close()
        return code, data

    def test_api_lifecycle_and_exports(self):
        self.assertEqual(self.request("POST", "/api/reset")[0], 200)
        code, body = self.request("POST", "/api/run/all")
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(len(data["results"]), 6)
        self.assertEqual(len(data["audit"]), 15)
        self.assertTrue(all(r["verified"] for r in data["results"].values()))
        code, report = self.request("GET", "/api/report.json")
        self.assertEqual(code, 200)
        self.assertNotIn("token", json.loads(report))
        code, csv_data = self.request("GET", "/api/report.csv")
        self.assertEqual(code, 200)
        self.assertIn(b"SQL Injection", csv_data)
        self.assertEqual(self.request("POST", "/api/reset")[0], 200)
        self.assertEqual(json.loads(self.request("GET", "/api/state")[1])["results"], {})

    def test_external_origin_denied(self):
        self.assertEqual(self.request("POST", "/api/run/all", valid=False)[0], 403)

    def test_arbitrary_body_rejected(self):
        self.assertEqual(self.request("POST", "/api/run/sql", body=b"unapproved input")[0], 400)

    def test_unknown_scenario_rejected(self):
        self.assertEqual(self.request("POST", "/api/run/not-a-test")[0], 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
