"""Run the fixed demonstration on 127.0.0.1 only."""
import argparse
import csv
from http.server import HTTPServer, BaseHTTPRequestHandler
from io import StringIO
import json
from pathlib import Path
import secrets
import threading
import webbrowser

from lab import SCENARIOS, run_check, now

ROOT = Path(__file__).resolve().parent / "web"
HOST = "127.0.0.1"
START_TIME = now()
TOKEN = secrets.token_urlsafe(24)
STATE = {}
AUDIT = []
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


def meta():
    return [{"id": key, **value, "score": value["likelihood"] * value["impact"]}
            for key, value in SCENARIOS.items()]


def snapshot():
    return {
        "project": "Web Application Security Lab",
        "scope": "Local, fixed synthetic test cases only",
        "started_at": START_TIME, "generated_at": now(),
        "scenarios": meta(), "results": STATE, "audit": AUDIT,
    }


def add_event(event, scenario, outcome, detail):
    AUDIT.append({"time": now(), "event": event, "scenario": scenario,
                  "outcome": outcome, "detail": detail})
    if len(AUDIT) > 150:
        del AUDIT[:-150]


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalSecurityLab/1.0"
    sys_version = ""

    def allowed_host(self):
        return self.headers.get("Host") == f"{HOST}:{self.server.server_port}"

    def send_content(self, data, content_type, status=200, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'none'; object-src 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, status=200, filename=None):
        self.send_content(json.dumps(obj, indent=2, ensure_ascii=False).encode("utf-8"),
                          "application/json; charset=utf-8", status, filename)

    def do_GET(self):
        if not self.allowed_host():
            self.send_json({"error": "Use the printed 127.0.0.1 address."}, 403)
            return
        if self.path in STATIC:
            file, content_type = STATIC[self.path]
            self.send_content((ROOT / file).read_bytes(), content_type)
        elif self.path == "/api/state":
            self.send_json({**snapshot(), "token": TOKEN})
        elif self.path == "/api/report.json":
            self.send_json(snapshot(), filename="security_audit_report.json")
        elif self.path == "/api/report.csv":
            stream = StringIO(newline="")
            writer = csv.writer(stream)
            writer.writerow(["Scenario", "CWE", "Illustrative severity", "L", "I", "Score",
                             "Weakness reproduced", "Control verified", "Code control",
                             "Run UTC", "Duration ms", "Observation"])
            for info in meta():
                r = STATE.get(info["id"])
                writer.writerow([info["title"], info["cwe"], info["severity"],
                                 info["likelihood"], info["impact"], info["score"],
                                 str(r["vulnerable"]) if r else "Not run",
                                 str(r["verified"]) if r else "Not run", info["control"],
                                 r["run_at"] if r else "", r["duration_ms"] if r else "",
                                 r["observation"] if r else ""])
            self.send_content(stream.getvalue().encode("utf-8-sig"),
                              "text/csv; charset=utf-8", filename="security_audit_report.csv")
        else:
            self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        if (not self.allowed_host()
                or self.headers.get("Origin") != f"http://{HOST}:{self.server.server_port}"
                or not secrets.compare_digest(self.headers.get("X-Lab-Token", ""), TOKEN)):
            self.send_json({"error": "Only the local dashboard can run fixed tests."}, 403)
            return
        # Test requests have no configurable target, payload, username, password, or command.
        if self.headers.get("Content-Length", "0") != "0":
            self.send_json({"error": "Request bodies are not supported."}, 400)
            return
        if self.path == "/api/reset":
            STATE.clear()
            AUDIT.clear()
            self.send_json(snapshot())
            return
        if self.path == "/api/run/all":
            keys = list(SCENARIOS)
        elif self.path.startswith("/api/run/") and self.path[9:] in SCENARIOS:
            keys = [self.path[9:]]
        else:
            self.send_json({"error": "Unknown fixed test."}, 404)
            return
        for key in keys:
            try:
                r = run_check(key)
            except Exception as exc:
                add_event("TEST_ERROR", key, "ERROR", type(exc).__name__)
                self.send_json({"error": f"Test error: {key} ({type(exc).__name__})"}, 500)
                return
            STATE[key] = r
            add_event("BASELINE_CHECK", key, "WEAKNESS" if r["vulnerable"] else "NOT REPRODUCED",
                      "Fixed baseline test completed")
            add_event("CONTROL_RETEST", key, "PASS" if r["verified"] else "FAIL",
                      f"{r['duration_ms']} ms total test time")
            for event in r.get("extra", {}).get("security_events", []):
                add_event(event["event"], key, event["outcome"],
                          f"Subject: {event['subject']}")
        self.send_json(snapshot())

    def log_message(self, format, *args):
        print(f"[LOCAL] {format % args}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        server = HTTPServer((HOST, args.port), Handler)
    except OSError as exc:
        print(f"Cannot start on port {args.port}: {exc}\nTry: python server.py --port 8766")
        return 1
    address = f"http://{HOST}:{server.server_port}"
    print("\nWEB APPLICATION SECURITY LAB")
    print(f"Dashboard: {address}")
    print("Scope: localhost + synthetic data + fixed regression tests.")
    print("Leave this window open; press Ctrl+C to stop.\n", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(address)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLab stopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
