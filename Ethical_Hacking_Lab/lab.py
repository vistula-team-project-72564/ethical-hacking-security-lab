"""Fixed, localhost-only web application security regression lab."""
from datetime import datetime, timezone
from hashlib import pbkdf2_hmac
from html import escape
from html.parser import HTMLParser
import hmac
import secrets
import sqlite3
from time import perf_counter


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


SCENARIOS = {
    "sql": {
        "title": "SQL Injection", "area": "Injection", "severity": "High",
        "likelihood": 4, "impact": 5, "cwe": "CWE-89",
        "control": "Parameterized SQL queries",
        "method": "A fixed regression fixture attempts to alter a read-only query against three invented customer records.",
        "criteria": "An ordinary lookup still returns one intended record; the unexpected input returns zero records.",
        "before_code": "query = f\"SELECT name FROM customers WHERE name = '{value}'\"\nrows = db.execute(query).fetchall()",
        "after_code": "rows = db.execute(\n    'SELECT name FROM customers WHERE name = ?',\n    (value,)\n).fetchall()",
    },
    "xss": {
        "title": "XSS Prevention / HTML Injection", "area": "Injection", "severity": "High",
        "likelihood": 4, "impact": 4, "cwe": "CWE-79",
        "control": "Context-aware HTML output encoding",
        "method": "A harmless markup marker is submitted to a mock HTML rendering function. A parser checks whether it becomes a new HTML element.",
        "criteria": "The marker is rendered as literal text, not interpreted as markup; normal text remains intact.",
        "before_code": "fragment = f'<p>{message}</p>'",
        "after_code": "fragment = f'<p>{escape(message, quote=True)}</p>'",
    },
    "access": {
        "title": "Broken Access Control", "area": "Authorization", "severity": "High",
        "likelihood": 4, "impact": 5, "cwe": "CWE-862",
        "control": "Server-side role and ownership rules",
        "method": "A fixed synthetic member requests another member's invoice, then their own; a separate administrator request tests the permitted exception.",
        "criteria": "Cross-account access is denied; own-resource access and administrator access still succeed.",
        "before_code": "return 200, invoice['label']",
        "after_code": "if role != 'admin' and (role != 'member' or owner != actor):\n    return 403, 'Access denied'\nreturn 200, invoice['label']",
    },
    "password": {
        "title": "Insecure Password Storage", "area": "Cryptography", "severity": "High",
        "likelihood": 3, "impact": 5, "cwe": "CWE-256",
        "control": "Salted PBKDF2-HMAC-SHA256",
        "method": "Two synthetic users share the same demonstration password. Compare stored records, independently generated salts and verification behavior.",
        "criteria": "No plaintext is stored; equal passwords produce different hashes; correct verification succeeds and incorrect verification fails.",
        "before_code": "record = {'password': demo_password}",
        "after_code": "salt = secrets.token_bytes(16)\ndigest = pbkdf2_hmac('sha256', password.encode(),\n                     salt, 600_000)\n# Persist salt, digest and work factor; not plaintext.",
    },
    "rate": {
        "title": "Unrestricted Login Attempts", "area": "Authentication", "severity": "High",
        "likelihood": 4, "impact": 4, "cwe": "CWE-307",
        "control": "Per-account temporary login throttling",
        "method": "Six pre-scripted failed login events are processed for a fake account, using a virtual clock. No passwords are guessed and no remote requests are sent.",
        "criteria": "The fourth through sixth attempts are blocked, another account is unaffected and access recovers after the 60-second test window.",
        "before_code": "return 401   # Every failed attempt is processed.",
        "after_code": "if now_s < blocked_until.get(account, 0):\n    return 429\n# After 3 failures, temporarily block the account.",
    },
    "logging": {
        "title": "Insufficient Security Logging", "area": "Detection & response", "severity": "Medium",
        "likelihood": 3, "impact": 3, "cwe": "CWE-778",
        "control": "Structured security event logging",
        "method": "Generate fixed authentication failure, access denied and throttling events. Inspect the actual resulting audit records.",
        "criteria": "All three events have a timestamp, event type, subject and outcome; no password or sensitive body is logged.",
        "before_code": "def record_event(event, enabled=False):\n    if not enabled:\n        return",
        "after_code": "events.append({\n    'time': now(), 'event': event_type,\n    'subject': actor, 'outcome': outcome\n})",
    },
}


def evidence(label, value):
    return {"label": label, "value": str(value)}


def result(before, after, vulnerable, verified, observation, extra=None):
    return {
        "before": before, "after": after, "vulnerable": bool(vulnerable),
        "verified": bool(verified), "observation": observation,
        "extra": extra or {},
    }


def check_sql():
    # A read-only, disposable database; never contains genuine user data.
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE customers(name TEXT)")
        db.executemany("INSERT INTO customers VALUES (?)",
                       [("Alice Demo",), ("Bob Demo",), ("Casey Demo",)])
        db.execute("PRAGMA query_only = ON")

        def unsafe(value):
            return db.execute(f"SELECT name FROM customers WHERE name = '{value}'").fetchall()

        def secure(value):
            return db.execute("SELECT name FROM customers WHERE name = ?", (value,)).fetchall()

        ordinary = "Alice Demo"
        # Internal regression fixture; not configurable through the web interface.
        fixture = "'" + " OR " + "'1'='1"
        normal_before = unsafe(ordinary)
        normal_after = secure(ordinary)
        # The trailing quote belongs to unsafe(), the fixture has no closing quote.
        unexpected = fixture
        broad_before = unsafe(unexpected)
        broad_after = secure(unexpected)

        return result(
            [evidence("Ordinary lookup", f"{len(normal_before)} record"),
             evidence("Unexpected fixed input", f"{len(broad_before)} records returned"),
             evidence("Returned test records", ", ".join(row[0] for row in broad_before))],
            [evidence("Ordinary lookup", f"{len(normal_after)} record"),
             evidence("Unexpected fixed input", f"{len(broad_after)} records returned"),
             evidence("Database mode", "In-memory / read-only test")],
            len(broad_before) > len(normal_before),
            normal_after == [("Alice Demo",)] and not broad_after,
            "The unsafe query changes its selection logic; binding the input as data preserves the intended query.",
            {"before_count": len(broad_before), "after_count": len(broad_after),
             "unit": "records returned"})
    finally:
        db.close()


class MarkerParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.elements = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.elements.append(tag)

    def handle_data(self, data):
        self.text.append(data)


def parse_fragment(fragment):
    parser = MarkerParser()
    parser.feed(fragment)
    parser.close()
    return parser.elements, "".join(parser.text)


def check_xss():
    message = "<strong>LAB-MARKER</strong>"
    unsafe_fragment = f"<p>{message}</p>"
    secure_fragment = f"<p>{escape(message, quote=True)}</p>"
    unsafe_tags, unsafe_text = parse_fragment(unsafe_fragment)
    secure_tags, secure_text = parse_fragment(secure_fragment)
    _, normal_text = parse_fragment(f"<p>{escape('Hello, student!')}</p>")
    return result(
        [evidence("Markup marker", message),
         evidence("Generated fragment", unsafe_fragment),
         evidence("Unintended HTML elements", unsafe_tags.count("strong"))],
        [evidence("Encoded fragment", secure_fragment),
         evidence("Unintended HTML elements", secure_tags.count("strong")),
         evidence("Literal text recovered", secure_text),
         evidence("Normal input", normal_text)],
        "strong" in unsafe_tags,
        "strong" not in secure_tags and secure_text == message and normal_text == "Hello, student!",
        "This is a non-executable HTML injection regression test for an XSS-related weakness. It does not execute JavaScript or prove exploitability in every rendering context.",
        {"before_markup": unsafe_tags.count("strong"), "after_markup": secure_tags.count("strong")})


def read_invoice(role, actor, invoice, secure):
    owner = invoice["owner"]
    if secure and role != "admin" and (role != "member" or owner != actor):
        return 403, "Access denied"
    return 200, invoice["label"]


def check_access():
    foreign = {"owner": "member-b", "label": "INV-DEMO-002 / synthetic invoice"}
    own = {"owner": "member-a", "label": "INV-DEMO-001 / synthetic invoice"}
    before = read_invoice("member", "member-a", foreign, False)
    after = read_invoice("member", "member-a", foreign, True)
    own_after = read_invoice("member", "member-a", own, True)
    admin_after = read_invoice("admin", "administrator", foreign, True)
    unknown_after = read_invoice("guest", "member-a", own, True)
    return result(
        [evidence("Subject / resource", "member-a / member-b invoice"),
         evidence("Policy check", "Missing"),
         evidence("Policy result", f"{before[0]} — {before[1]}")],
        [evidence("Cross-account access", f"{after[0]} — {after[1]}"),
         evidence("Own invoice", f"{own_after[0]} — allowed"),
         evidence("Administrator", f"{admin_after[0]} — allowed"),
         evidence("Unknown role", f"{unknown_after[0]} — denied")],
        before[0] == 200,
        after[0] == 403 and own_after[0] == 200 and admin_after[0] == 200 and unknown_after[0] == 403,
        "The protected branch checks resource ownership and role. These are policy return codes, not live HTTP endpoints.",
        {"before_code": before[0], "after_code": after[0]})


ITERATIONS = 600_000


def make_password_record(password):
    salt = secrets.token_bytes(16)
    digest = pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return {"algorithm": "PBKDF2-HMAC-SHA256", "salt": salt.hex(),
            "digest": digest.hex(), "iterations": ITERATIONS}


def verify_password(password, record):
    digest = pbkdf2_hmac("sha256", password.encode(),
                         bytes.fromhex(record["salt"]), record["iterations"])
    return hmac.compare_digest(digest, bytes.fromhex(record["digest"]))


def check_password():
    demo = "Demo-Only-Password!"
    plain_a = {"password": demo}
    plain_b = {"password": demo}
    a = make_password_record(demo)
    b = make_password_record(demo)
    correct = verify_password(demo, a)
    incorrect = verify_password("Different-Demo-Password!", a)
    different = a["digest"] != b["digest"] and a["salt"] != b["salt"]
    return result(
        [evidence("Storage method", "Plaintext"),
         evidence("Synthetic record A", plain_a["password"]),
         evidence("Identical passwords stored identically", plain_a == plain_b)],
        [evidence("Storage method", a["algorithm"]),
         evidence("Iterations / salt length", f"{a['iterations']:,} / 16 bytes"),
         evidence("Record A digest (prefix)", a["digest"][:24] + "..."),
         evidence("Record B digest (prefix)", b["digest"][:24] + "..."),
         evidence("Equal password, different salted hashes", different),
         evidence("Correct / incorrect password verification", f"{correct} / {incorrect}")],
        plain_a["password"] == demo,
        "password" not in a and "password" not in b and different and correct and not incorrect,
        "A unique salt and adaptive KDF protect stored passwords. Argon2id is commonly preferred; PBKDF2 is used here because Python supports it without extra packages.")


class LoginPolicy:
    def __init__(self, secure):
        self.secure = secure
        self.failures = {}
        self.blocked_until = {}

    def attempt(self, account, now_s, correct=False):
        if not self.secure:
            return 200 if correct else 401
        if account in self.blocked_until:
            if now_s < self.blocked_until[account]:
                return 429
            self.blocked_until.pop(account)
            self.failures.pop(account, None)
        if correct:
            self.failures.pop(account, None)
            return 200
        # Count recent failed attempts only (60-second observation window).
        recent = [t for t in self.failures.get(account, []) if now_s - t < 60]
        recent.append(now_s)
        self.failures[account] = recent
        if len(recent) >= 3:
            self.blocked_until[account] = now_s + 60
        return 401


def check_rate():
    before = LoginPolicy(False)
    after = LoginPolicy(True)
    b = [before.attempt("demo-account", t) for t in range(6)]
    a = [after.attempt("demo-account", t) for t in range(6)]
    other = after.attempt("other-demo-account", 6, correct=True)
    recovered = after.attempt("demo-account", 62, correct=True)
    return result(
        [evidence("Six failed events", " · ".join(map(str, b))),
         evidence("Attempts processed", b.count(401)),
         evidence("Attempts blocked", b.count(429))],
        [evidence("Six failed events", " · ".join(map(str, a))),
         evidence("Attempts processed", a.count(401)),
         evidence("Attempts blocked", a.count(429)),
         evidence("Other account (correct login)", other),
         evidence("Recovery at virtual second 62", recovered)],
        b == [401] * 6,
        a == [401] * 3 + [429] * 3 and other == 200 and recovered == 200,
        "The educational policy permits three failures, then blocks further attempts for a short virtual interval. Production systems also need lockout-abuse protections and MFA.",
        {"before_attempts": b, "after_attempts": a})


def record_event(events, enabled, event_type, actor, outcome):
    if not enabled:
        return
    events.append({"time": now(), "event": event_type, "subject": actor, "outcome": outcome})


def check_logging():
    events_before, events_after = [], []
    stimuli = [("AUTH_FAILURE", "demo-account", "401"),
               ("ACCESS_DENIED", "member-a", "403"),
               ("LOGIN_THROTTLED", "demo-account", "429")]
    for event_type, actor, outcome in stimuli:
        record_event(events_before, False, event_type, actor, outcome)
        record_event(events_after, True, event_type, actor, outcome)
    fields = {"time", "event", "subject", "outcome"}
    complete = all(set(e) == fields and all(e.values()) for e in events_after)
    return result(
        [evidence("Security events generated", len(stimuli)),
         evidence("Audit records stored", len(events_before)),
         evidence("Visibility", "No recorded evidence")],
        [evidence("Security events generated", len(stimuli)),
         evidence("Audit records stored", len(events_after)),
         evidence("Required fields present", complete),
         evidence("Passwords logged", False)],
        not events_before,
        len(events_after) == len(stimuli) and complete,
        "Structured events provide visibility into selected security failures. The demo uses an in-memory log, not a production SIEM or tamper-resistant store.",
        {"security_events": events_after})


CHECKS = {"sql": check_sql, "xss": check_xss, "access": check_access,
          "password": check_password, "rate": check_rate, "logging": check_logging}


def run_check(key):
    start = perf_counter()
    data = CHECKS[key]()
    data.update({"id": key, "run_at": now(), "duration_ms": round((perf_counter() - start) * 1000, 2)})
    return data


def run_all():
    return [run_check(key) for key in SCENARIOS]
