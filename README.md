# Web Application Security Lab

Ethical Hacking course project — Kardelen Su Kurt, student 72564.

A controlled, localhost-only security regression laboratory. Six fixed scenarios compare deliberately weak and protected behavior using fabricated data.

## Run on Windows

1. Install Python 3.10+ from https://www.python.org/downloads/.
2. Download this repository or the packaged ZIP: [Ethical_Hacking_Lab_Kardelen_Su_Kurt.zip](Ethical_Hacking_Lab_Kardelen_Su_Kurt.zip).
3. Open the `Ethical_Hacking_Lab` folder and double-click `START_LAB.bat`.
4. Leave the terminal open and visit http://127.0.0.1:8765.
5. Select **Run full audit**. Open the individual scenario, security events, and audit report tabs.
6. Run `RUN_TESTS.bat` or `python -m unittest -v test_lab` from the project folder.

No additional Python packages are required. The lab is not a scanner and does not accept external targets or configurable attack inputs. Do not deploy it publicly.

## Included tests

| Scenario | Protection |
| --- | --- |
| SQL injection | Parameterized queries |
| HTML injection / XSS-related risk | HTML output encoding (non-executable marker) |
| Broken access control | Role and ownership policy |
| Password storage | Salted PBKDF2-HMAC-SHA256 |
| Login throttling | Per-account temporary limit, virtual clock |
| Security logging | Structured event records |

## Practical evidence

The supplied audit report records a real loopback API run: six reproduced baseline weaknesses, six verified controls, and fifteen audit events. The accompanying unittest transcript records eleven successful tests. The evidence views are renders of actual API responses or test output rather than live-browser screenshots. The browser UI must be opened locally.

See [audit report JSON](evidence/audit_report.json), [risk register CSV](evidence/audit_report.csv), [automated test transcript](evidence/unittest.txt), and the [Turkish usage guide](Ethical_Hacking_Lab/README_TR.md). Results apply only to the fixed synthetic scenarios. Risk estimates are instructional and not CVSS.

![Full audit result from local API](evidence/overview.png)

## References

See the references in the Turkish usage guide (OWASP Cheat Sheet Series).
