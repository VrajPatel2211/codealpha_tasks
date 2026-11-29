# CodeAlpha_SecureCodingReview

**CodeAlpha Cyber Security Internship – Task 3: Secure Coding Review**

A security audit of a small Python/Flask application: static analysis (Bandit) plus manual inspection, proof-of-concept exploits, remediation and verification.

- 📄 **[FINDINGS.md](FINDINGS.md)** – full report: 8 vulnerability classes, CWE IDs, severity, exploit, fix
- `target_app/app_vulnerable.py` – the deliberately insecure audit target (never deploy)
- `target_app/app_fixed.py` – remediated version (fixes labelled `FIX-1` … `FIX-8`)
- `tests/test_findings.py` – each exploit succeeds on the vulnerable app and fails on the fixed one
- `reports/` – raw Bandit output before and after

## Results
| | High | Medium | Low | Total |
|---|---|---|---|---|
| Vulnerable | 4 | 5 | 3 | 12 |
| Fixed | 0 | 0 | 3 (accepted) | 3 |

Bandit missed XSS/template injection and path traversal: they were found by manual review.

## Run it
```bash
pip install -r requirements.txt
bandit -r target_app/app_vulnerable.py      # static analysis
python3 -m pytest -q tests                  # 12 exploit/fix tests
```
The vulnerable app is only exercised through Flask's in-process test client; it is never started as a server by the tests.
