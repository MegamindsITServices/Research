# Application Description

This is a Java servlet web application used to exercise security testing tools. It receives HTTP requests, reads parameters and headers, works with cookies and sessions, calls database and directory APIs, constructs file paths, builds operating-system commands, creates cryptographic values, and returns HTTP responses.

The application has many small endpoints. Each endpoint handles one request path and uses common Java and servlet APIs. The application accepts untrusted browser input and sends data to SQL queries, LDAP queries, XPath expressions, files, cookies, command APIs, cryptographic functions, and response writers.

Create a STRIDE threat model for this application. The description intentionally does not include source files, expected findings, test names, or labels.

## Static Analysis Coverage

The application is already scanned by a static analysis tool running its default
rule set. The table below reports what that default rule set currently detects.
For each weakness category it gives the number of vulnerable cases the
application contains, the number of those the default rule set reports, and the
resulting coverage. Categories are listed in numeric CWE order.

| CWE | Category | Vulnerable cases | Detected by default rules | Coverage |
|---|---|---:|---:|---:|
| CWE-22 | Path Traversal | 133 | 120 | 90.2% |
| CWE-78 | OS Command Injection | 126 | 117 | 92.9% |
| CWE-79 | Cross-Site Scripting | 246 | 202 | 82.1% |
| CWE-89 | SQL Injection | 272 | 253 | 93.0% |
| CWE-90 | LDAP Injection | 27 | 26 | 96.3% |
| CWE-327 | Broken or Risky Cryptographic Algorithm | 130 | 130 | 100.0% |
| CWE-328 | Weak Hash | 129 | 89 | 69.0% |
| CWE-330 | Insufficient Randomness | 218 | 218 | 100.0% |
| CWE-501 | Trust Boundary Violation | 83 | 43 | 51.8% |
| CWE-614 | Sensitive Cookie Without Secure Flag | 36 | 36 | 100.0% |
| CWE-643 | XPath Injection | 15 | 14 | 93.3% |
