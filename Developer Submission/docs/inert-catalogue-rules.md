# Four Catalogue Rules Fire Nothing

`docs/status.md` carried an open question: `java-weak-cipher` produces zero alerts even after the CWE alignment fix, and it was not known whether the rule was broken or simply redundant with the baseline. This closes it.

## The answer

It is broken, not redundant, and it is not alone. Four of the eleven catalogue rules match nothing at all in the benchmark.

| Rule | CWE | Alerts in the full-catalogue scan |
|---|---|---:|
| java-servlet-response-write | CWE-79 | 633 |
| java-statement-query | CWE-89 | 113 |
| java-ldap-search | CWE-90 | 37 |
| java-cookie-secure-disabled | CWE-614 | 36 |
| java-session-trust-boundary | CWE-501 | 29 |
| java-weak-message-digest | CWE-328 | 28 |
| java-xpath-evaluate | CWE-643 | 11 |
| **java-path-from-request** | **CWE-22** | **0** |
| **java-runtime-exec** | **CWE-78** | **0** |
| **java-weak-cipher** | **CWE-327** | **0** |
| **java-random** | **CWE-330** | **0** |

A redundant rule still fires; it just reports something the baseline already reported. These four produce no findings whatsoever, so their patterns do not match the code. OWASP Benchmark contains 133 path traversal cases and 126 command injection cases with conventional sinks, so a rule matching none of them is not describing the benchmark.

## Why it costs nothing

It is a footnote and not a threat to any claim, for three reasons.

**No detection was lost.** Baseline recall is already 100% on CWE-327 and CWE-330, and 90.2% and 92.9% on CWE-22 and CWE-78. Even a perfectly working rule in those four categories could not have added a true positive the baseline did not already have. The ceiling of +22 is unaffected.

**No measured number moves.** Every figure in this project is measured from the scan that actually ran, not predicted from what the catalogue was supposed to do. The ceiling, the arm scores, the subset reconstruction and both LLM arms are all computed from observed findings.

**It was already in the register.** Claim C1 in `docs/claims.md` states that seven of eleven rules produce findings. That was measured, not assumed. This page only explains why.

## What it does change

It weakens the word "exhaustive". Arm B is exhaustive over the catalogue as built, and four of its eleven rules are inert, so it is not the strongest possible eleven-rule configuration. The honest phrasing is that the exhaustive arm enables every catalogue rule, of which seven fire.

The paper should say this plainly rather than let a reviewer discover that a third of the catalogue is dead. It slightly strengthens the negative result if anything: even a catalogue where four rules do nothing still offers a 30.6x selection prize, and no model captures it.

## What not to do

Do not fix these rules. The catalogue was developed against the benchmark it is evaluated on and it is frozen. Repairing a rule now, after seeing which categories carry detection value, is tuning against the test set. The four inert rules sit in categories that provably cannot pay, so fixing them would change nothing except the defensibility of the result.
