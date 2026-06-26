# Threat Model — STRIDE + PASTA
## DISCLAIMER: Fictional simulation for training purposes only.

| Threat | Description | Severity | NIST | Status |
|--------|-------------|----------|------|--------|
| Spoofing | Session token reuse | High | IA-2 | Mitigated |
| Tampering | SQL injection in transaction API | Critical | SI-10 | OPEN |
| Repudiation | CloudTrail gaps | Medium | AU-2 | Partial |
| Info Disclosure | PAN in API responses | Critical | SC-28 | OPEN |
| DoS | HTTP/2 Rapid Reset | High | SC-5 | Mitigated |
| Privilege Escalation | BOLA/IDOR on accounts | Critical | AC-3 | OPEN |
