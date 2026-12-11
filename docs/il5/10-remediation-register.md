# Remediation Register - COG-GTM/NSA-ghidra

Generated 2026-12-11 by de-confliction (Devin session f6617f5bb75e42bc85fcae4db6a6a0f2). Handle as CUI unless the ISSM says otherwise.

**Gate 2 approval:** scope "All fix units in Wave 1" (384 units, listed in `12-remediation-scope.csv`) selected by Jake (jakexcosme), role not stated, 2026-12-11T14:46Z, in Devin session f6617f5bb75e42bc85fcae4db6a6a0f2. RU-006 (Wave 2, `fix-behavior`) was added to the scope by the same approver in the same session; the other Wave 2 units are not in scope. No finding has been dismissed or remediated yet.

## Inputs
- 2340 open findings from 15 scans (522 Security, 1818 Compliance). 398 already-dismissed findings were not re-opened.
- 1664 of the Compliance findings are observations (no deviation); they are listed in `11-dismissals.csv` as "mark Reviewed", not as units.
- 676 actionable findings -> **436 remediation units** (240 duplicates).

## Limits of this Register (read before relying on it)
- Clustering is automated: same weakness class plus overlapping/adjacent (<=10 lines) primary location, or two or more shared cited locations. Weakness class comes from the scan category and title keywords. Only the TraceRmi units were reviewed by hand; other units may be over- or under-merged and are re-checked when remediated.
- CWE, 800-53 and STIG topic are from the skill's starter crosswalk (confidence `inferred`) unless the Compliance finding cited controls itself (`direct`). No authoritative crosswalk, STIG benchmark or CC SRG IL5 catalog exists in `docs/il5/catalog/`, so STIG V-IDs and SRG IDs are not filled in.
- Disposition is the class default (`fix` = no operator-visible change expected, `fix-behavior` = changes defaults or protocol). No unit is marked `inherited`, `organizational`, `false-positive` or `poam`: there is no SSP/CRM to cite and no finding was individually disproved. The ISSO should reclassify where appropriate.
- Canonical finding order: runtime-validated PoC, then a finding that already has a remediation session or PR (so no second session is spawned), then a Compliance finding with a control ID, then highest severity / oldest. The second step is an addition to the skill's order.
- Devin Review comments on open PRs #15, #16, #19, #24-#27, #30-#32, #35 were counted but not itemized; they stay with each PR's author under the unit's `existing_pr`.

## Units by disposition, wave and severity
| disposition | wave | critical | high | medium | low | total |
|---|---|---|---|---|---|---|
| fix | 1 | 4 | 17 | 156 | 207 | 384 |
| fix-behavior | 2 | 5 | 8 | 21 | 18 | 52 |

## Units by weakness class
| class | CWE | units | findings | with existing PR |
|---|---|---|---|---|
| Resource exhaustion on untrusted input | CWE-400 | 162 | 258 | 0 |
| Native memory safety | CWE-119 | 54 | 70 | 2 |
| Injection (SQL/NoSQL/query/protocol) | CWE-89 | 23 | 25 | 0 |
| Logic / validation error | CWE-20 | 23 | 23 | 0 |
| Path traversal / unsafe file path | CWE-22 | 21 | 32 | 1 |
| Unauthenticated / over-exposed network listener | CWE-306 | 18 | 50 | 2 |
| Unsafe deserialization | CWE-502 | 16 | 30 | 2 |
| Weak or non-approved cryptography | CWE-327 | 14 | 24 | 0 |
| Command execution / untrusted search path | CWE-78 | 13 | 21 | 1 |
| Sensitive data in logs / errors | CWE-532 | 13 | 13 | 0 |
| Unvalidated class loading / reflection | CWE-470 | 12 | 13 | 0 |
| Component / supply-chain integrity | CWE-1104 | 12 | 14 | 0 |
| Transport protection / certificate validation | CWE-295 | 8 | 27 | 0 |
| Insecure temporary file / permissions | CWE-377 | 7 | 11 | 0 |
| Insufficient audit logging | CWE-778 | 6 | 9 | 0 |
| SSRF / unconfirmed outbound connection | CWE-918 | 6 | 13 | 0 |
| Unsafe HTML rendering | CWE-79 | 6 | 7 | 0 |
| Authentication bypass / relay | CWE-287 | 5 | 9 | 1 |
| Authorization enforcement | CWE-285 | 5 | 5 | 0 |
| Cache / integrity confusion | CWE-345 | 5 | 5 | 0 |
| Session / banner / timeout | CWE-613 | 3 | 3 | 0 |
| Default / hardcoded credentials, password handling | CWE-798 | 2 | 10 | 1 |
| No logon-attempt limit | CWE-307 | 1 | 2 | 0 |
| XML external entity | CWE-611 | 1 | 2 | 0 |

## Critical and high units
| unit | sev | disp | wave | findings | PoC | existing PR | title | primary path |
|---|---|---|---|---|---|---|---|---|
| RU-001 | critical | fix | 1 | 8 | yes | #24 | Insecure Java deserialization of trace-DB Saveable content (readObject with no allowlist) leading to | AbstractDBTracePropertyMap.java |
| RU-002 | critical | fix | 1 | 6 | yes | #26 | Arbitrary OS command execution via @execute annotation in attacker-controlled comment (one double-cl | ExecutableTaskStringHandler.java |
| RU-003 | critical | fix | 1 | 4 |  | #32 | Unbounded accumulation into fixed 128-byte global disassembly buffer | disasm_1.c |
| RU-004 | critical | fix | 1 | 3 |  | #15;#34 | PKI Authentication Bypass via Optional Client Signature Verification | SignatureCallback.java |
| RU-005 | critical | fix-behavior | 2 | 15 | yes |  | TLS peer authentication disabled by default (OpenTrustManager trusts all certificates) enabling MITM | DefaultTrustManagerFactory.java |
| RU-006 | critical | fix-behavior | 2 | 11 |  |  | TraceRmi protocol has no authentication — any connecting client gets full debugger control | TraceRmiPlugin.java |
| RU-007 | critical | fix-behavior | 2 | 10 |  | #16;#37 | x64dbg agent listener binds to all interfaces (0.0.0.0) by default with no authentication, enabling  | commands.py |
| RU-008 | critical | fix-behavior | 2 | 6 | yes | #31 | Hardcoded default password "changeme" assigned to BSim/PostgreSQL database accounts | BSimControlLaunchable.java |
| RU-009 | critical | fix-behavior | 2 | 2 |  | #35 | LLDB agent listener binds to all interfaces (0.0.0.0) by default with no authentication, enabling un | commands.py |
| RU-010 | high | fix | 1 | 4 | yes | #25 | Heap buffer overflow in ada_demangle() (GNAT) due to undersized output buffer | cplus-dem.c |
| RU-011 | high | fix | 1 | 3 | yes | #30 | Zip Slip: arbitrary file write when importing a malicious .theme.zip | ThemeReader.java |
| RU-012 | high | fix | 1 | 3 |  |  | Deletion of versioned repository items/versions writes no server audit record (logging gap for a con | RepositoryFolder.java |
| RU-013 | high | fix | 1 | 3 | yes |  | Zip Slip: extension archive extraction writes files outside the install directory using unvalidated  | ExtensionUtils.java |
| RU-014 | high | fix | 1 | 2 | yes |  | Path traversal / arbitrary file write from untrusted PEF container member name (Zip Slip) | CFragResourceMember.java |
| RU-015 | high | fix | 1 | 2 |  |  | Client-supplied file ID is written unescaped into the repository index, so a user can forge index en | LocalDatabaseItem.java |
| RU-016 | high | fix | 1 | 2 | yes | #27 | Unauthenticated deserialization resource-exhaustion DoS via pre-auth RMI serialization filter | GhidraServer.java |
| RU-017 | high | fix | 1 | 2 |  |  | User password change is not written to the audit trail | RepositoryServerHandleImpl.java |
| RU-018 | high | fix | 1 | 2 |  |  | Unbounded heap allocation from unvalidated network-supplied frame length | TraceRmiHandler.java |
| RU-019 | high | fix | 1 | 1 |  |  | Windows ghidraGo.bat cancels the quotes around the link, so a clicked ghidra:// link can run command | ghidraGo.bat |
| RU-020 | high | fix | 1 | 1 |  |  | Network-controlled namespace parameter enables arbitrary file path access | IsfServer.java |
| RU-021 | high | fix | 1 | 1 |  |  | Unbounded strcat/strncat into caller-provided result buffer in cplus_demangle_opname | cplus-dem.c |
| RU-022 | high | fix | 1 | 1 |  |  | No alert on audit logging initialization or configuration failure | LoggingInitialization.java |
| RU-023 | high | fix | 1 | 1 |  |  | Out-of-bounds write in load_weights_from_table: negative weight index from a table that a low-privil | weights.c |
| RU-024 | high | fix | 1 | 1 |  |  | Native Java deserialization (readObject) with no ObjectInputFilter in property restore path | DefaultPropertyMap.java |
| RU-025 | high | fix | 1 | 1 |  |  | Heap buffer overflow in lshvector text input lets any database user corrupt PostgreSQL server memory | lsh.c |
| RU-026 | high | fix | 1 | 1 |  |  | No multi-factor authentication option for privileged or non-privileged accounts | GhidraServer.java |
| RU-027 | high | fix-behavior | 2 | 9 | yes |  | MD5 (and single-round, un-stretched) hashing used for Ghidra Server credential storage | ClientUtil.java |
| RU-028 | high | fix-behavior | 2 | 4 |  |  | BSim Elasticsearch backend transmits data over plaintext HTTP with no TLS enforcement | ElasticDatabase.java |
| RU-029 | high | fix-behavior | 2 | 3 |  |  | BSim server defaults to trust (no authentication) for local and remote connections | BSimControlLaunchable.java |
| RU-030 | high | fix-behavior | 2 | 2 |  |  | JDI TraceRmi connector uses cleartext sockets and a default all-interfaces listener with no authenti | JdiCommands.java |
| RU-031 | high | fix-behavior | 2 | 2 |  |  | No consecutive-failed-logon limit or account lockout for password-file authentication | UserManager.java |
| RU-032 | high | fix-behavior | 2 | 2 |  |  | Default server authentication mode is "None" (no credential verification on remote login) | GhidraServer.java |
| RU-033 | high | fix-behavior | 2 | 1 |  |  | BSim Elasticsearch client permits unencrypted, unauthenticated connections by default | ElasticDatabase.java |
| RU-034 | high | fix-behavior | 2 | 1 |  |  | ISF server listens on a cleartext socket with no transport encryption or client authentication | IsfServer.java |

## Units with existing PRs (do not spawn a second session)
| unit | PR | title |
|---|---|---|
| RU-001 | https://github.com/COG-GTM/NSA-ghidra/pull/24 | Insecure Java deserialization of trace-DB Saveable content (readObject with no allowlist) leading to |
| RU-002 | https://github.com/COG-GTM/NSA-ghidra/pull/26 | Arbitrary OS command execution via @execute annotation in attacker-controlled comment (one double-cl |
| RU-003 | https://github.com/COG-GTM/NSA-ghidra/pull/32 | Unbounded accumulation into fixed 128-byte global disassembly buffer |
| RU-004 | https://github.com/COG-GTM/NSA-ghidra/pull/15;https://github.com/COG-GTM/NSA-ghidra/pull/34 | PKI Authentication Bypass via Optional Client Signature Verification |
| RU-007 | https://github.com/COG-GTM/NSA-ghidra/pull/16;https://github.com/COG-GTM/NSA-ghidra/pull/37 | x64dbg agent listener binds to all interfaces (0.0.0.0) by default with no authentication, enabling  |
| RU-008 | https://github.com/COG-GTM/NSA-ghidra/pull/31 | Hardcoded default password "changeme" assigned to BSim/PostgreSQL database accounts |
| RU-009 | https://github.com/COG-GTM/NSA-ghidra/pull/35 | LLDB agent listener binds to all interfaces (0.0.0.0) by default with no authentication, enabling un |
| RU-010 | https://github.com/COG-GTM/NSA-ghidra/pull/25 | Heap buffer overflow in ada_demangle() (GNAT) due to undersized output buffer |
| RU-011 | https://github.com/COG-GTM/NSA-ghidra/pull/30 | Zip Slip: arbitrary file write when importing a malicious .theme.zip |
| RU-016 | https://github.com/COG-GTM/NSA-ghidra/pull/27 | Unauthenticated deserialization resource-exhaustion DoS via pre-auth RMI serialization filter |

## Inherited / organizational list for the ISSO
None assigned (see limits above).

## Dismissal text
Exact text per duplicate and per observation is in `11-dismissals.csv` (240 duplicates, 1664 observations). Nothing is applied until Gate 2.
