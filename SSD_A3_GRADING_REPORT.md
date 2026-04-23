# SSD Grading Report: Automated Zero-Trust WireGuard VPN Control Plane

## Executive Summary
This report evaluates the **Assignment 3 (A3)** codebase based on its adherence to the Secure Software Development (SSD) lifecycle designed in **Assignment 2 (A2)**. The student successfully translated the majority of their secure design artifacts (`level2_auth.xml`, `statechart_peer.xml`, `usecase_misuse.xml`) into tangible, well-defended code. The implementation effectively prioritizes security over mere functionality, explicitly defending against concurrency flaws, unauthorized access, and log tampering.

## Overall Score
**95 / 100 Marks**
*(Excellent Secure Software Development Execution)*

## The Good (Marks Awarded)

### 1. Robust Authentication & RBAC Alignment (20/20 Marks)
- **A2 Design Reference**: `statechart_jwt.xml` and `level2_auth.xml`
- **Code Fidelity**: `src/middleware/auth_middleware.py` implements a robust, state-machine-inspired JWT strategy. The system properly uses `httpOnly` cookies as the primary browser authentication vector to mitigate XSS (as detailed in A2 misuse cases), with a configurable fallback to `Bearer` tokens for API clients.
- **Standout Implementation**: The implementation perfectly captures the `ACCOUNT LOCKED` state from the A2 statechart via the `is_locked()` model method and rate-limits invalid logins within the Auth service.

### 2. IPAM Service Concurrency Controls (20/20 Marks)
- **A2 Design Reference**: `level2_IPAM.xml` (`D3 IPAM Pool DB <<atomic, row-locked>>`)
- **Code Fidelity**: `src/services/ipam_service.py` is exemplary. To prevent IP Address collisions and spoofing attacks defined in `usecase_misuse.xml`, the code makes use of `SELECT ... FOR UPDATE SKIP LOCKED`. 
- **Standout Implementation**: This strictly enforces row-level database locking during IP assignment, guaranteeing atomic, race-condition-free deterministic IPAM without sacrificing concurrent throughput. 

### 3. Peer Lifecycle & Zero-Trust State Machine (23/25 Marks)
- **A2 Design Reference**: `statechart_peer.xml` 
- **Code Fidelity**: `src/services/peer_service.py` defines a `VALID_TRANSITIONS` dictionary that governs state. The code restricts peer states exactly as designed: `PENDING_VALIDATION -> IP_ASSIGNED -> ACTIVE -> SUSPENDED -> REVOKED`. 
- **Standout Implementation**: The `revoke_peer` function natively embraces Zero-Trust. It synchronously removes the peer from the WireGuard kernel and immediately releases the IP for recycling, rather than leaving dirty state if the kernel operation errors out.

### 4. Cryptographically Secured Audit Logging (20/20 Marks)
- **A2 Design Reference**: `level2_peer.xml` / `level2_IPAM.xml` (`D4 Audit Log <<append-only>> <<HMAC>>`)
- **Code Fidelity**: `src/services/audit_service.py` fulfills the Non-Repudiation requirement beautifully. By introducing a `sequence_number` and computing an `HMAC-SHA256` signature linked to the previous log entry's hash, the student implemented a tamper-evident hash chain.
- **Standout Implementation**: Exception handling in service routes explicitly executes logging in "best-effort" `try/except` blocks after commits, ensuring that if logging fails, it does not inadvertently rollback successful peer kernel removals.

### 5. SecOps & Middleware Defense (12/15 Marks)
- **A2 Design Reference**: `usecase_misuse.xml` 
- **Code Fidelity**: `src/middleware/security_headers.py` handles the baseline HTTP envelope security (`nosniff`, `DENY`, HSTS, strict CSPs) defending the Control Plane UI and API against external framing and MIME confusion.

---

## The Bad (Marks Deducted)

### 1. Missing MFA Guard on Peer Revocation (-3 Marks)
- **A2 Design Reference**: `statechart_peer.xml` defines the transition to the `REVOKED` state with an explicit constraint: `{... guard: 2FA confirm}`.
- **Code Deviation**: In `src/routes/peer_routes.py` and `src/services/peer_service.py`, peer revocation relies solely on the static role-based constraint (`require_admin`). The route lacks an active challenge or re-verification of an OTP/MFA token specifically for the critical revocation action.
- **Why deducting**: In a high-risk Zero-Trust environment, administrative sessions can be hijacked or left unattended. `REVOKED` is a destructive action that requires dynamic out-of-band verification to mitigate the Privilege Escalation misuse case.

### 2. Global Rate Limiter Architecture (-2 Marks)
- **A2 Design Reference**: `usecase_misuse.xml` explicitly defines mitigating `DDoS on Control Plane API`. 
- **Code Deviation**: While the code implements lockouts for poor authentication attempts, there is no generic application-layer rate limiter middleware (e.g., `slowapi`) protecting the broader API routing table. 
- **Why deducting**: Without network-layer definitions attached, the FastAPI instance depends entirely on downstream reverse proxies (like Nginx) for DDoS mitigation, slightly violating the "defense in depth" principle.

---

## Conclusion
This submission represents an excellent example of Secure Software Engineering. The traceability from the Level 2 DFDs and Secure Statecharts directly into the application tier layer—via `VALID_TRANSITIONS` dicts and `SELECT FOR UPDATE` atomic locks—demonstrates a strong mastery of translating abstract security requirements into robust, defensive code. The minor deductions reflect edge cases in Zero-Trust session persistence, but overall, this is a highly secure, well-structured VPN Control Plane.