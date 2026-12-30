# DIRGHAYU 2027 — Firestore Security Specification

## 1. Data Invariants
1. **Default-Deny Baseline**: Every path not explicitly matched is denied for all reads and writes.
2. **Admin Authorization**: Administrative access requires a verified Firebase Auth account (`email_verified == true`) that either matches the bootstrapped owner email (`himanshu9224@student.ku.edu.np`) or exists in `/admins/{request.auth.uid}`.
3. **PII Isolation**:
   - `/registrations/{registrationId}` stores participant PII (`email`, `phone`, `fullName`) and is readable/listable/updatable/deletable **only** by verified administrators.
   - `/registrationStatus/{lookupKey}` stores a non-PII status projection (`registrationId`, `participantInitials`, `eventId`, `eventTitle`, `institution`, `status`) allowing exact `get` lookups only (no `list`).
   - `/contactMessages/{messageId}` stores contact inquiries; public can `create` only, admins can read/manage.
4. **Atomic Registration & Duplicate Prevention**:
   - Creating a registration requires an atomic batch creating `/registrations/{registrationId}`, `/registrationStatus/{lookupKey}`, and `/registrationLocks/{lockKey}`.
   - Each registration must reference an existing, published event with `registrationOpen == true`.
   - Initial registration status must be `'Pending'`; clients cannot self-assign `'Confirmed'`.
5. **Certificate Verification Privacy**:
   - Public visitors can perform exact `get` on `/certificates/{certificateId}` only when `status == 'Issued'`. Public `list` is prohibited.
6. **Strict Schema & Size Limits**: Every document write validates required and allowed keys (`hasAll` + `hasOnly`), field types, string lengths, ID patterns, and `request.time` server timestamps.

## 2. Adversarial Test Matrix ("Dirty Dozen")
1. **Unauthenticated Registration Dump**: `list /registrations` as guest -> `PERMISSION_DENIED`.
2. **Unverified Admin Email Spoof**: `list /registrations` with `email: 'himanshu9224@student.ku.edu.np'` and `email_verified: false` -> `PERMISSION_DENIED`.
3. **Self-Confirmed Registration**: `create /registrations/DIRG27-TEST` with `status: 'Confirmed'` -> `PERMISSION_DENIED`.
4. **Shadow Field Injection**: `create /registrations/DIRG27-TEST` with extra `isPaid: true` -> `PERMISSION_DENIED`.
5. **Orphan Registration**: `create /registrations/DIRG27-TEST` referencing non-existent `eventId` -> `PERMISSION_DENIED`.
6. **Unbundled Registration Without Lock**: `create /registrations/DIRG27-TEST` without companion `registrationLocks` and `registrationStatus` docs in batch -> `PERMISSION_DENIED`.
7. **Duplicate Registration Bypass**: `create /registrationLocks/{existingLock}` overwriting an existing lock -> `PERMISSION_DENIED`.
8. **ID Poisoning**: `create /events/<200-char-invalid-id>` -> `PERMISSION_DENIED`.
9. **Client Timestamp Forgery**: `create /contactMessages/msg-1` with past client `createdAt` instead of `request.time` -> `PERMISSION_DENIED`.
10. **Certificate Enumeration**: `list /certificates` as guest -> `PERMISSION_DENIED`.
11. **Draft Certificate Leak**: `get /certificates/CERT-DRAFT` where `status == 'Draft'` as guest -> `PERMISSION_DENIED`.
12. **Privilege Escalation**: `create /admins/{uid}` as non-admin signed-in user -> `PERMISSION_DENIED`.

## 3. Red Team Audit Summary
- **Identity Spoofing**: Closed via `email_verified == true` and explicit `/admins/{uid}` lookup.
- **Shadow Updates**: Closed via strict `keys().hasOnly(...)` on create and `affectedKeys().hasOnly(...)` on update.
- **PII Scraping**: Closed by separating `/registrations` (admin-only) from `/registrationStatus` (non-PII, exact-get only, no list).
- **Value Poisoning**: Closed by wrapping every `update` rule in `isValid[Entity](incoming())` with strict type and `.size()` bounds.
- **Timestamp Forgery**: Closed by requiring `createdAt == request.time` on create and `updatedAt == request.time` on create/update.
