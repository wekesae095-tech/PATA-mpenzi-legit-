# Pata Mpenzi Legit — Unified Product Scope

This repository is the single application line for Pata Mpenzi Legit. Do not create separate apps for Dating, Live, Night Session, Wallet, or Admin. All modules share one identity, account, API, database, entitlement ledger, moderation system, and release pipeline.

## Product shell
- Preserve the premium dark/pink visual identity and established navigation.
- Exactly three member-facing main pages: Discovery, Live Streaming and Night Session. Wallet, Profile, private chat, calls and safety are contextual features, not extra main pages.
- Owner/staff administration is a protected web area backed by the same API.
- No advertising.

## Core account and safety
- 18+ registration, secure password hashing, durable sessions, profile/discovery, likes/matches.
- Text messages are limited to 105 characters and require a match.
- One call is voice OR video and is capped at 45 seconds; enforce on server, not only UI.
- No free welcome messages or calls.
- Safety reminder: first 7 hours after login, then every 24 hours after acknowledgement.
- Blocking, reporting, moderation evidence retention, account export/deletion workflow.

## Paid entitlements and money
- Entitlements activate only after a verified provider webhook; never activate from a client success screen or manual pending state.
- Enforce 20-minute purchase cooldown and idempotent provider references.
- Wallet ledger, M-Pesa Till 1951587 and Pochi la Biashara 0743188689 payment instructions, transaction history and PIN controls. IntaSend, bank and card adapters are excluded.
- Subscription catalogue and regional/USD pricing must be server-configured and auditable.
- Live creator/viewer passes, Night Session passes, gifts, creator balances and withdrawals use ledger-backed transactions.
- Never ship payment credentials or admin secrets in source control.

## Media and verification
- Camera verification requires a trusted face-match and liveness provider plus review policy; no badge on local selfie preview alone.
- Voice/video calls and live streaming require a real-time media provider and server-issued room tokens.
- Night Session is scheduled 23:55–03:55; pornography is prohibited.
- Disable app-provided media downloads; explain that external screenshots/recording cannot be fully prevented.

## Administration
- Owner has full permissions; staff permissions are least-privilege and role-based.
- Two-factor authentication, alerts, session revocation, audit trail and preserved moderation evidence.
- Admin actions and financial adjustments must be recorded with actor, timestamp, reason and immutable event history.

## Engineering and release gates
- One deployable app and one Android package (application ID: com.patampenzi.legit).
- PostgreSQL relational tables and migrations for users, sessions, matches, messages, reports, payments, entitlements, wallet ledger, calls, media rooms, gifts, creator balances, withdrawals, roles and audit events.
- Validate migrations against a real PostgreSQL instance; add backups, rate limiting, CSRF/origin protection, monitoring and HTTPS.
- Automated tests must cover server-side authorization, payment idempotency, entitlement timing, the 45-second call cap, safety schedule, ledger invariants and admin role boundaries.
- Android APK is releasable only after CI build succeeds and install/smoke tests pass on Android.
- External providers (payments, identity/liveness, RTC/live video, push) must be connected and sandbox-tested before claiming those features work.

## Current implementation status (2026-12-20)
The repository remains the single application line. Recent code commits added:
- Server-enforced subscription purchase cooldown, verified-payment activation, expiry and queued renewals; atomic paid-message consumption and 105-character cap.
- Session revocation, password change, account export and privacy-preserving account closure. Closed accounts retain financial, message, verification and safety evidence while public profile and social graph data are removed.
- In-app sign-in/security notifications and owner-only staff role assignment/revocation with audit records.
- Authenticator-based TOTP enrollment and verification for owner/staff. Admin API access is blocked until 2FA is enabled; enabling it revokes previous sessions; subsequent admin sign-ins require a six-digit code.
- Safety reminder UI backed by the 7-hour initial / 24-hour acknowledged schedule.
- Wallet-funded gift transfer endpoint with idempotency, atomic debit, creator balance and creator earnings ledger. Gifts require a live session record and Night-only gifts are restricted to Night rooms.
- Member photo gallery upload/removal (up to 6 photos), private Supabase storage and expiring signed image URLs. New verification requires a primary profile picture plus four additional matching photos (five total); previously approved four-photo records remain valid until new evidence is added.
- Expanded CI assertions for these routes and migrations.

Verification:
- Frontend and admin inline JavaScript syntax checks passed.
- Backend module syntax check passed.
- GitHub Actions validation run #63 passed after the account, safety, staff and 2FA implementation. Run #64 is queued for the latest CI assertions.
- This is still a development build; code commits do not mean the latest code is deployed or runtime-tested against production PostgreSQL.

Still blocked or not production-verified:
- Supabase project URL/anon key and execution of `supabase/schema.sql` plus `supabase/member-photos.sql`; private photo storage cannot work until the migration and storage policies are applied.
- Trusted M-Pesa payment confirmation is not connected. Till/Pochi instructions may be shown, but subscriptions and passes must remain locked until an authentic provider confirmation mechanism is implemented and tested. Third-party checkout, bank and card adapters are excluded.
- Trusted face-match/liveness provider and private verification storage.
- Real-time voice/video and live streaming provider, room-token issuance, timed room enforcement and Night Session commerce.
- Wallet deposits, withdrawals/payout settlement and provider reconciliation beyond the verified subscription webhook.
- Full admin operations for moderation sanctions, live-room operations and payout review; push/email alerts; backups/monitoring.
- PostgreSQL integration tests, migration execution against a real database, Android APK build/install and end-to-end device testing.

No production deployment or public launch has been performed for these latest changes. Do not claim launch readiness until external connections and the release gates above pass.

## Latest backend hardening (20 December 2026)
- Account export now includes calls in both directions, reports submitted and received, creator gift earnings, active/expired Live and Night pass history, and security alerts.
- Live/Night pass purchase intents are recorded server-side and remain pending until the authenticated payment-provider webhook confirms the exact amount and reference. Confirmed passes are time-bounded; Night Session is restricted to 23:55–03:55 East Africa Time and pass duration is capped at session close. International surcharge is applied to Night Session only.
- Duplicate provider callbacks are idempotent for both subscription and Live/Night pass purchases.
- Login, password/session security changes, safety reports, incoming gifts, staff role changes, and confirmed Live/Night passes create in-app security notifications.
- TOTP functions are isolated in `backend/security.js` and covered by Node's built-in test runner, including the RFC 6238 SHA-1 test vector and malformed-code rejection. CI runs `npm test`.
- These API changes do not connect trusted M-Pesa payment confirmation, start real-time media, or complete the Live/Night interface. Database-backed integration and device tests remain outstanding.
