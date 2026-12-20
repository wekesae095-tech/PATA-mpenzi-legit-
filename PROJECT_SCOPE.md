# Pata Mpenzi Legit — Unified Product Scope

This repository is the single application line for Pata Mpenzi Legit. Do not create separate apps for Dating, Live, Night Session, Wallet, or Admin. All modules share one identity, account, API, database, entitlement ledger, moderation system, and release pipeline.

## Product shell
- Preserve the premium dark/pink visual identity and established navigation.
- Main areas: Dating, Live Streaming, Adults' Talk / Night Session, Wallet, Profile, Safety.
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
- Wallet ledger, M-Pesa, bank/card/IntaSend provider adapters, transaction history and PIN controls.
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

## Current verified baseline (2026-12-20)
- Independent Build 1.0 source is available in the recovered Library archive.
- Local Node test suite: 24 passed, 0 failed.
- This is a development baseline, not a launch-ready application.
- Real payments, identity/liveness, voice/video, live streaming, Night Session commerce, wallet/gifts/withdrawals, push and full admin dashboard are not implemented or verified.
- No Android APK has been built or installed yet.
