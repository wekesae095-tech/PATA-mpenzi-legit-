# Pata Mpenzi Legit ❤️ — Cloudflare + Supabase upgrade

## Target architecture
- **Source of truth:** this existing GitHub repository and its full commit history.
- **Web/PWA hosting:** Cloudflare Pages, connected to the existing `main` branch.
- **Identity and database:** Supabase Auth + PostgreSQL with Row Level Security.
- **Member app:** existing Pata Mpenzi Legit UI, premium sunset-romance theme, Register → Login → Discovery journey and installable PWA.
- **Release checks:** GitHub Actions validates frontend JavaScript, backend JavaScript, manifests and migration files on every push.

This upgrade does not create a replacement app or discard the current project.

## Implemented in the repository
- `supabase/schema.sql`: adult profile constraint, member likes, mutual-match helper, matched-member messages (105-character database limit), blocks, private reports and member security notifications (sign-in alerts, read state and member-scoped Row Level Security).
- `index.html`: Supabase Auth and profile support; direct Supabase paths for Discovery, mutual matches, matched chat, likes, blocks and reports. The existing API adapter remains only as a temporary fallback while Supabase is not configured.
- `supabase-config.js`: public project URL and anon/publishable key placeholders.
- `_headers`: baseline browser security headers and cache rules.
- `_redirects`: app and admin route handling.
- `wrangler.toml`: Cloudflare Pages project configuration.
- `.github/workflows/validate.yml`: automated validation on pushes and pull requests.

## Required one-time account connection
1. Open https://supabase.com/dashboard and create or select the production project. Keep the database password private.
2. Open SQL Editor and run the complete `supabase/schema.sql` file from this repository.
3. Open Project Settings → API. Copy the Project URL and anon/publishable key into `supabase-config.js`. Never put a service-role or secret key in browser code or GitHub.
4. Open https://dash.cloudflare.com and connect the existing GitHub repository `wekesae095-tech/PATA-mpenzi-legit-` on branch `main` as a Pages project. This is a static HTML app: set the output directory to `.`; no framework build is required. Use the generated `pages.dev` hostname initially.
5. In Supabase Authentication → URL Configuration, set the Cloudflare hostname as the Site URL and add the exact sign-in/confirmation redirect URL.
6. Set the Supabase URL and anon/publishable key in `supabase-config.js`, commit, and let Cloudflare build from GitHub.
7. Test registration, email confirmation, login, profile save/read, discovery, likes, mutual matches, chat, block, report, logout and PWA installation on the Cloudflare URL.

## Existing member data and safe cutover
- Do not delete or shut down the existing API or database before the replacement passes the tests above.
- Existing password hashes in the old API are not automatically Supabase Auth accounts. Plan a secure member re-invitation/password-reset process rather than copying password hashes into browser-facing data.
- Export existing member profile data from the old database, reconcile it, and import it into Supabase only after account identity mapping is agreed.
- Keep a verified backup of old data before any migration.
- Only after a successful cutover should the frontend's temporary legacy API fallback be removed and the old services retired.

## Current honest status
**Code preparation: committed. Live Cloudflare deployment: not yet verified. Supabase project connection: not yet configured. Member data migration: not yet performed. End-to-end production tests: not yet passed.**

Cloudflare and Supabase account access, project URL and public anon/publishable key are required to finish the live connection. Never share database passwords, service-role keys or other secrets in chat or commit them to the repository.
