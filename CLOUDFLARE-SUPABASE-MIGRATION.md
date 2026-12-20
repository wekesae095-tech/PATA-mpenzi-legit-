# Pata Mpenzi Legit — Cloudflare + Supabase migration
This keeps the existing GitHub repository and app. It replaces Render hosting with Cloudflare Pages and Render's account/database API with Supabase Auth + Postgres.

## Prepared in this repository
- `supabase/schema.sql`: member profile table, adult-age constraint, per-member Row Level Security.
- `supabase-config.js`: public project URL and anon/publishable key placeholders.
- `index.html`: Supabase Auth and profile adapter. It uses Supabase automatically when the two values are configured; the current API remains a temporary fallback until then.

## One-time account setup required
1. Create a Supabase project at https://supabase.com/dashboard (choose a strong database password and save it privately).
2. In SQL Editor, run all of `supabase/schema.sql`.
3. In Project Settings > API, copy the Project URL and anon/publishable key into `supabase-config.js`. Never put a service_role/secret key in the website.
4. Create a Cloudflare account at https://dash.cloudflare.com.
5. Workers & Pages > Create > Pages > Connect to Git > select `wekesae095-tech/PATA-mpenzi-legit-`, branch `main`; build command `exit 0`, output directory `.`.
6. Deploy. Cloudflare will provide a `pages.dev` address. Add that address to Supabase Authentication > URL Configuration as the Site URL and allowed redirect URL.
7. Test account signup, email confirmation, login, profile save/read, and logout on the Cloudflare URL before switching users over.

## Important
- The frontend currently retains Render as a temporary fallback until Supabase URL/key are configured and Cloudflare Pages is deployed.
- Do not delete the Render service or database until the Cloudflare/Supabase test passes and any required member data has been exported/migrated.
- Supabase Free currently pauses projects after a week of inactivity and has 500 MB database storage; production may require Pro.
