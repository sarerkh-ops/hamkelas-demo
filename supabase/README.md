# Hamkelas backend setup

This folder prepares a real authentication and class roster backend using Supabase Auth, Postgres RLS, and Edge Functions. GitHub Pages serves the frontend only; Supabase hosts the auth/database/functions. Pick a Supabase project region close to the intended users. Edge Functions run globally, while database reads are served from the project's selected region.

## Secrets and first admin

1. Create a Supabase project and keep its database and secret keys private.
2. Apply `migrations/001_class_admin.sql` in the SQL Editor.
3. Supabase provides project URL and API keys to Edge Functions. Do not copy reserved `SUPABASE_*` values into the repository. Add only a long random `BOOTSTRAP_TOKEN` in Function Secrets. The service-role/secret key stays server-side and must never be placed in GitHub or browser code.
4. Generate a long one-time `BOOTSTRAP_TOKEN` locally and save it only in Supabase Function Secrets.
5. Deploy `bootstrap-admin` and `create-member` with the Supabase CLI. The bootstrap function accepts the chosen admin code and password once; remove `BOOTSTRAP_TOKEN` from Function Secrets immediately afterwards.
6. Set the project URL and publishable/anon key in `supabase-config.js`. This public key is safe only because database RLS is enabled.
7. Open `admin.html`, create the first admin using the one-time token, then sign in with the admin code and password.

## What the backend protects

- Only an authenticated profile with role `admin` can create classes or member accounts.
- Login codes are stored separately and are visible only to admins.
- Member passwords are created randomly by the server and stored by Supabase Auth; the admin sees each initial password once to pass it privately to that member.
- Members can see their class roster but cannot create classes, accounts, or read login codes.
- Names are limited to display names. Do not store school, address, phone, age, or other sensitive personal details.

Until a Supabase project is configured, the existing `index.html` remains a local browser demo. It does not share classes or accounts across devices. The live lesson's audio/video controls are still visual placeholders; real calls need an additional WebRTC media/signalling service.
