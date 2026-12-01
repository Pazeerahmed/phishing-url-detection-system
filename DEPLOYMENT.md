# Deploy PhishGuard to Vercel

1. Create a Neon PostgreSQL project at https://neon.tech/.
2. In the Neon SQL Editor, run all statements in database/postgres.sql against your chosen database.
3. Copy the pooled connection string (including sslmode=require).
4. Import this GitHub repository at https://vercel.com/new. Select Flask or automatic framework detection; leave build/output settings at defaults.
5. Add DATABASE_URL (the Neon connection string) and SECRET_KEY (generate with python -c "import secrets; print(secrets.token_hex(32))") in Vercel environment variables before deploying. Never commit either value.
6. Deploy and verify homepage, CSS, registration, login, scanning, history and logout. Check Vercel runtime logs if errors occur.

Cloud mode requires both variables and never falls back to SQLite. Local mode without DATABASE_URL creates SQLite automatically. Existing local records are not migrated. Use a separate database for preview deployments. Public deployment still needs abuse/rate limiting and further security testing. No trained model is bundled; baseline detection works without ML dependencies.

Local ML training: pip install -r requirements-ml.txt
