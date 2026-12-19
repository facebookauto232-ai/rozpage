# RozPage (standalone server)

Read `../1-START-HERE-DEPLOYMENT-GUIDE.md` first.

Local test (needs Bun): `TOKEN_SECRET=some-long-local-secret-32-chars-plus bun server.js`
then open http://localhost:8080 — the first screen creates the Owner account.

No npm packages, no build step. `server.js` serves `public/`, the `/api/*`
backend, and the 5-minute posting worker. The SQLite database and its
migrations are created automatically in `DATA_DIR`.
