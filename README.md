# ORPHAN KNOWLEDGE — ZERODAYS

Responsive global knowledge/community web application. This release includes a browser frontend and a PostgreSQL-backed Express API, with a Vercel serverless entry point.

## Included working modules

- Registration and login with username/email identity and bcrypt password hashing.
- PostgreSQL-backed accounts and profile editing.
- One-active-login enforcement (the newest login invalidates the previous login on its next authenticated API request).
- Public account discovery/search across all accounts in the same database.
- Public feed and text posts (up to 50,000 characters in this build).
- Follow and unfollow relationships, with in-app follow notifications.
- Post reactions (likes) with server-calculated counts.
- Comment threads with per-post authorization and notification events.
- Notification inbox with unread counts and mark-all-read action.
- Visibility-aware feed access: public posts, your own posts, posts from accounts you follow, and mutual-follow friends posts.
- Paginated feed API (20 by default, up to 50 per request).
- Direct-message storage and conversation retrieval (polling/manual refresh; not live WebSocket delivery).
- Wikipedia search integration from the browser.
- Report submission and staff report-list API.
- Password reset token flow, with email delivery requiring SMTP configuration.
- Health endpoint at `/api/health`.
- Responsive frontend for mobile and desktop.

## Deploy to Vercel

This project is configured for Vercel using `vercel.json` and `api/index.js`.

1. Create a PostgreSQL database on a provider such as Neon. Create a database and copy its PostgreSQL connection string. Database providers may require a connection string/credential; this is not a third-party API key.
2. Push this folder to a Git repository and import it into Vercel.
3. In Vercel → Project → Settings → Environment Variables, add:
   - `DATABASE_URL` = your PostgreSQL connection string
   - `SESSION_SECRET` = a long random secret (at least 32 characters)
   - `NODE_ENV` = `production`
   - `COOKIE_SECURE` = `true`
   - `APP_ORIGIN` = your deployed HTTPS origin, e.g. `https://your-project.vercel.app`
4. In the database provider's SQL editor, run the complete contents of `schema.sql`. It is safe to rerun; on an existing installation it adds the likes, comments and notifications tables/indexes.
5. Redeploy after setting environment variables and running the schema.
6. Open `https://your-project.vercel.app/api/health`. It should return JSON with `status: "ok"` and `database: "connected"`.
7. Register two separate test accounts and search one username from the other account/device. Both devices must use the same deployed URL and same database.

## Create the owner account

After deployment, run this from a trusted local terminal with the production `DATABASE_URL` set, or use a secure one-off job:

```bash
npm install
DATABASE_URL='your-postgres-connection-string' node create-admin.js username you@example.com 'Display Name' 'a-long-password-at-least-12-chars'
```

Do not put owner credentials, database URLs, or session secrets in `index.html`, Git, or public source files. The owner account is created explicitly; there is no hidden hardcoded administrator account or fabricated follower count.

## Local development

1. Install Node.js 20+ and PostgreSQL.
2. Create a database and run `schema.sql`.
3. Set `DATABASE_URL`, `SESSION_SECRET` (32+ characters), and `COOKIE_SECURE=false` in your shell environment.
4. Run `npm install && npm start`.
5. Visit `http://localhost:3000`.

## Important limits / production work still required

- Hosting, database capacity, file storage, bandwidth and compute are never truly unlimited or guaranteed free. Provider free plans have quotas and can change.
- No upload endpoint is enabled in this release. Supporting arbitrary file types safely requires object storage, size quotas, MIME/content validation, malware scanning and signed access URLs. Do not accept arbitrary files without these controls.
- Direct messages are stored in PostgreSQL but are not end-to-end encrypted and do not use real-time WebSockets in this release.
- Voice/video calling requires WebRTC signaling and reliable STUN/TURN services; not included as a working feature.
- Feed, comment and reaction routes enforce public/owner/follower/mutual-follow visibility. This is a starter authorization model; before launch, add private-account follow approvals, blocks, profile privacy rules, and automated authorization tests for every new endpoint.
- Password recovery requires configured SMTP variables (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`). Without email delivery, recovery messages cannot reach the user.
- One-device enforcement invalidates older sessions when they next call an authenticated API route; it cannot remotely erase a browser's local data.
- Search is scoped to accounts registered in this deployment's database. Separate deployments/databases do not share users.
- The listed private/local IP addresses (127.0.0.1, 10.x.x.x, 192.168.x.x) cannot connect strangers across the public internet. Devices connect to the public HTTPS deployment, not to each other's private IP addresses.
- A billion followers, unlimited users, 195 fully translated languages, and 24/7 operation cannot be guaranteed by source code alone. These require real users, translation work, infrastructure, monitoring and operating budgets.
- The site should not be described as “no rules”: lawful operation needs privacy, security, abuse-reporting and content policies. Do not facilitate theft, account compromise, or unauthorized access. Publicly shared information can be researched and cited; private accounts and protected content require permission.

## Version 1.2.0 — advanced community layer

This upgrade adds likes, comments, notification records/inbox, follow/unfollow, feed pagination, and authorization-aware feed/comment/reaction reads. Existing installations must rerun `schema.sql` to create the new tables and indexes.

## Before opening to the public

Add CSRF protection, email verification, audit logs, database backups, retention/deletion workflows, a full moderation queue with action controls, abuse throttling, observability, private-account follow approvals, block lists, secure object storage, WebSocket delivery, independently reviewed E2EE, and WebRTC/TURN. Arrange a security review and load test. The new interaction endpoints have syntax checks but still need integration tests against a live PostgreSQL database.
