# RozPage — Deployment Guide (read this first, Hira)

This package puts the real RozPage on the internet, so a customer can open your
link, create an account, enter the license key you sold them, and log in from
any phone or laptop. You do the account steps yourself on your laptop. Nobody
needs your passwords — never send a password, token, or secret to anyone in chat.

## The honest truth about Cloudflare (important, saves you hours)

A static-files zip on Cloudflare Workers/Pages is only pictures and text. It
**cannot** do login, license keys, a database, or automatic posting, because
nothing is running behind it. That is why every random `workers.dev` link only
showed the sales page. It was not your mistake — that route can never log a
customer in.

Cloudflare is still useful, free, for two things: the sales page, and later
for your domain's DNS. The real app needs one small always-on server, because
the posting worker must wake up every 5 minutes, download videos, and upload
them to Facebook even when your laptop is closed. Cloudflare Workers + D1 was
checked and not chosen for this package: large video uploads and a long-running
worker do not fit its free limits, and this code has not been proven there. I
will not hand you an unproven route and call it ready.

## What is in this package

- `rozpage-app/server.js` — the whole backend in one file, no packages to
  install: website, API, accounts, license keys, Admin, Pages, sources,
  queues, and the 24/7 worker (checks every 5 minutes, keeps about 25 days
  scheduled on Facebook, Safe Mode pause on restriction errors).
- `rozpage-app/public/index.html` — sales page with your clickable WhatsApp
  plans, create account, log in, key activation, the customer app, and Admin.
- `rozpage-app/config.json` — **your real settings**, exported when you
  downloaded this package: brand, WhatsApp, support email, your prices
  (Starter/Pro/Agency as saved in Admin), Terms, and Privacy. The server loads
  it only on first start. It contains no passwords, no Facebook tokens, and no
  license keys.
- `rozpage-app/Dockerfile` — lets Railway/Render/a VPS run it without setup.
- `rozpage-app/install.sh` + `Caddyfile.example` + `backup.sh` — the VPS route.
- `rozpage-app/.env.example` — every secret the server needs (only one is
  required: `TOKEN_SECRET`).
- The database creates itself on first start (`data/rozpage.db`, SQLite).
  Migrations run automatically and never delete data.

### What this standalone version does and does not do

Does: sales page → WhatsApp, customer signup/login on several devices with
plan device limits, one-key-one-customer activation, expired/blocked locking,
owner Admin (customers, keys, extend, reset codes, prices), Page cards with a
real Facebook token test, encrypted Page tokens, sources with 1–4 videos a day
at the customer's own times, bulk paste of TikTok video links with duplicate
protection, auto title + hashtags from each video's own caption, editable
captions, 25-day scheduling on Facebook or daily posting, Safe Mode, honest
Failed status with Facebook's exact reason, activity log.

Not yet: automatic profile scanning of TikTok/YouTube/Instagram (in Muse that
uses Muse's agent, which does not exist on your server), YouTube/Instagram
video downloading, analytics/Best Pages, bulk 300-Page import wizards, and QR
poster tools. Those stay in your Muse copy for now. Customers paste TikTok
video links (one per line) or direct .mp4 links. Do not promise customers the
"not yet" list until those modules are built and tested on the server.

Also not transferred automatically: your Muse owner password, existing Pages
and tokens, and keys already generated in Muse. On the new server you create
the Owner account once (first screen), and Admin → License Keys has
"Re-create a key you already sold" so an existing customer keeps the same key.

## Route A — Easiest on a laptop: Railway (recommended first)

Cost: Railway's Hobby plan is about **US$5/month** including usage; check the
current price before paying, prices change. Free/trial servers that sleep are
not good enough — a sleeping server misses posting times. You get a free
`*.up.railway.app` link with HTTPS, so no domain is needed to start.

Only you can do these accounts: GitHub and Railway. Keep both passwords private.

1. Unzip this package on your laptop. Open the `rozpage-app` folder and check
   you can see `server.js`, `Dockerfile`, `config.json`, and `public`.
2. Create a free account at github.com. Click **New repository**, name it
   `rozpage`, choose **Private**, and create it. Private matters — your code
   and settings should not be public.
3. On the empty repository page, click **uploading an existing file**. Drag in
   everything *inside* `rozpage-app` (including the `public` folder), then
   click **Commit changes**. Do not upload any `.env` file with real secrets.
4. Create an account at railway.com (sign in with GitHub is easiest), then
   **New Project → Deploy from GitHub repo → rozpage**. Railway sees the
   Dockerfile and builds by itself. The first deploy may fail or wait — that is
   normal until step 5, because the server refuses to store Facebook tokens
   without its encryption secret.
5. Open your service → **Variables** → add these two:
   - `TOKEN_SECRET` = a long random secret only you know, 40+ characters
     (mash the keyboard, or use a password generator; save it in your password
     manager — if you lose it, saved Facebook tokens cannot be read again).
   - `DATA_DIR` = `/data`
6. Add storage so the database survives restarts: right-click the project
   canvas (or **+ New**) → **Volume**, attach it to the rozpage service, mount
   path `/data`. **Do not skip this.** Without a volume, every redeploy wipes
   customers and keys.
7. Service → **Settings → Networking → Generate Domain**. Railway gives your
   public HTTPS link. Deploy/restart if it asks.
8. Open the link. The first screen asks you to create the **Owner (Admin)**
   account — do it immediately, before sharing the link with anyone, because
   that screen appears only once and whoever reaches it first becomes owner.
9. Test like a customer before taking money (checklist below), then put the new
   link in Muse RozPage → Admin → Brand & Settings, and in your WhatsApp
   messages. Your Cloudflare sales page can stay, or you can share only the new
   link — the new link already has the same plans plus real login.

## Route B — Your own small VPS (cheapest at scale, more technical)

Cost: about **US$5–7/month** for a 2 GB Ubuntu VPS (Hetzner, DigitalOcean,
Vultr — check current prices), plus a domain about US$10–15/year if you want
your own name. Only you create the VPS, domain, and Cloudflare accounts.

1. Rent an Ubuntu 24.04 VPS, 2 GB RAM or more, and note its IP address.
2. Point your domain's `A` record to that IP (Cloudflare DNS is free; set the
   record to "DNS only" while Caddy gets the certificate).
3. From your laptop terminal, copy the app up and run the installer:
   `scp -r rozpage-app root@YOUR_IP:/opt/rozpage` then
   `ssh root@YOUR_IP "cd /opt/rozpage && bash install.sh yourdomain.com"`
4. `install.sh` installs Bun and Caddy, generates `TOKEN_SECRET` on the server
   itself (it never prints it), creates a systemd service that restarts the
   app automatically, turns on HTTPS, and schedules a daily database backup.
5. Open `https://yourdomain.com`, create the Owner account immediately, and
   run the checklist below.

## Test checklist — do all of this before your first sale

1. Owner: log in, open Admin → License Keys, generate a Trial key.
2. In a private/incognito browser window (or another phone), open your link,
   tap a plan — your WhatsApp should open with that plan written.
3. Create a test customer account, enter the Trial key. It should open the app.
   Try the same key on a second test account — it must refuse.
4. Add one real Page with a **long-lasting** Page token. "Connected to …" must
   show your Page's real name. A normal Graph API Explorer token lasts 1–2
   hours and scheduling will stop when it expires.
5. Add a source, 1 video a day, paste 2–3 of your own TikTok video links, tap
   "Schedule / post next batch now", then check Meta Business Suite →
   Scheduled. Only believe "scheduled" when Facebook shows it there.
6. Restart the server once (Railway: Redeploy) and log in again. Customers,
   keys, and queues must still be there — this proves the volume works.

## Facebook rules you cannot skip

- Customers may only post their own videos, or videos they have permission
  for. The app makes them tick that box, but the responsibility is real:
  reused content can restrict a Page.
- If customers use tokens from *your* Meta developer app, Meta App Review
  (pages_manage_posts, pages_read_engagement) is required before other people's
  Pages work. If each customer brings a token from their own Meta app, say so
  clearly in your sales message. Publish your Privacy page (the app serves it)
  and give Meta that link.
- No app can guarantee Facebook will never restrict a Page. Safe Mode spacing
  and auto-pause help; they are not a guarantee.

## What is still unproven

This package was tested locally end to end for accounts, keys, isolation,
queues, scheduling maths, and honest failure with a dummy token — Facebook's
real error came back and nothing was marked scheduled. It has **not** yet made
a real Facebook post from a deployed server, because that needs your real
long-lasting Page token on your server, and it has not run at 300-Page scale.
The checklist above is how you prove the first real post. Start with one Page
and one trial customer, not a big launch.

## Backups and safety

- Railway: turn on volume backups if your plan offers them, and download a copy
  of `/data/rozpage.db` regularly. VPS: `backup.sh` runs daily into
  `/opt/rozpage/backups` (14 days kept) — copy those off the server sometimes.
- `TOKEN_SECRET` encrypts every Facebook token. Back it up in your password
  manager, separately from the database backup.
- Admin shows counts only. You will never see a customer's password or full
  Facebook token, and neither will anyone who steals the database file alone.
