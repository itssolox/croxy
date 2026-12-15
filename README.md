# 🛰 Advanced Proxy Checker Telegram Bot

Paste proxies in **any** format — messy text, JSON, `.txt`/`.json` files, with or
without auth or scheme — and the bot extracts, validates, classifies and ranks
them, then forwards the live ones to your group and to the admin.

## Features

- **Messy-input parser** — handles `ip:port`, `ip:port:user:pass`,
  `user:pass@ip:port`, `scheme://…` (http/https/socks4/socks5), JSON objects &
  arrays, and proxies buried in arbitrary text or uploaded files.
- **Advanced async checker** — fully concurrent, **no cooldown, no limits**.
  - Detects the *real* protocol (HTTP / SOCKS4 / SOCKS5) with a **staggered
    protocol race**; the first working attempt wins and the rest are cancelled.
  - **TCP fast-probe**: unreachable hosts are pruned in one short timeout
    instead of burning every protocol timeout.
  - Measures **ping (latency)** per proxy.
  - Classifies **residential vs datacenter** (via ISP hosting flag).
  - Detects **rotating** proxies (exit IP sampled twice, in parallel).
  - Reads country / city / ISP for each live proxy.
  - **Automatic dead-proxy recheck** — every proxy that failed the first pass is
    checked again with a more generous timeout (and a spare judge endpoint)
    before results are shown, so transient hiccups are not reported as dead.
- **Live dashboard UI** — a single message streams progress bar, %, live/dead
  counts, success rate, speed, ETA, protocol/type/country breakdowns, fastest
  proxy so far, and a feed of fresh winners. It has a **⏹ Stop button** and
  keeps partial results if you stop early.
- **Grouped, ranked results** — separate sections for SOCKS5, SOCKS4, HTTP,
  residential, datacenter, and rotating; **fastest ping first**; paginated
  category views (Prev/Next), a fastest-overall view, and full `.txt` export.
- **Restart-safe result menus** — recent inline-button sessions are kept in
  Render Postgres for 30 minutes, so a web-service restart does not break them.
- **Auto-forwarding** — live proxies pushed to your group and admin DM.
- **Complete check logs** — the logs group receives named residential,
  datacenter, HTTP, SOCKS4, SOCKS5, and rotating files plus
  `all_working_proxies.txt` and `all_checked_proxies.txt` in one Telegram
  document album. Proxy credentials are retained in these files.
- **Lifetime proxy database** — every parsed proxy, including failed checks, is
  stored in local SQLite with its username, password, original proxy text, and
  latest check status. Records are rechecked daily at 9:00 PM Delhi time.
- **Admin lifetime export** — the admin can send `/lifetime` to download the
  current saved lifetime list as `lifetime_working_proxies_<count>.txt`.
- **Advanced admin panel** (`/admin`) — inline-keyboard control: stats, user
  leaderboard, toggle forwarding (group / admin / residential-only), broadcast
  to all users, ban/unban, and live health.
- **Render 24/7 keep-alive** — built-in health web server + internal
  self-pinger so the free instance never idles out.

## Commands

| Command | Who | What |
| --- | --- | --- |
| `/start`, `/help` | everyone | intro + usage |
| *(paste / upload)* | everyone | check proxies |
| `/admin`, `/panel` | admin | open the control panel |
| `/ban <id>` / `/unban <id>` | admin | manage users |
| `/cancel` | admin | abort a broadcast |

## Configuration

All config is via environment variables (see `.env.example`):

| Var | Required | Default | Notes |
| --- | --- | --- | --- |
| `BOT_TOKEN` | ✅ | — | from @BotFather |
| `RESULT_DATABASE_URL` | Render | — | injected by the Blueprint for result sessions |
| `GROUP_ID` | ✅ | `-1004358364327` | forward target group |
| `ADMIN_ID` | ✅ | `5010778910` | admin user id |
| `LIFETIME_DB_PATH` | | `lifetime_proxies.sqlite3` | local SQLite proxy database |
| `DAILY_LOG_HOUR` | | `21` | daily recheck hour (24-hour clock) |
| `DAILY_LOG_MINUTE` | | `0` | daily recheck minute |
| `DAILY_LOG_TIMEZONE` | | `Asia/Kolkata` | IANA timezone for the daily run |
| `RENDER_EXTERNAL_URL` | ⚠️ | — | your public Render URL; enables self-ping |
| `PORT` | auto | `10000` | health server port (Render sets it) |
| `KEEPALIVE_INTERVAL` | | `480` | seconds between self-pings |
| `MAX_CONCURRENCY` | | `500` | max simultaneous checks |
| `BATCH_CONCURRENCY` | | `250` | max slots one user batch can use |
| `CHECK_TIMEOUT` | | `12` | total budget for each protocol attempt (s) |
| `CONNECT_TIMEOUT` | | `5` | connection/handshake timeout (s) |
| `READ_TIMEOUT` | | `7` | stalled response-read timeout (s) |
| `ROTATION_TIMEOUT` | | `3` | second IP-echo request timeout (s) |
| `TOP_N` | | `10` | top proxies shown per category |
| `TCP_PROBE_ENABLED` | | `true` | prune unreachable hosts with a cheap TCP probe |
| `PROBE_TIMEOUT` | | `3.0` | TCP reachability timeout (s) |
| `PROTOCOL_STAGGER` | | `2.0` | race delay before trying the next protocol (s) |
| `PROGRESS_INTERVAL` | | `2.0` | live dashboard refresh interval (s) |
| `RECHECK_ATTEMPTS` | | `1` | extra passes over failed proxies before results (0 disables) |
| `RECHECK_TIMEOUT` | | `15` | total budget for each recheck attempt (s) |
| `RECHECK_CONNECT_TIMEOUT` | | `8` | recheck connection/handshake timeout (s) |
| `RECHECK_READ_TIMEOUT` | | `10` | recheck response-read timeout (s) |
| `RECHECK_PROBE_TIMEOUT` | | `5.0` | recheck TCP reachability timeout (s) |

The defaults are tuned for large batches on Render: up to 500 proxy checks can
run together, but one batch can use at most 250 slots so other users can start
immediately. A full 20,000-proxy upload parses in well under a second, dead
hosts are pruned by the TCP probe, and the remaining protocols race instead of
waiting on each other. After the first pass, proxies still marked dead are
rechecked once with longer `RECHECK_*` budgets while the dashboard shows the
♻️ recheck phase — final results are only posted when that recheck finishes.
If your proxy list is known to contain unusually slow but valid servers,
increase `CHECK_TIMEOUT` / `RECHECK_TIMEOUT` and `READ_TIMEOUT` rather than
lowering `MAX_CONCURRENCY`, and raise `RECHECK_ATTEMPTS` for a second recheck
pass.

## Run locally

```bash
cd telegram-proxy-bot
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # fill in BOT_TOKEN
python main.py
```

## Deploy on Render (24/7)

1. Push this folder to a GitHub repo.
2. In Render, **New → Blueprint** and point it at the repo (it reads
   `render.yaml`), **or** create a **Web Service** manually with:
   - Build: `pip install -r requirements.txt`
   - Start: `python main.py`
   - Health check path: `/health`
3. Set the `BOT_TOKEN` env var (mark as secret). The Blueprint creates the
   session database and injects `RESULT_DATABASE_URL`; `GROUP_ID` / `ADMIN_ID` are
   pre-filled in `render.yaml` — adjust if needed.
4. Deploy. The bot messages the admin when it comes online.

> `LIFETIME_DB_PATH` is local SQLite storage. Render's free filesystem is
> ephemeral, so retaining lifetime hits across redeploys requires a persistent
> disk and setting this path to that mounted location.

### ⚠️ Staying awake on the free tier (important)

Render's free web services sleep after ~15 minutes without inbound HTTP traffic.
This bot fights that on two fronts:

1. **Internal self-ping** — every `KEEPALIVE_INTERVAL` seconds (default 8 min)
   the bot hits its own `RENDER_EXTERNAL_URL/health`, which counts as inbound
   traffic and resets the idle timer. Render injects `RENDER_EXTERNAL_URL`
   automatically for web services.

2. **External monitor (recommended, most reliable)** — an internal self-ping
   can miss if the instance is *already* asleep when the timer fires. For true
   24/7 uptime, add a free external monitor that hits your health endpoint:
   - [UptimeRobot](https://uptimerobot.com) → HTTP(s) monitor →
     `https://<your-app>.onrender.com/health` → interval **5 minutes**.
   - or [cron-job.org](https://cron-job.org) with the same URL every 5 min.

   The health server exists precisely so an external pinger has a cheap,
   fast endpoint to hit.

> Note: the free tier still has a monthly runtime cap. For guaranteed
> always-on with zero cold starts, Render's paid Starter plan removes sleeping
> entirely — but the setup above keeps the free tier effectively 24/7.

## Security note

Your bot token controls the entire bot. It was shared in plain chat during
setup — **revoke and regenerate it in @BotFather**, then set the new token as
the `BOT_TOKEN` secret in Render.

## Project layout

```
telegram-proxy-bot/
├── main.py         # entry point, handler wiring
├── config.py       # env config
├── parser.py       # messy-input proxy extraction
├── checker.py      # async checking, classification, ranking
├── delivery.py     # grouped Telegram document albums
├── lifetime_store.py # SQLite lifetime working proxies
├── daily_scheduler.py # 9 PM lifetime recheck task
├── formatting.py   # Telegram message builders
├── handlers.py     # commands + proxy-check flow
├── admin.py        # inline-keyboard admin panel
├── storage.py      # JSON persistence (users, settings, stats)
├── keepalive.py    # health web server + Render self-ping
├── render.yaml     # Render blueprint
└── requirements.txt
```

Large uploads use a fixed worker pool (default 250 per batch, 500 globally),
so 20,000+ proxies do not create one task per proxy. Multiple uploads share
that global socket budget. Parsing runs off the event loop with an O(n log n)
overlap scan, so huge lists never stall the bot. Telegram files up to 20 MB
are accepted; larger files receive an explicit split-file message. The live
dashboard refreshes about every two seconds with a progress bar, live/failed
counts, success rate, speed, ETA, protocol/type/country breakdowns, the fastest
proxy so far, and recent live winners. Pressing ⏹ Stop cancels in-flight
checks and keeps partial results. Telegram progress requests run separately
from checking and respect flood retry delays. Final category menus (with
pagination), the fastest-overall view, and text exports remain available.
"# croxy" 
