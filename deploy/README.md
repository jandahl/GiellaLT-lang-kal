# lang-kal analysis service (self-hosted, hardened)

A small HTTP service that runs the GiellaLT Kalaallisut finite-state tools and
returns their analysis output as JSON. Designed for **option C**: run the GPL
tools as an isolated process on your own VPS and ingest only their *output*,
keeping your non-GPL project at arm's length from the GPLv3 code.

```
client ──HTTPS + X-API-Key──▶ caddy (TLS, key gate, logs) ──HTTP──▶ api (FastAPI) ──stdio──▶ hfst / vislcg3
                                      │
                                  access.log ──▶ fail2ban (host) ──▶ ban IP (DOCKER-USER)
```

## Why this design is license-safe

- The Python wrapper **never imports, links, or bundles** any GPL code. Its only
  contact with the GPL tools is `stdin`/`stdout` of a separate process — "mere
  aggregation", not a derivative work.
- It returns **program output on your input** (lemmas, tags, readings), which is
  generally not covered by the GPL — same principle as GCC's output.
- ⚠️ It does **not** ship the compiled FSTs or the lexicon to clients. Do not
  add an endpoint that dumps the `.hfstol`/`.zhfst` files or the full lexicon —
  those *are* GPL-covered artifacts. If you ever need to redistribute them,
  comply with the GPL or get a separate license from UiT Divvun/Giellatekno
  (the README in the repo root explicitly invites alternative licensing).

This boundary is a sound engineering posture, not legal advice. If the output
feeds a commercial product, have counsel confirm it for your jurisdiction.

## Quick start (on the Hetzner VPS)

```sh
# 1. Get the code (this repo) onto the box
git clone <your-fork-or-this-repo> lang-kal && cd lang-kal

# 2. Configure the proxy + secret
cp deploy/.env.example deploy/.env
$EDITOR deploy/.env          # set DOMAIN + TLS_EMAIL; point DNS A/AAAA at the VPS
#   generate a key:           openssl rand -hex 32   -> put it in API_KEY

# 3. Build + run (the first build is heavy: it compiles the FSTs)
docker compose -f deploy/compose.yaml up -d --build

# 4. Verify
curl -s https://$DOMAIN/health                                   # open, no key
curl -s https://$DOMAIN/info -H "X-API-Key: $API_KEY" | jq       # 401 without the key
```

Local smoke test without TLS (skip Caddy) — builds the api, runs it on
loopback, and asserts the auth contract (`401` without a key, `200` with it)
plus a real `/analyse` round-trip:

```sh
deploy/smoke-test.sh        # exit 0 = all assertions passed
```

## API

| Method | Path           | Purpose |
|--------|----------------|---------|
| GET    | `/health`      | Liveness probe. |
| GET    | `/info`        | Available analysers, limits, license notice. |
| POST   | `/analyse`     | Word-level FST lookup. Fast, always available. |
| POST   | `/disambiguate`| Full tokenise→CG3 pipeline (text output). Best-effort. |

All endpoints except `/health` require the `X-API-Key` header.

```sh
curl -s https://$DOMAIN/analyse \
  -H "X-API-Key: $API_KEY" \
  -H 'content-type: application/json' \
  -d '{"text":"Nuummi inuit"}' | jq
```

```jsonc
{
  "analyser": "analyser-gt-desc.hfstol",
  "tokens": [
    { "form": "Nuummi", "readings": [
        { "lemma": "Nuuk", "tags": ["N","Prop","Loc","Sg"], "weight": 0.0,
          "raw": "Nuuk+N+Prop+Loc+Sg" } ] }
  ]
}
```

Unanalysable forms come back with an empty `readings` list (the `+?` markers
from the FST are filtered out).

## What's hardened, and how

**Container / host boundary**
- Multi-stage build: the compiler toolchain and the build deps never reach the
  runtime image.
- Runs as a non-root user (`uid 10001`); `no-new-privileges`.
- `cap_drop: ALL` on the api — the FST tools need zero Linux capabilities.
- `read_only` root filesystem; the only writable mount is a `noexec,nosuid`
  64 MB tmpfs at `/tmp`.
- No published ports on `api`; only Caddy is exposed. Caddy keeps just
  `NET_BIND_SERVICE`.

**Resource / DoS containment**
- Per-container `mem_limit`, `cpus`, `pids_limit`, file-descriptor `ulimits`,
  and swap disabled.
- App-level guards: max input chars, max token count, per-process timeout
  (killed on overrun), and a concurrency semaphore so a request burst can't
  spawn unbounded FST processes.
- Caddy caps request bodies (64 KB) and adds HSTS / nosniff / frame-deny
  headers; the app sends no `Server` header.

**Access control**
- Shared `X-API-Key` required on every endpoint except `/health`, enforced at
  both the Caddy edge and the app (constant-time compare, fails closed).
- fail2ban bans IPs that repeatedly fail the key check (see below).

**Process safety**
- Tools are spawned with an explicit argv — **never** via a shell — so input
  cannot inject commands.
- The `analyser` field is validated against a strict pattern and confined to
  `FST_DIR` (no path traversal).
- Request payloads are never logged.

## Authentication & abuse protection

**Shared key.** Every endpoint except `/health` requires the `X-API-Key` header
to equal `API_KEY` from `deploy/.env`. It is enforced in **two** places:

1. **Caddy (edge):** unauthenticated requests are answered `401` and never reach
   the app — this is the "drop all without the key" gate.
2. **The app (backstop):** a constant-time check that also fails closed if no
   key is configured, in case the api is ever reached directly.

Rotate the key by editing `deploy/.env` and `docker compose -f deploy/compose.yaml up -d`.
This is a single shared secret (fine for now). For per-client revocation later,
move to a list of keys or a real auth proxy (e.g. OAuth2 / mTLS).

**fail2ban.** Caddy writes a JSON access log to `deploy/logs/access.log` (mounted
from the host). Repeated `401`s — i.e. key-guessing — get the source IP banned.

```sh
# On the VPS, as root:
cp deploy/fail2ban/filter.d/caddy-apikey.conf /etc/fail2ban/filter.d/
cp deploy/fail2ban/jail.d/caddy-apikey.local  /etc/fail2ban/jail.d/
# Edit logpath in the jail to the absolute path of deploy/logs/access.log
$EDITOR /etc/fail2ban/jail.d/caddy-apikey.local
systemctl restart fail2ban
fail2ban-client status caddy-apikey       # confirm the jail is active
```

Defaults: ban after **5** failures within **10 min** for **1 hour**.

> ⚠️ **Docker + fail2ban gotcha:** traffic to published container ports is
> filtered in the `DOCKER-USER` chain, not `INPUT`. The jail sets
> `chain = DOCKER-USER` so bans actually block the client. On nftables-only
> hosts, swap in an nftables banaction. Verify a test ban really drops traffic.

## Operations

- **Updates:** `git pull && docker compose -f deploy/compose.yaml up -d --build`.
- **Reproducible builds:** pin the `debian:bookworm-slim` base by digest and pin
  `giella-core` / `shared-mul` to a tag/commit in `deploy/Dockerfile`.
- **Firewall:** allow only 80/443 inbound (e.g. `ufw allow 80,443/tcp`); the
  Hetzner Cloud Firewall is a good second layer.
- **Logs:** capped JSON logs (10 MB × 3). `docker compose logs -f api`.
- **Backups:** nothing stateful except Caddy's `caddy_data` volume (your certs).

## Tuning the build

`deploy/Dockerfile` configures `--enable-analysers --enable-generators
--enable-tokenisers` (enough for analysis + the disambiguation pipeline) and
disables spellers/grammar-checkers to avoid the Divvun packaging toolchain. If
you only need word-level `/analyse`, you can drop `--enable-tokenisers` and the
`kal-analyse` install for a smaller, faster image. The build hard-fails if the
core analyser is missing, so a broken build never ships an empty service.
