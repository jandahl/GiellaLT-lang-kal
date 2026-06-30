# lang-kal analysis service (self-hosted, hardened)

A small HTTP service that runs the GiellaLT Kalaallisut finite-state tools and
returns their analysis output as JSON. Designed for **option C**: run the GPL
tools as an isolated process on your own VPS and ingest only their *output*,
keeping your non-GPL project at arm's length from the GPLv3 code.

```
client ──HTTPS──▶ caddy (TLS, rate limit) ──HTTP──▶ api (FastAPI) ──stdio──▶ hfst / vislcg3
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

# 2. Configure the proxy
cp deploy/.env.example deploy/.env
$EDITOR deploy/.env          # set DOMAIN + TLS_EMAIL, point DNS A/AAAA at the VPS

# 3. Build + run (the first build is heavy: it compiles the FSTs)
docker compose -f deploy/compose.yaml up -d --build

# 4. Verify
curl -s https://$DOMAIN/health
curl -s https://$DOMAIN/info | jq
```

Local smoke test without TLS (skip Caddy):

```sh
docker compose -f deploy/compose.yaml build api
docker run --rm -p 127.0.0.1:8000:8000 lang-kal-api:local &
curl -s localhost:8000/info | jq
```

## API

| Method | Path           | Purpose |
|--------|----------------|---------|
| GET    | `/health`      | Liveness probe. |
| GET    | `/info`        | Available analysers, limits, license notice. |
| POST   | `/analyse`     | Word-level FST lookup. Fast, always available. |
| POST   | `/disambiguate`| Full tokenise→CG3 pipeline (text output). Best-effort. |

```sh
curl -s https://$DOMAIN/analyse \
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

**Process safety**
- Tools are spawned with an explicit argv — **never** via a shell — so input
  cannot inject commands.
- The `analyser` field is validated against a strict pattern and confined to
  `FST_DIR` (no path traversal).
- Request payloads are never logged.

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
