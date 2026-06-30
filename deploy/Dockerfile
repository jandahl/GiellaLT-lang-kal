# syntax=docker/dockerfile:1.7
###############################################################################
# GiellaLT lang-kal analysis service
#
# Stage 1 (builder): compiles the GPLv3 GiellaLT finite-state artifacts.
# Stage 2 (runtime): a minimal, non-root image that runs the GPL tools as a
#                    separate process and exposes ONLY their text output over
#                    HTTP. The Python wrapper never links against any GPL code
#                    (arm's-length / "mere aggregation"), which keeps the
#                    license boundary clean for a non-GPL consumer.
#
# Pin the base image by digest in production. The tag below is a starting point.
###############################################################################

############################
# Stage 1 — builder
############################
FROM debian:bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PERL_UNICODE=SDA

# Toolchain + GiellaLT runtime deps (HFST / CG3 / foma) from the Apertium
# nightly repository. apt is the only network step; everything else is local.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg git \
        build-essential autoconf automake libtool pkg-config gawk \
        python3 xsltproc perl; \
    curl -fsSL https://apertium.projectjj.com/apt/install-nightly.sh | bash; \
    apt-get update; \
    apt-get install -y --no-install-recommends hfst cg3 foma; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build

# GiellaLT build dependencies. autogen.sh expects these as siblings of the
# language repo (../giella-core and ../shared-mul). Pin to a commit/tag in
# production for reproducible builds.
RUN set -eux; \
    git clone --depth 1 https://github.com/giellalt/giella-core.git /build/giella-core; \
    git clone --depth 1 https://github.com/giellalt/shared-mul.git  /build/shared-mul

# Copy the language repo last so source edits don't bust the dep-clone cache.
COPY . /build/lang-kal
WORKDIR /build/lang-kal

# Configure for analysis only: analysers + generators + tokenisers give us the
# full disambiguation pipeline (kal-analyse) without pulling in the Divvun
# speller/grammar-checker packaging toolchain.
RUN set -eux; \
    ./autogen.sh; \
    ./configure \
        --prefix=/opt/giella \
        --enable-analysers \
        --enable-generators \
        --enable-tokenisers \
        --disable-spellers \
        --disable-grammarchecker \
        --disable-yamltests; \
    make -j"$(nproc)"; \
    make install

# Harvest the artifacts the service actually needs into one tidy, read-only
# payload. Tolerant copies: the API degrades gracefully if an optional FST is
# absent. We also ensure an optimized .hfstol analyser exists for fast lookup.
RUN set -eux; \
    mkdir -p /srv/fst /srv/cg3; \
    find /build/lang-kal/src/fst -name 'analyser-gt-desc.hfstol' -exec cp {} /srv/fst/ \; || true; \
    find /build/lang-kal/src/fst -name 'analyser-gt-norm.hfstol'  -exec cp {} /srv/fst/ \; || true; \
    find /build/lang-kal/src/fst -name 'generator-gt-desc.hfstol' -exec cp {} /srv/fst/ \; || true; \
    find /build/lang-kal/src -name 'tokeniser-disamb-gt-desc.pmhfst' -exec cp {} /srv/fst/ \; || true; \
    cp /build/lang-kal/src/cg3/*.cg3 /srv/cg3/ 2>/dev/null || true; \
    # Fall back: build .hfstol from .hfst if the optimized analyser is missing.
    if [ ! -f /srv/fst/analyser-gt-desc.hfstol ]; then \
        hfst=$(find /build/lang-kal/src/fst -name 'analyser-gt-desc.hfst' | head -n1 || true); \
        if [ -n "$hfst" ]; then hfst-fst2fst -O -i "$hfst" -o /srv/fst/analyser-gt-desc.hfstol; fi; \
    fi; \
    ls -l /srv/fst /srv/cg3; \
    test -f /srv/fst/analyser-gt-desc.hfstol  # hard-fail the build if the core analyser is missing

############################
# Stage 2 — runtime
############################
FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PERL_UNICODE=SDA \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FST_DIR=/srv/fst \
    CG3_DIR=/srv/cg3 \
    GIELLA_PREFIX=/opt/giella

# Runtime-only packages: HFST + CG3 tools, perl (for the kal-* pipeline
# scripts), and a minimal Python stack. tini reaps zombie FST subprocesses.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg tini perl \
        python3 python3-pip; \
    curl -fsSL https://apertium.projectjj.com/apt/install-nightly.sh | bash; \
    apt-get update; \
    apt-get install -y --no-install-recommends hfst cg3; \
    apt-get purge -y --auto-remove curl gnupg; \
    rm -rf /var/lib/apt/lists/*

# Bring over the compiled GPL artifacts and the installed pipeline scripts.
COPY --from=builder /srv/fst /srv/fst
COPY --from=builder /srv/cg3 /srv/cg3
COPY --from=builder /opt/giella /opt/giella

# The Python API wrapper (our code — not GPL, talks to the tools via stdio).
WORKDIR /app
COPY deploy/api/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --break-system-packages -r /app/requirements.txt
COPY deploy/api/app.py /app/app.py

# Unprivileged runtime user. UID/GID fixed for predictable volume ownership.
RUN groupadd --system --gid 10001 giella \
 && useradd  --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin giella \
 && chown -R giella:giella /srv /app
USER 10001:10001

EXPOSE 8000

# Container-level healthcheck (compose also defines one).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python3 -c "import urllib.request,sys; sys.exit(0) if urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=3).status==200 else sys.exit(1)" || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python3", "-m", "uvicorn", "app:app", \
     "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "2", "--no-server-header", "--proxy-headers", \
     "--forwarded-allow-ips", "*"]
