"""
GiellaLT lang-kal analysis API.

This wrapper is intentionally thin. It accepts text, hands it to the GiellaLT
finite-state tools as a *separate subprocess*, and returns their plain-text
output as JSON. It does not import, link, or embed any GPL-licensed code — the
only contract with the GPL tools is stdin/stdout. That arm's-length boundary is
what lets a non-GPL project consume the analysis output.

Hardening posture:
  * Every request is size- and token-capped before any tool runs.
  * Tools are spawned with an explicit argv (never a shell) and a hard timeout.
  * A global semaphore caps concurrent FST processes so a burst of requests
    cannot exhaust CPU/RAM (cheap DoS protection at the app layer).
  * No request data is logged.
"""
from __future__ import annotations

import asyncio
import hmac
import os
import re
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Configuration (all overridable via environment)
# ---------------------------------------------------------------------------
FST_DIR = Path(os.environ.get("FST_DIR", "/srv/fst"))
CG3_DIR = Path(os.environ.get("CG3_DIR", "/srv/cg3"))
GIELLA_PREFIX = Path(os.environ.get("GIELLA_PREFIX", "/opt/giella"))

DEFAULT_ANALYSER = os.environ.get("DEFAULT_ANALYSER", "analyser-gt-desc.hfstol")

MAX_INPUT_CHARS = int(os.environ.get("MAX_INPUT_CHARS", "10000"))
MAX_TOKENS = int(os.environ.get("MAX_TOKENS", "2000"))
PROC_TIMEOUT = float(os.environ.get("PROC_TIMEOUT", "15"))
MAX_CONCURRENCY = int(os.environ.get("MAX_CONCURRENCY", "4"))
MAX_OUTPUT_BYTES = int(os.environ.get("MAX_OUTPUT_BYTES", "8000000"))  # 8 MB

HFST_LOOKUP = os.environ.get("HFST_LOOKUP", "hfst-optimized-lookup")
KAL_ANALYSE = os.environ.get("KAL_ANALYSE", str(GIELLA_PREFIX / "bin" / "kal-analyse"))

# Shared-secret auth. Required: the service refuses protected requests unless a
# matching X-API-Key header is present. This is the app-layer backstop; the
# Caddy edge also enforces it (and is where fail2ban watches for abuse).
API_KEY = os.environ.get("API_KEY", "")

# Only allow analyser filenames that physically exist in FST_DIR and match a
# strict pattern. This prevents path traversal via the `analyser` field.
_ANALYSER_RE = re.compile(r"^[A-Za-z0-9._-]+\.hfstol$")

# Simple, dependency-free tokeniser for the lightweight /analyse endpoint.
# Splits on whitespace and peels leading/trailing punctuation off each token.
_WORD_RE = re.compile(r"\w+(?:[''\-]\w+)*", re.UNICODE)

_semaphore = asyncio.Semaphore(MAX_CONCURRENCY)

app = FastAPI(
    title="GiellaLT lang-kal analysis API",
    version="1.0.0",
    docs_url="/docs",
    redoc_url=None,
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class AnalyseRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=MAX_INPUT_CHARS)
    analyser: str | None = Field(
        default=None,
        description="Optional .hfstol filename present in FST_DIR. "
        "Defaults to the descriptive analyser.",
    )


class Reading(BaseModel):
    lemma: str
    tags: list[str]
    weight: float | None = None
    raw: str


class Token(BaseModel):
    form: str
    readings: list[Reading]


class AnalyseResponse(BaseModel):
    analyser: str
    tokens: list[Token]


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Constant-time check of the X-API-Key header against the configured key.

    Fails closed: if no key is configured on the server, every protected
    request is rejected rather than silently left open."""
    if not API_KEY:
        raise HTTPException(status_code=503, detail="Server auth not configured.")
    if not hmac.compare_digest(x_api_key or "", API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _resolve_analyser(name: str | None) -> Path:
    name = name or DEFAULT_ANALYSER
    if not _ANALYSER_RE.match(name):
        raise HTTPException(status_code=400, detail="Invalid analyser name.")
    path = (FST_DIR / name).resolve()
    # Defence in depth: ensure the resolved path stays inside FST_DIR.
    if FST_DIR.resolve() not in path.parents or not path.is_file():
        raise HTTPException(status_code=404, detail="Analyser not found.")
    return path


def _tokenise(text: str) -> list[str]:
    tokens = _WORD_RE.findall(text)
    if len(tokens) > MAX_TOKENS:
        raise HTTPException(
            status_code=413,
            detail=f"Too many tokens (>{MAX_TOKENS}).",
        )
    return tokens


async def _run(argv: list[str], stdin_data: str) -> str:
    """Run a tool with a hard timeout and bounded output. Never uses a shell."""
    async with _semaphore:
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PERL_UNICODE": "SDA"},
            )
        except FileNotFoundError:
            raise HTTPException(status_code=501, detail="Tool not available.")

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=stdin_data.encode("utf-8")),
                timeout=PROC_TIMEOUT,
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise HTTPException(status_code=504, detail="Analysis timed out.")

        if proc.returncode != 0:
            # Do not leak input; surface only that the tool failed.
            raise HTTPException(status_code=502, detail="Analysis tool failed.")
        if len(stdout) > MAX_OUTPUT_BYTES:
            raise HTTPException(status_code=502, detail="Output too large.")
        return stdout.decode("utf-8", errors="replace")


def _parse_lookup(raw_output: str, forms: list[str]) -> list[Token]:
    """Parse hfst-optimized-lookup output (input<TAB>analysis<TAB>weight,
    cohorts separated by blank lines) back into per-token readings."""
    tokens: list[Token] = []
    current_form: str | None = None
    readings: list[Reading] = []

    def flush() -> None:
        nonlocal current_form, readings
        if current_form is not None:
            tokens.append(Token(form=current_form, readings=readings))
        current_form, readings = None, []

    for line in raw_output.splitlines():
        if not line.strip():
            flush()
            continue
        parts = line.split("\t")
        form = parts[0]
        analysis = parts[1] if len(parts) > 1 else ""
        weight = None
        if len(parts) > 2:
            try:
                weight = float(parts[2])
            except ValueError:
                weight = None
        if current_form is None:
            current_form = form
        # "+?" marks an unknown / unanalysable form.
        if analysis and not analysis.endswith("+?"):
            segments = analysis.split("+")
            lemma = segments[0]
            tags = segments[1:]
            readings.append(
                Reading(lemma=lemma, tags=tags, weight=weight, raw=analysis)
            )
    flush()
    return tokens


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@app.get("/info", dependencies=[Depends(require_api_key)])
async def info() -> dict:
    analysers = sorted(p.name for p in FST_DIR.glob("*.hfstol")) if FST_DIR.is_dir() else []
    return {
        "service": "lang-kal analysis API",
        "default_analyser": DEFAULT_ANALYSER,
        "available_analysers": analysers,
        "disambiguation_available": Path(KAL_ANALYSE).is_file(),
        "limits": {
            "max_input_chars": MAX_INPUT_CHARS,
            "max_tokens": MAX_TOKENS,
            "proc_timeout_seconds": PROC_TIMEOUT,
            "max_concurrency": MAX_CONCURRENCY,
        },
        "license_notice": (
            "Analysis output is produced by GPLv3 GiellaLT tools running as a "
            "separate process. Program output on your input is generally not a "
            "derivative work; do NOT redistribute the compiled FSTs or the "
            "lexicon themselves without complying with the GPL or obtaining a "
            "separate license from UiT Divvun/Giellatekno."
        ),
    }


@app.post("/analyse", response_model=AnalyseResponse, dependencies=[Depends(require_api_key)])
async def analyse(req: AnalyseRequest) -> AnalyseResponse:
    """Word-level morphological analysis (FST lookup). Fast and always available."""
    analyser_path = _resolve_analyser(req.analyser)
    forms = _tokenise(req.text)
    if not forms:
        return AnalyseResponse(analyser=analyser_path.name, tokens=[])
    output = await _run(
        [HFST_LOOKUP, "-q", str(analyser_path)],
        "\n".join(forms) + "\n",
    )
    return AnalyseResponse(analyser=analyser_path.name, tokens=_parse_lookup(output, forms))


class DisambiguateRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=MAX_INPUT_CHARS)


@app.post("/disambiguate", dependencies=[Depends(require_api_key)])
async def disambiguate(req: DisambiguateRequest) -> dict:
    """Full GiellaLT pipeline (tokenise -> CG3 disambiguation), if built in.

    Returns the canonical CG output as text. Best-effort: requires the
    tokeniser FST and the installed kal-analyse pipeline."""
    if not Path(KAL_ANALYSE).is_file():
        raise HTTPException(
            status_code=501,
            detail="Disambiguation pipeline not built into this image.",
        )
    # Cheap guard on token count before invoking the heavier pipeline.
    _tokenise(req.text)
    output = await _run([KAL_ANALYSE], req.text if req.text.endswith("\n") else req.text + "\n")
    return {"format": "vislcg3", "output": output}
