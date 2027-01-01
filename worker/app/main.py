"""Recon worker API.

POST /scan   (X-Worker-Secret required)  -> 202 accepted; the DB poller runs it
GET  /health (no secret)                 -> {"ok": true, "pending": N, "db_ok": true, "version": "..."}
GET  /queue  (X-Worker-Secret required)  -> {"pending": N, "current": <id|null>}

Scans are queued in the database (status 'queued') and drained in order by a
background dispatcher, so a backlog of thousands is fine and survives restarts.
POST /scan just validates, confirms the row is queued and wakes the dispatcher.
It only runs with RUN_POLLER=1, which the systemd unit sets: a copy started by
hand to try something must not take scans away from the real one.
"""

import hmac
import logging
import re
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from . import cve_db, cve_live, gemini
from .config import get_settings
from .scanlog import clean
from .diagnostics import bundle, snapshot
from .jobs import Poller
from .modules.registry import registry_json
from .scheduler import VERSION, Housekeeper
from .supa import Supabase
from .validation import InvalidTarget, parse_target

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per database call, with ids in the URL
log = logging.getLogger("worker")

poller: Poller | None = None
housekeeper: Housekeeper | None = None


@asynccontextmanager
async def lifespan(_: FastAPI):
    global poller, housekeeper
    s = get_settings()  # fail fast if env is missing
    s.results_dir.mkdir(parents=True, exist_ok=True)
    if s.run_poller:
        poller = Poller()
        poller.start()
    else:
        log.warning("RUN_POLLER is not set: this process answers requests but runs no scans")
    housekeeper = Housekeeper(poller)
    housekeeper.start()
    yield
    housekeeper.stop()
    if poller:
        poller.stop()


app = FastAPI(title="cyber-recon worker", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


def require_secret(x_worker_secret: str = Header(default="")) -> None:
    expected = get_settings().worker_secret.encode()
    if not hmac.compare_digest(x_worker_secret.encode(), expected):
        raise HTTPException(status_code=401, detail="unauthorized")


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    scan_id: uuid.UUID
    mode: Literal["passive", "full"]


@app.get("/health")
def health() -> dict:
    state = housekeeper.snapshot() if housekeeper else {"pending": None, "db_ok": None}
    return {"ok": True, **state, "version": VERSION, "polling": poller is not None}


@app.get("/queue", dependencies=[Depends(require_secret)])
def queue() -> dict:
    return {"pending": housekeeper.snapshot()["pending"] if housekeeper else None,
            "current": poller.current if poller else None, "running": poller.running if poller else []}


@app.get("/diagnostics", dependencies=[Depends(require_secret)])
def diagnostics() -> dict:
    return snapshot()


@app.get("/diagnostics/bundle", dependencies=[Depends(require_secret)])
def diagnostics_bundle() -> Response:
    return Response(bundle(), media_type="application/zip", headers={"Content-Disposition": "attachment; filename=recon-vm-diagnostics.zip"})


@app.get("/screenshots/{screenshot_id}", dependencies=[Depends(require_secret)])
def get_screenshot(screenshot_id: uuid.UUID) -> FileResponse:
    db = Supabase()
    try:
        rows = db.select("web_screenshots", {"id": f"eq.{screenshot_id}"}, "image_path")
    finally:
        db.close()
    if not rows:
        raise HTTPException(status_code=404, detail="screenshot not found")
    path = Path(str(rows[0].get("image_path") or "")).resolve()
    root = get_settings().results_dir.resolve()
    if root not in path.parents or path.suffix.lower() != ".png" or not path.is_file():
        raise HTTPException(status_code=404, detail="screenshot unavailable")
    return FileResponse(path, media_type="image/png", headers={"Cache-Control": "private, max-age=300"})


def _cve_id(value: str) -> str:
    value = value.upper()
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,10}", value):
        raise HTTPException(status_code=400, detail="not a CVE id")
    return value


@app.get("/cve/{cve_id}/public", dependencies=[Depends(require_secret)])
def cve_public(cve_id: str) -> dict:
    """The whole public record: fixed versions, links, attacks and forecast. Slower: it asks NVD."""
    return cve_live.record(_cve_id(cve_id))


@app.get("/cve/{cve_id}", dependencies=[Depends(require_secret)])
def cve(cve_id: str) -> dict:
    """What the CVE list on this server knows about one CVE."""
    cve_id = _cve_id(cve_id)
    if not cve_db.is_ready():
        raise HTTPException(status_code=503, detail="the CVE list is not downloaded yet")
    templates, year = Path(get_settings().nuclei_templates), cve_id.split("-")[1]
    return {"cve": cve_db.details(cve_id), "list_age_hours": cve_db.age_hours(),
            "active_test": any((templates / kind / "cves" / year / f"{cve_id}.yaml").is_file() for kind in ("http", "network", "javascript"))}


@app.get("/cve/{cve_id}/explain", dependencies=[Depends(require_secret)])
def cve_explain(cve_id: str) -> dict:
    """A plain-language explanation of one CVE (opt-in, ENABLE_GEMINI). Only public CVE
    facts are sent to Gemini -- no scan data, no target, no user identity. {"explanation":
    null} when the feature is off or it gave nothing, so the page just hides the panel."""
    cve_id = _cve_id(cve_id)
    if not gemini.available():
        return {"explanation": None}
    row = cve_db.details(cve_id) if cve_db.is_ready() else None
    facts = [f"CVE: {cve_id}"]
    if row:
        for label, key in (("Severity", "severity"), ("CVSS", "cvss"), ("CWE", "cwe")):
            if row.get(key):
                facts.append(f"{label}: {row[key]}")
        if row.get("known_exploited"):
            facts.append("Known exploited in the wild (CISA KEV): yes")
        if desc := (row.get("description") or row.get("summary")):
            facts.append(f"Description: {clean(str(desc))[:1500]}")
    system = ("You are a red-team operator explaining a CVE to a teammate on an AUTHORIZED "
              "engagement. In 110-160 words of plain prose (no headings, no preamble), cover: "
              "what the flaw is; HOW an attacker actually exploits it in the wild -- the "
              "technique, what they need first (network position, auth, a vulnerable config), "
              "and what it gives them (RCE, auth bypass, data); whether it is being exploited "
              "now; and the one fix plus one way to detect exploitation. Use only the facts "
              "given; do not invent details and do not output a working exploit or payload.")
    return {"explanation": gemini.generate(system, "\n".join(facts), temperature=0.3)}


@app.get("/modules", dependencies=[Depends(require_secret)])
def modules() -> dict:
    """The dynamic module registry: every scanning module, its category,
    dependencies, outputs, and whether its tool is installed on this VM, plus
    the built-in profiles. The frontend reads this instead of hardcoding a
    module list, so adding a module here surfaces it in the UI automatically."""
    return registry_json(get_settings())


@app.post("/scan", status_code=202, dependencies=[Depends(require_secret)])
def scan(req: ScanRequest) -> dict:
    try:
        _, normalized = parse_target(req.target)
    except InvalidTarget as e:
        raise HTTPException(status_code=400, detail=str(e))

    # The scan row (created by the Vercel route) is the source of truth:
    # target_id, mode and who to notify all come from the DB, not the request.
    db = Supabase()
    try:
        rows = db.select("scans", {"id": f"eq.{req.scan_id}"})
    finally:
        db.close()
    if not rows:
        raise HTTPException(status_code=404, detail="scan not found")
    row = rows[0]
    if row["status"] not in ("queued", "running"):
        raise HTTPException(status_code=409, detail=f"scan is {row['status']}")
    try:
        _, row_target = parse_target(row["input"])
    except InvalidTarget:
        raise HTTPException(status_code=400, detail="scan row has an invalid target")
    if row_target != normalized or row["mode"] != req.mode:
        raise HTTPException(status_code=400, detail="request does not match the scan row")

    # The scan is already queued in the DB; the dispatcher will run it in order.
    if poller:
        poller.wake()
    log.info("accepted scan %s (%s %s)", row["id"], row["mode"], normalized)
    return {"status": "accepted", "scan_id": str(req.scan_id)}
