"""Routes for the single-swap check (kept apart from main.py and attack_routes.py).

POST /api/single-swap                 start a job (polled with the existing GET /api/jobs/{id})
GET  /api/single-swap/{id}/download   matched single-swap variants and defense scores, as CSV
"""
from __future__ import annotations

import csv
import io

from fastapi import APIRouter, BackgroundTasks, File, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse

import attack_evolution as ae
import ccea_core
import jobs
import single_swap

router = APIRouter()


def _run(job_id: str, rows: list[dict]) -> None:
    job = jobs.get(job_id)
    if job is None:
        return
    try:
        ev = ae.Evolver(rows)
        hashes = list(dict.fromkeys(r["Hash"] for r in rows))
        out = []
        for h in hashes:
            label = next((r.get("label") for r in rows if r["Hash"] == h and r.get("label")), h)
            job.current_pair = f"sample {h}"
            res = single_swap.check_sample(ev, h)
            res["label"] = label
            out.append(res)
            job.tick(f"sample {h} done")
        job.finish({"samples": out})
    except ccea_core.ValidationError as exc:
        job.fail(str(exc))
    except Exception as exc:  # noqa: BLE001
        job.fail(f"{type(exc).__name__}: {exc}")


@router.post("/api/single-swap")
async def start_single_swap(background: BackgroundTasks, file: UploadFile = File(...)):
    from main import _parse_upload  # reuse the defense side's parser, unchanged

    data = await file.read()
    try:
        rows = ccea_core.validate_and_normalise(_parse_upload(file.filename, data))
    except ccea_core.ValidationError as exc:
        return JSONResponse(status_code=422, content={"error": str(exc)})
    except Exception as exc:  # noqa: BLE001
        return JSONResponse(status_code=400, content={"error": f"{type(exc).__name__}: {exc}"})
    job = jobs.create(total=len({r["Hash"] for r in rows}))
    background.add_task(_run, job.id, rows)
    return JSONResponse(status_code=202, content={"job_id": job.id, "total": job.total})


@router.get("/api/single-swap/{job_id}/download")
def single_swap_download(job_id: str):
    job = jobs.get(job_id)
    if job is None:
        return JSONResponse(status_code=404, content={"error": "job not found"})
    if job.status != "done" or not isinstance(job.result, dict) or "samples" not in job.result:
        return JSONResponse(status_code=409, content={"error": f"job is {job.status}, nothing to download"})
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Hash", "Removed", "Added", "ATTCK_ID", "Matched_IDs", "Matched_Families", "F_original", "F_after"])
    for s in job.result["samples"]:
        for m in s["matches"]:
            w.writerow([
                s["hash"],
                m["removed"],
                m["added"],
                m["attck_id"],
                ";".join(str(x) for x in m["matched_ids"]),
                ";".join(m["matched_families"]),
                s["F_original"],
                "" if m["F_after"] is None else m["F_after"],
            ])
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=single_swap_results.csv"},
    )
