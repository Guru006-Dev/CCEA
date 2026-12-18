"""Single-swap check tests: hand-made matching, ATT&CK table counts, and /api/single-swap route flow."""
import csv
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import attack_evolution as ae  # noqa: E402
import jobs  # noqa: E402
import main  # noqa: E402
import single_swap  # noqa: E402

SINGLE = os.path.join(os.path.dirname(__file__), "..", "sample_data", "CCE_single_sample.csv")
MLRAN = os.path.join(os.path.dirname(__file__), "..", "attack_data", "reference_ransomware_signature_sets.csv")


def test_attck_table_matches_notebook_counts():
    """40 ATT&CK IDs in MLRan and 37 MLRan signatures with a replacement (mam's numbers)."""
    with open(MLRAN, newline="", encoding="utf-8") as fh:
        mlran_names = {
            s.strip().lower()
            for r in csv.DictReader(fh)
            for s in (r.get("signatures") or "").split(";")
            if s.strip()
        }
    with open(single_swap.ATTCK_CSV, newline="", encoding="utf-8") as fh:
        attck_ids_in_mlran = {
            r["ATTCK_ID"].strip()
            for r in csv.DictReader(fh)
            if r["Signature_Name"].strip().lower() in mlran_names
        }
    swappable_mlran = {
        name for name, reps in single_swap.REPLACEMENTS.items()
        if name in mlran_names and any(rep in mlran_names for _, rep in reps)
    }
    assert len(attck_ids_in_mlran) == 40
    assert len(swappable_mlran) == 37


def test_handmade_match_and_no_self_match(monkeypatch):
    """Fake sample {a, b}: b<->c share an ATT&CK ID, {a, c} is in observed -> 1 match; never matches itself."""
    class FakeEvolver:
        pool = ["1", "2", "3"]

        def original(self, h):
            return ["1", "2"]

        def defense(self, h, attack_sigs, borrowed, rng, seed):
            return {"best_fitness_full": 0.75 if attack_sigs == ["1", "3"] else 0.80}

    monkeypatch.setattr(ae, "ID2NAME", {"1": "sig_a", "2": "sig_b", "3": "sig_c"})
    monkeypatch.setattr(single_swap, "REPLACEMENTS", {
        "sig_b": [("T9999", "sig_c")],
        "sig_c": [("T9999", "sig_b")],
        "sig_a": [("T9998", "sig_b")],  # sig_b is already in sample, so skipped
    })
    monkeypatch.setattr(single_swap, "OBSERVED", {
        frozenset({"sig_a", "sig_b"}): [111, "fake_h"],
        frozenset({"sig_a", "sig_c"}): [222],
    })
    monkeypatch.setattr(single_swap, "FAMILY", {111: "fam_self", 222: "cerber"})

    res = single_swap.check_sample(FakeEvolver(), "fake_h")
    assert res["signatures"] == 2
    assert res["swaps_tested"] == 1
    assert res["swaps_with_match"] == 1
    assert res["F_original"] == pytest.approx(0.80)
    assert len(res["matches"]) == 1
    m = res["matches"][0]
    assert m["removed"] == "sig_b"
    assert m["added"] == "sig_c"
    assert m["attck_id"] == "T9999"
    assert m["matched_ids"] == [222]
    assert m["matched_families"] == ["cerber"]
    assert m["defended"] is True
    assert m["F_after"] == pytest.approx(0.75)


def test_match_not_in_pool_marks_defended_false(monkeypatch):
    """If the replacement signature is not in ev.pool, match is still listed with defended=False."""
    class FakeEvolver:
        pool = ["1", "2"]

        def original(self, h):
            return ["1", "2"]

        def defense(self, h, attack_sigs, borrowed, rng, seed):
            return {"best_fitness_full": 0.81}

    monkeypatch.setattr(ae, "ID2NAME", {"1": "sig_a", "2": "sig_b"})
    monkeypatch.setattr(single_swap, "REPLACEMENTS", {"sig_b": [("T9999", "sig_out_of_pool")]})
    monkeypatch.setattr(single_swap, "OBSERVED", {frozenset({"sig_a", "sig_out_of_pool"}): [333]})
    monkeypatch.setattr(single_swap, "FAMILY", {333: "locky"})

    res = single_swap.check_sample(FakeEvolver(), "fake_h2")
    assert res["swaps_with_match"] == 1
    m = res["matches"][0]
    assert m["defended"] is False
    assert m["F_after"] is None


def test_single_swap_route_flow():
    client = TestClient(main.app)
    with open(SINGLE, "rb") as fh:
        r = client.post("/api/single-swap", files={"file": ("s.csv", fh, "text/csv")})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    snap = client.get(f"/api/jobs/{job_id}").json()
    assert snap["status"] == "done", snap
    s = snap["result"]["samples"][0]
    assert s["hash"] == "15232"
    assert s["signatures"] == 26
    assert s["swaps_tested"] > 0
    assert s["swaps_with_match"] == 0
    assert s["matches"] == []
    assert s["F_original"] == pytest.approx(0.7942553767756007, abs=1e-12)
    dl = client.get(f"/api/single-swap/{job_id}/download")
    assert dl.status_code == 200
    assert "Hash,Removed,Added,ATTCK_ID,Matched_IDs,Matched_Families,F_original,F_after" in dl.text


def test_single_swap_rejects_bad_file():
    client = TestClient(main.app)
    bad = b"Candidate_ID,Hash,Signature_ID,Defense_ID,Attack_Plan_Score,Reduced_Severity\nC1,h,1,17,999,1\n"
    r = client.post("/api/single-swap", files={"file": ("bad.csv", bad, "text/csv")})
    assert r.status_code == 422


def test_single_swap_download_unknown_and_running_job():
    client = TestClient(main.app)
    assert client.get("/api/single-swap/nope/download").status_code == 404
    j = jobs.create(total=1)
    assert client.get(f"/api/single-swap/{j.id}/download").status_code == 409


def test_single_swap_download_with_match():
    client = TestClient(main.app)
    j = jobs.create(total=1)
    j.finish({
        "samples": [{
            "hash": "h1",
            "F_original": 0.8,
            "matches": [{
                "removed": "raises_exception",
                "added": "antivm_queries_computername",
                "attck_id": "T1082",
                "matched_ids": [10724, 10725],
                "matched_families": ["cerber"],
                "defended": True,
                "F_after": 0.79,
            }],
        }]
    })
    dl = client.get(f"/api/single-swap/{j.id}/download")
    assert dl.status_code == 200
    assert "h1,raises_exception,antivm_queries_computername,T1082,10724;10725,cerber,0.8,0.79" in dl.text
