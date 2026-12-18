"""Single-swap check (mam's method): test every one-signature ATT&CK swap
against the held-out MLRan repository, and run the unchanged defense CCEA
on every matched variant.
"""
from __future__ import annotations

import csv
import random
from collections import defaultdict
from pathlib import Path

import attack_evolution as ae

DATA = Path(__file__).resolve().parent / "attack_data"
ATTCK_CSV = DATA / "signature_attck.csv"
MLRAN_CSV = DATA / "reference_ransomware_signature_sets.csv"


def load_tables() -> tuple[dict[str, list[tuple[str, str]]], dict[frozenset[str], list], dict]:
    """Load ATT&CK replacements and MLRan reference signature sets."""
    by_tech: dict[str, set[str]] = defaultdict(set)
    with open(ATTCK_CSV, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            name = (r.get("Signature_Name") or "").strip().lower()
            tech = (r.get("ATTCK_ID") or "").strip()
            if name and tech:
                by_tech[tech].add(name)

    replacements: dict[str, list[tuple[str, str]]] = {}
    raw: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for tech, sigs in sorted(by_tech.items()):
        for orig in sorted(sigs):
            for other in sorted(sigs - {orig}):
                raw[orig].append((tech, other))
    for orig, items in raw.items():
        replacements[orig] = sorted(items)

    observed: dict[frozenset[str], list] = defaultdict(list)
    family: dict = {}
    with open(MLRAN_CSV, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            raw_id = (r.get("sample_id") or "").strip()
            sid = int(raw_id) if raw_id.isdigit() else raw_id
            fam = (r.get("family") or "").strip()
            family[sid] = fam
            sigs = frozenset(s.strip().lower() for s in (r.get("signatures") or "").split(";") if s.strip())
            if sigs:
                observed[sigs].append(sid)

    return replacements, dict(observed), family


REPLACEMENTS, OBSERVED, FAMILY = load_tables()


def check_sample(ev: ae.Evolver, h) -> dict:
    """Test every one-signature ATT&CK swap on sample `h` against MLRan."""
    orig = ev.original(h)
    name_to_id: dict[str, str] = {}
    for s in orig:
        if s == "nan":
            continue
        name = ae.ID2NAME.get(s)
        if name:
            name_to_id[name] = s

    names = frozenset(name_to_id)
    seed = ae.sample_seed(h)
    r0 = ev.defense(h, orig, {}, random.Random(seed), seed)
    f_original = r0["best_fitness_full"]

    name2id = {v: k for k, v in ae.ID2NAME.items()}
    pool_set = set(ev.pool)
    tested: set[tuple[str, str]] = set()
    matched_swaps: dict[tuple[str, str], list[str]] = {}
    matched_ids_by_swap: dict[tuple[str, str], list] = {}

    for o in sorted(names):
        for attck_id, r in REPLACEMENTS.get(o, ()):
            if r in names:
                continue
            key = (o, r)
            tested.add(key)
            new_set = (names - {o}) | {r}
            if new_set == names:
                continue
            hits = [sid for sid in OBSERVED.get(new_set, ()) if str(sid) != str(h)]
            if hits:
                attck_list = matched_swaps.setdefault(key, [])
                if attck_id not in attck_list:
                    attck_list.append(attck_id)
                matched_ids_by_swap[key] = hits

    matches = []
    for (o, r), attck_ids in matched_swaps.items():
        hits = matched_ids_by_swap[(o, r)]
        fams = sorted({FAMILY.get(sid, "") for sid in hits} - {""})
        r_id = name2id.get(r)
        if r_id is not None and r_id in pool_set:
            o_id = name_to_id[o]
            new_ids = [r_id if x == o_id else x for x in orig]
            res = ev.defense(h, new_ids, {}, random.Random(seed), seed)
            defended = True
            f_after = res["best_fitness_full"]
        else:
            defended = False
            f_after = None

        matches.append({
            "removed": o,
            "added": r,
            "attck_id": ", ".join(attck_ids),
            "matched_ids": list(hits),
            "matched_families": fams,
            "defended": defended,
            "F_after": f_after,
        })

    return {
        "hash": h,
        "signatures": len(names),
        "swaps_tested": len(tested),
        "swaps_with_match": len(matched_swaps),
        "F_original": f_original,
        "matches": matches,
        "repo_url": ae.REPO_URL,
    }
