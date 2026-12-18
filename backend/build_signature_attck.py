"""Build backend/attack_data/signature_attck.csv from the pinned MBC Cuckoo snapshot.

Downloads the pinned MBCProject/community zip, parses every Python file under
/modules/signatures/ with ast.parse (never executing it), extracts class-level
`name` and `ttp` assignments, keeps only ATT&CK IDs (T#### or T####.###) for
signatures present in MLRan or signature_id_name.csv, and writes the sorted
Signature_Name,ATTCK_ID pairs to backend/attack_data/signature_attck.csv.
"""
from __future__ import annotations

import ast
import csv
import io
import re
import urllib.request
import warnings
import zipfile
from collections import defaultdict
from pathlib import Path

MBC_COMMIT = "d0cb02b8d7f8e5574d4dfabb927ee2b0e3d9f319"
MBC_URL = f"https://codeload.github.com/MBCProject/community/zip/{MBC_COMMIT}"
ATTCK_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

HERE = Path(__file__).resolve().parent
SIG_MAP_CSV = HERE / "mappings" / "signature_id_name.csv"
MLRAN_CSV = HERE / "attack_data" / "reference_ransomware_signature_sets.csv"
OUT_CSV = HERE / "attack_data" / "signature_attck.csv"


def _allowed_names() -> tuple[set[str], set[str]]:
    with open(SIG_MAP_CSV, newline="", encoding="utf-8") as fh:
        id_names = {r["Signature_Name"].strip().lower() for r in csv.DictReader(fh) if r.get("Signature_Name")}
    mlran_names: set[str] = set()
    with open(MLRAN_CSV, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            for sig in (r.get("signatures") or "").split(";"):
                sig = sig.strip().lower()
                if sig:
                    mlran_names.add(sig)
    return id_names | mlran_names, mlran_names


def build(out_path: Path = OUT_CSV) -> list[tuple[str, str]]:
    allowed, mlran_names = _allowed_names()
    req = urllib.request.Request(MBC_URL, headers={"User-Agent": "CCEA-Optimizer/1.0"})
    with urllib.request.urlopen(req, timeout=90) as resp:
        data = resp.read()

    pairs: set[tuple[str, str]] = set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for filename in archive.namelist():
            if "/modules/signatures/" not in filename or not filename.endswith(".py"):
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(archive.read(filename))
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                if not isinstance(node, ast.ClassDef):
                    continue
                fields = {}
                for stmt in node.body:
                    if not isinstance(stmt, ast.Assign):
                        continue
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id in {"name", "ttp"}:
                            try:
                                fields[target.id] = ast.literal_eval(stmt.value)
                            except (ValueError, TypeError, SyntaxError):
                                continue
                name = fields.get("name")
                techniques = fields.get("ttp")
                if not isinstance(name, str) or not isinstance(techniques, (list, tuple)):
                    continue
                sig_name = name.strip().lower()
                if sig_name not in allowed:
                    continue
                for tech in techniques:
                    if isinstance(tech, str) and ATTCK_RE.fullmatch(tech.strip()):
                        pairs.add((sig_name, tech.strip()))

    rows = sorted(pairs)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Signature_Name", "ATTCK_ID"])
        w.writerows(rows)

    # Check against mam's notebook stats for MLRan signature names
    by_tech: dict[str, set[str]] = defaultdict(set)
    for sig, tech in rows:
        if sig in mlran_names:
            by_tech[tech].add(sig)
    active_techs = {t: s for t, s in by_tech.items() if len(s) >= 2}
    swappable_sigs = set().union(*active_techs.values()) if active_techs else set()
    print(
        f"Wrote {len(rows)} pairs to {out_path} | "
        f"MLRan: {len(by_tech)} ATT&CK IDs ({len(active_techs)} shared) giving a replacement to {len(swappable_sigs)} signatures"
    )
    return rows


if __name__ == "__main__":
    build()
