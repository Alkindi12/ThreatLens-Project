#!/usr/bin/env python3
"""Build threatlens/data/attack-enterprise.json from MITRE's ATT&CK STIX bundle (Stage 2 step 12).

    python scripts/attack_lookup.py                       # download the current enterprise bundle (~55 MB)
    python scripts/attack_lookup.py --from FILE.json      # use a bundle already on disk

Run it when MITRE publishes a new ATT&CK release (about twice a year, see
https://github.com/mitre-attack/attack-stix-data/releases) and commit the result. The hourly
runs never download the 55 MB bundle: they only read the small lookup this writes.

Kept per technique: its ATT&CK id, name and tactic names. Revoked and deprecated techniques
are left out. MITRE's licence allows this use provided MITRE's copyright designation and the
licence go with every copy, so both are written into the file.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from threatlens import http  # noqa: E402

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
OUT = ROOT / "threatlens" / "data" / "attack-enterprise.json"
MAX_BUNDLE = 200 * 1024 * 1024
COPYRIGHT = ("© {year} The MITRE Corporation. This work is reproduced and distributed with the permission "
             "of The MITRE Corporation.")
LICENCE = ("The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® "
           "for research, development, and commercial purposes. Any copy you make for such purposes is authorized "
           "provided that you reproduce MITRE's copyright designation and this license in any such copy.")
_TID = re.compile(r"^T\d{4}(\.\d{3})?$")


def build(bundle: dict) -> dict:
    objects = bundle.get("objects") or []
    tactics: dict[str, str] = {}
    version = ""
    for o in objects:
        if o.get("type") == "x-mitre-tactic" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            tactics[o.get("x_mitre_shortname", "")] = o.get("name", "")
        if o.get("type") == "x-mitre-collection":
            version = str(o.get("x_mitre_version") or "")
    techniques: dict[str, dict] = {}
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tid = next((r.get("external_id") for r in o.get("external_references") or []
                    if r.get("source_name") == "mitre-attack"), None)
        if not tid or not _TID.match(tid):
            continue
        names = [tactics[p["phase_name"]] for p in o.get("kill_chain_phases") or []
                 if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name") in tactics]
        techniques[tid] = {"name": str(o.get("name", ""))[:200], "tactics": names}
    if len(techniques) < 100:
        raise SystemExit(f"only {len(techniques)} techniques found: not an ATT&CK enterprise bundle?")
    modified = max((str(o.get("modified", "")) for o in objects), default="")
    return {
        "attack_version": version, "modified": modified[:10],
        "copyright": COPYRIGHT.format(year=modified[:4] or "2026"), "licence": LICENCE,
        "source": "https://github.com/mitre-attack/attack-stix-data",
        "techniques": dict(sorted(techniques.items())),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="source", type=Path, help="a downloaded enterprise-attack.json")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    if args.source:
        bundle = json.loads(args.source.read_text(encoding="utf-8"))
    else:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "enterprise-attack.json"
            http.download(URL, path, max_bytes=MAX_BUNDLE)
            bundle = json.loads(path.read_text(encoding="utf-8"))
    data = build(bundle)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=0, sort_keys=False) + "\n", encoding="utf-8")
    print(f"ATT&CK {data['attack_version']} ({data['modified']}): {len(data['techniques'])} techniques -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
