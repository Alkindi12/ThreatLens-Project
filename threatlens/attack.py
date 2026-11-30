"""MITRE ATT&CK technique lookup (Stage 2 step 12).

Reads threatlens/data/attack-enterprise.json, written by scripts/attack_lookup.py from MITRE's
ATT&CK release (design decision F2: committed, refreshed per MITRE release, never downloaded on
the hourly runs). Only technique ids that a source lists are used (F1): no guessing from names.

© The MITRE Corporation; the copyright line and MITRE's licence are kept in the data file and
shown in the page footer and README, as MITRE's licence requires.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).parent / "data" / "attack-enterprise.json"
MAX_TECHNIQUES = 60
_TID = re.compile(r"(?<![\w.-])T\d{4}(?:\.\d{3})?+(?![\w-])")  # possessive: "T1059.999-x" is not T1059


@lru_cache(maxsize=1)
def lookup() -> dict[str, Any]:
    return json.loads(DATA.read_text(encoding="utf-8"))


def ids_in(text: str) -> list[str]:
    """Known ATT&CK technique ids in `text`, first appearance first, at most MAX_TECHNIQUES."""
    known = lookup()["techniques"]
    out = [t for t in dict.fromkeys(_TID.findall(text or "")) if t in known]
    return out[:MAX_TECHNIQUES]


def describe(ids: list[str]) -> list[dict[str, Any]]:
    """[{"id", "name", "tactics"}] for known ids; unknown ids are dropped."""
    known = lookup()["techniques"]
    return [{"id": t, "name": known[t]["name"], "tactics": list(known[t]["tactics"])}
            for t in ids if isinstance(t, str) and t in known][:MAX_TECHNIQUES]
