"""Which backup files to delete (issue #15). Standard library only, so the upload job can
run it on the small `ubuntu-slim` runner without installing anything (issue #44).

    python3 -m threatlens.backup_names --keep-full 4 --keep-state 7 < names.txt   # prints what to delete
"""

from __future__ import annotations

import argparse
import re
import sys
from typing import Iterable

NAME_RE = re.compile(r"^threatlens-(full|state)-(\d{4}-\d{2}-\d{2})\.dump\.gpg$")


def prune(names: Iterable[str], *, keep_full: int = 4, keep_state: int = 7) -> list[str]:
    """Names to delete: older backups beyond the newest keep_full / keep_state, with their .json.
    Names that are not ThreatLens backups are never returned; at least the newest of each kind stays."""
    names = [n.strip() for n in names if n.strip()]
    present = set(names)
    by_kind: dict[str, list[tuple[str, str]]] = {"full": [], "state": []}
    for n in names:
        m = NAME_RE.match(n)
        if m:
            by_kind[m.group(1)].append((m.group(2), n))
    delete: list[str] = []
    for kind, keep in (("full", keep_full), ("state", keep_state)):
        for _, n in sorted(by_kind[kind], reverse=True)[max(keep, 1):]:
            delete.append(n)
            if f"{n}.json" in present:
                delete.append(f"{n}.json")
    return delete


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m threatlens.backup_names", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep-full", type=int, default=4)
    ap.add_argument("--keep-state", type=int, default=7)
    args = ap.parse_args(argv)
    for name in prune(sys.stdin, keep_full=args.keep_full, keep_state=args.keep_state):
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
