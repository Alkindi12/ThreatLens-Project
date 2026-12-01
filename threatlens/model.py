"""The common item format (proposal section 6) as a Python data model.

Every collector converts its records into `Item`. The database schema in
sql/001_initial.sql mirrors this class field for field.
"""

from __future__ import annotations

import hashlib
import re
from datetime import date, datetime, timezone
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field, field_validator, model_validator


class ItemType(StrEnum):
    VULNERABILITY = "vulnerability"
    EXPLOITED_VULNERABILITY = "exploited_vulnerability"
    PATCH = "patch"
    ATTACK = "attack"
    BREACH = "breach"
    NEWS = "news"


class SeverityLabel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNRATED = "unrated"


class SeverityOrigin(StrEnum):
    VENDOR = "vendor"
    NVD = "nvd"
    ESTIMATED = "estimated"  # reserved for the Stage 3 model


_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_RHSA_RE = re.compile(r"^RH[SBE]A-\d{4}:\d+$")
_CISCO_RE = re.compile(r"^CISCO-SA-[A-Z0-9-]{3,80}$")  # Cisco advisory, e.g. CISCO-SA-VCS-STATIC-CRED-HR7EWZ8T
_CERT_EU_RE = re.compile(r"^CERT-EU-\d{4}-\d{3,4}$")  # CERT-EU security advisory, e.g. CERT-EU-2026-022
_MSRC_RE = re.compile(r"^MSRC-\d{4}-[A-Z]{3}(-[A-Z])?$")  # monthly release, e.g. MSRC-2026-NOV, MSRC-2017-MAY-B
_GHSA_RE = re.compile(r"^GHSA(-[23456789CFGHJMPQRVWX]{4}){3}$")  # GitHub advisory, e.g. GHSA-H57J-5F5M-789V
# Link parameters that only say where a reader came from. "utm_" is a prefix; the others are whole
# names (as a prefix, "ref" also removed real parameters such as "reference=" and "refid=").
_TRACKING_PREFIXES = ("utm_",)
_TRACKING_NAMES = frozenset({"fbclid", "gclid", "ref", "ref_src", "mc_cid", "mc_eid"})


def no_nul(value: Any) -> Any:
    """Remove NUL characters from every string, also inside lists and dicts (pentest TL-2026-04).
    JSON allows \\u0000, but PostgreSQL text and jsonb refuse it: one record carrying it made the
    whole batch fail, so a single bad record from a source stopped that source every run."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, list):
        return [no_nul(v) for v in value]
    if isinstance(value, dict):
        return {no_nul(k): no_nul(v) for k, v in value.items()}
    return value


class SourceRef(BaseModel):
    """One original page an item was built from."""

    source: str  # collector name, e.g. "cisa_kev"
    url: str
    fetched_at: datetime

    @field_validator("source", "url")
    @classmethod
    def _no_nul(cls, v: str) -> str:
        return no_nul(v)


class Item(BaseModel):
    id: str
    type: ItemType
    title: str
    summary: str = ""
    identifiers: list[str] = Field(default_factory=list)
    published_at: datetime
    source_updated_at: datetime | None = None
    severity_label: SeverityLabel = SeverityLabel.UNRATED
    severity_score: float | None = None
    severity_origin: SeverityOrigin | None = None
    exploited: bool = False
    exploited_since: date | None = None
    exploit_probability: float | None = None
    products: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    countries: list[str] = Field(default_factory=list)
    sectors: list[str] = Field(default_factory=list)
    sources: list[SourceRef] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _strip_nul(cls, data: Any) -> Any:
        """Every text field, list and extra value without NUL characters (see no_nul)."""
        if isinstance(data, dict):
            return {k: (v if k == "sources" else no_nul(v)) for k, v in data.items()}
        return data

    @field_validator("severity_score")
    @classmethod
    def _score_range(cls, v: float | None) -> float | None:
        if v is not None and not 0 <= v <= 10:
            raise ValueError("severity_score must be between 0 and 10")
        return v

    @field_validator("exploit_probability")
    @classmethod
    def _probability_range(cls, v: float | None) -> float | None:
        if v is not None and not 0 <= v <= 1:
            raise ValueError("exploit_probability must be between 0 and 1")
        return v

    @field_validator("published_at", "source_updated_at")
    @classmethod
    def _aware(cls, v: datetime | None) -> datetime | None:
        """Timestamps are stored in UTC; a naive value is taken as UTC."""
        if v is not None and v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v

    @field_validator("identifiers", "products", "vendors", "platforms", "categories", "countries", "sectors")
    @classmethod
    def _dedupe(cls, v: list[str]) -> list[str]:
        """Keep order, drop blanks and repeats."""
        seen: set[str] = set()
        out: list[str] = []
        for s in v:
            s = s.strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        return out


# ---------------------------------------------------------------------------
# Deterministic ids
# ---------------------------------------------------------------------------

def severity_label_for(score: float | None) -> SeverityLabel:
    """CVSS v3/v4 qualitative rating; None means unrated."""
    if score is None:
        return SeverityLabel.UNRATED
    if score >= 9.0:
        return SeverityLabel.CRITICAL
    if score >= 7.0:
        return SeverityLabel.HIGH
    if score >= 4.0:
        return SeverityLabel.MEDIUM
    if score > 0:
        return SeverityLabel.LOW
    return SeverityLabel.UNRATED


def _is_tracking(name: str) -> bool:
    return name in _TRACKING_NAMES or name.startswith(_TRACKING_PREFIXES)


def canonical_url(url: str) -> str:
    """Lower-case scheme and host, drop fragment and tracking parameters, drop a trailing slash."""
    parts = urlsplit(url.strip())
    query = "&".join(
        kv for kv in parts.query.split("&")
        if kv and not _is_tracking(kv.split("=", 1)[0].lower())
    )
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, query, ""))


def item_id(*, cve: str | None = None, advisory: str | None = None, url: str | None = None) -> str:
    """Build the deterministic item id.

    - CVE-family records (CVE Program, NVD, CISA KEV, EPSS, MSRC) share one
      item per CVE:            ``cve:CVE-2026-12345``
    - Vendor advisories that cover several CVEs get their own item:
                               ``advisory:RHSA-2026:1234``
      (GitHub advisories with no CVE: ``advisory:GHSA-XXXX-XXXX-XXXX``)
    - News and anything else keyed by page:
                               ``url:<first 16 hex of sha256(canonical url)>``
    Exactly one of the keyword arguments must be given.
    """
    given = [k for k, v in (("cve", cve), ("advisory", advisory), ("url", url)) if v]
    if len(given) != 1:
        raise ValueError("item_id takes exactly one of cve=, advisory=, url=")
    if cve:
        cve = cve.strip().upper()
        if not _CVE_RE.match(cve):
            raise ValueError(f"not a CVE id: {cve!r}")
        return f"cve:{cve}"
    if advisory:
        advisory = advisory.strip().upper()
        if not (_RHSA_RE.match(advisory) or _MSRC_RE.match(advisory) or _GHSA_RE.match(advisory)
                or _CISCO_RE.match(advisory) or _CERT_EU_RE.match(advisory)):
            raise ValueError(f"unsupported advisory id: {advisory!r}")
        return f"advisory:{advisory}"
    digest = hashlib.sha256(canonical_url(url).encode("utf-8")).hexdigest()  # type: ignore[arg-type]
    return f"url:{digest[:16]}"
