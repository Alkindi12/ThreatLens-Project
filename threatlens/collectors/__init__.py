"""Collector registry. Each source module registers its class with `@register`.

Steps 5-10 add one module per source and one line to `_MODULES` below; the
runner then picks the source up automatically.
"""

from __future__ import annotations

import importlib

from .base import Collector, CollectorReport

REGISTRY: dict[str, type[Collector]] = {}

# Import order is run order. Add a module here when you add a source.
_MODULES: tuple[str, ...] = ("cisa_kev", "cve_program", "nvd", "msrc", "redhat", "cisco", "ghsa", "ubuntu", "cert_eu", "hibp", "news", "epss")


def register(cls: type[Collector]) -> type[Collector]:
    name = getattr(cls, "name", None)
    if not name:
        raise ValueError(f"{cls.__name__} has no `name`")
    if name in REGISTRY and REGISTRY[name] is not cls:
        raise ValueError(f"collector name {name!r} is already registered by {REGISTRY[name].__name__}")
    REGISTRY[name] = cls
    return cls


def load_all() -> dict[str, type[Collector]]:
    """Import every source module (idempotent) and return the registry in `_MODULES` order.

    The order is set here, not by import order, so EPSS always runs after the
    sources that create the CVE items it scores.
    """
    position = {f"{__name__}.{module}": i for i, module in enumerate(_MODULES)}
    for module in _MODULES:
        importlib.import_module(f"{__name__}.{module}")
    return dict(sorted(REGISTRY.items(), key=lambda kv: position.get(kv[1].__module__, len(position))))


__all__ = ["Collector", "CollectorReport", "REGISTRY", "register", "load_all"]
