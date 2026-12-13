from __future__ import annotations

from app.security.base import SecurityProvider
from app.security.experimental_protocol import ExperimentalHydataProvider
from app.security.standard_optional import StandardOptionalProvider


_PROVIDERS = {
    "experimental": ExperimentalHydataProvider(),
    "standard_optional": StandardOptionalProvider(),
}


def get_security_provider(mode: str) -> SecurityProvider:
    if mode not in _PROVIDERS:
        raise ValueError(f"Unsupported security mode: {mode}")
    return _PROVIDERS[mode]
