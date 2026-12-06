"""Entrypoint template for the managed vulnerable test environments.

Deployment selects the profile from the LAB_PROFILE environment variable. This
file is the single source used by every managed environment deployment.
"""
from __future__ import annotations

import os

from mangum import Mangum

try:  # Works both on Vercel (top level) and as cloud_lab.api.managed_index.
    from .lab_profiles import build_app
except ImportError:  # pragma: no cover - Vercel loader
    from lab_profiles import build_app  # type: ignore

app = build_app(os.getenv("LAB_PROFILE", "access"))
handler = Mangum(app, lifespan="off")
