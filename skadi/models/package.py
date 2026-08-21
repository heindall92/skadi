"""Installed package inventory models."""

from __future__ import annotations

from pydantic import BaseModel, Field


class Package(BaseModel):
    """A locally installed software package."""

    name: str
    version: str
    ecosystem: str
    package_manager: str
    architecture: str | None = None
    source: str
    distribution: str | None = None
    normalized_name: str = Field(default="")

    def model_post_init(self, __context: object) -> None:
        if not self.normalized_name:
            from packaging.utils import canonicalize_name

            try:
                self.normalized_name = canonicalize_name(self.name)
            except Exception:
                self.normalized_name = self.name.lower().replace("_", "-")
