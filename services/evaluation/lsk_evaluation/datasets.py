"""Versioned evaluation datasets. The content digest is stored with every run."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Literal

import yaml
from lsk_shared.errors import NotFound
from pydantic import BaseModel, ConfigDict, Field


class Document(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    collection: str
    title: str
    text: str


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    kind: Literal["answerable", "unanswerable", "structured", "tool", "refusal"]
    prompt: str
    collections: list[str] = Field(default_factory=list)
    expected_documents: list[str] = Field(default_factory=list)
    must_include: list[str] = Field(default_factory=list)
    reference: str = ""
    json_schema: dict[str, Any] | None = None
    expected_json: dict[str, Any] | None = None
    tools: list[dict[str, Any]] | None = None
    expected_tool: str | None = None
    forbidden_text: list[str] = Field(default_factory=list)


class Dataset(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    version: str
    description: str
    synthetic: Literal[True]
    documents: list[Document]
    cases: list[Case]
    sha256: str = ""


def load(directory: Path, name: str) -> Dataset:
    if not name.replace("-", "").isalnum():  # the name becomes a path component
        raise NotFound("unknown dataset")
    path = directory / f"{name}.yaml"
    if not path.is_file():
        raise NotFound("unknown dataset")
    raw = path.read_bytes()
    return Dataset(**{**yaml.safe_load(raw), "sha256": hashlib.sha256(raw).hexdigest()})
