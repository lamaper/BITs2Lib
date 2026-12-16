from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Affected(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product: str
    ecosystem: str | None = None
    versions: str = "*"
    fixed: str | None = None


class DepRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pkg: str
    range: str = "*"
    ecosystem: str | None = None


class Fingerprint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    headers: dict[str, str] = Field(default_factory=dict)
    body: list[str] = Field(default_factory=list)
    deps: list[DepRule] = Field(default_factory=list)


class Precondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth: Literal["none", "user", "admin"] = "none"
    oob: Literal["none", "dns", "http", "any"] = "none"
    need: list[str] = Field(default_factory=list)


class RecipeRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dir: str
    name: str | None = None
    summary: str = ""

    @property
    def dir_name(self) -> str:
        return self.name or self.dir.rstrip("/").split("/")[-1]


class VulnRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    id: str
    title: str
    aliases: list[str] = Field(default_factory=list)
    cls: str = Field(alias="class")
    cwe: str | None = None
    goal: str = "rce"
    severity: str | None = None
    disclosed: str | None = None
    added: str | None = None
    tags: list[str] = Field(default_factory=list)
    affects: list[Affected] = Field(default_factory=list)
    fingerprint: Fingerprint = Field(default_factory=Fingerprint)
    precondition: Precondition = Field(default_factory=Precondition)
    recipes: list[RecipeRef] = Field(default_factory=list)
    notes: str = ""
    references: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)


class VarSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    required: bool = False
    default: str | None = None
    desc: str = ""


class Verified(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lab: bool = False
    commit: str | None = None
    date: str | None = None


class Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    summary: str = ""
    goal: str | None = None
    entry: str
    probe: str | None = None
    runtime: Literal["python", "bash"] = "python"
    vars: list[VarSpec] = Field(default_factory=list)
    expected_regex: str | None = None
    timeout: int = 60
    noise: Literal["low", "medium", "high"] = "low"
    needs: list[str] = Field(default_factory=list)
    verified: Verified = Field(default_factory=Verified)
    notes: str = ""
