"""API Scope Enforcer (FastAPI). Jalankan: uvicorn app.main:app --host 0.0.0.0 --port 8001"""
from __future__ import annotations

import os
from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import engine
from .rules import RuleSet, RulesError

RULES_PATH = os.environ.get("SCOPE_RULES_PATH", os.path.join(os.path.dirname(__file__), "..", "rules", "default-reconnaissance.yaml"))

app = FastAPI(title="Scope Enforcer", version="0.1.0")
_state: dict[str, RuleSet] = {"rules": RuleSet.from_file(RULES_PATH)}


class EvaluateRequest(BaseModel):
    command: str
    disabled_rules: list[str] = Field(default_factory=list, description="ID aturan aktif yang dimatikan pengguna")
    enabled_rules: list[str] = Field(default_factory=list, description="ID aturan nonaktif yang diaktifkan pengguna")


class Step(BaseModel):
    id: Optional[str] = None
    command: str
    depends_on: list[str] = Field(default_factory=list)


class PlanRequest(BaseModel):
    steps: list[Step]
    disabled_rules: list[str] = Field(default_factory=list)
    enabled_rules: list[str] = Field(default_factory=list)


class RulesUpload(BaseModel):
    content: str = Field(description="Isi file aturan (YAML atau JSON)")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "rules": _state["rules"].name}


@app.get("/api/v1/rules")
def get_rules() -> dict:
    return _state["rules"].raw


@app.put("/api/v1/rules")
def put_rules(body: RulesUpload) -> dict:
    """Ganti aturan aktif dengan file yang diunggah. Ditolak (422) bila tidak valid; aturan lama tetap dipakai."""
    try:
        _state["rules"] = RuleSet.from_text(body.content)
    except RulesError as exc:
        raise HTTPException(status_code=422, detail={"message": "File aturan tidak valid.", "problems": exc.problems})
    return {"status": "ok", "rules": _state["rules"].name}


@app.post("/api/v1/evaluate")
def evaluate(body: EvaluateRequest) -> dict:
    return engine.evaluate(body.command, _state["rules"], set(body.disabled_rules), set(body.enabled_rules)).to_dict()


@app.post("/api/v1/evaluate-plan")
def evaluate_plan(body: PlanRequest) -> dict:
    return engine.evaluate_plan(
        [s.model_dump() for s in body.steps], _state["rules"], set(body.disabled_rules), set(body.enabled_rules)
    )
