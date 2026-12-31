"""Optional Firedrill Side-Track FastAPI backend wrapping ProofGate's deterministic analyzer."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))

from models import PROOFGATE_VERSION  # noqa: E402
from proofgate import analyze_single_snippet  # noqa: E402

app = FastAPI(
    title="ProofGate Playground API",
    version=PROOFGATE_VERSION,
    description="Optional Firedrill side-track HTTP interface wrapping ProofGate's deterministic analyzer.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class AnalyzeRequest(BaseModel):
    language: Literal["python", "javascript", "go"] = "python"
    filename: str = Field(..., min_length=1, max_length=256)
    base_code: str = Field(default="", max_length=100_000)
    head_code: str = Field(default="", max_length=100_000)
    pr_body: str = Field(default="", max_length=10_000)
    author_type: Literal["User", "Bot"] = "User"


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": PROOFGATE_VERSION}


@app.post("/api/analyze")
def analyze(req: AnalyzeRequest) -> dict[str, object]:
    report = analyze_single_snippet(
        language=req.language,
        filename=req.filename,
        base_code=req.base_code,
        head_code=req.head_code,
        pr_body=req.pr_body,
        author_type=req.author_type,
    )
    contract = report.to_contract()
    return {
        "status": report.status.value,
        "findings": contract["findings"],
        "repair_contract": contract,
    }
