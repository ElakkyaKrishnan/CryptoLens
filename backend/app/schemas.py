from datetime import datetime

from pydantic import BaseModel, Field


class URLScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    data_lifetime_years: int = Field(default=5, ge=1, le=50)
    consent: bool = False


class ScanOut(BaseModel):
    id: int
    scan_type: str
    target: str
    data_lifetime_years: int
    status: str
    error: str | None
    score_low: float | None
    score_high: float | None
    created_at: datetime
    finished_at: datetime | None

    model_config = {'from_attributes': True}


class AssetOut(BaseModel):
    id: int
    asset_type: str
    algorithm: str | None
    key_size: int | None
    quantum_vulnerable: bool | None
    location: str
    not_before: datetime | None
    not_after: datetime | None
    raw: dict | None

    model_config = {'from_attributes': True}


class SnippetScanRequest(BaseModel):
    code: str = Field(min_length=1, max_length=200000)
    filename: str = Field(default='snippet.py', min_length=1, max_length=100)
    data_lifetime_years: int = Field(default=5, ge=1, le=50)
    consent: bool = False

class FindingOut(BaseModel):
    id: int
    asset_id: int | None
    rule_id: str
    category: str
    severity: str
    confidence: str
    message: str
    evidence: str
    reference: str | None
    recommendation: str
    effort: int

    model_config = {'from_attributes': True}