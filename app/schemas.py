from dataclasses import asdict, dataclass, field
from enum import Enum


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class HopRecord:
    step: int
    url: str
    status_code: int | None = None
    location: str | None = None


@dataclass
class RiskSignal:
    code: str
    label: str
    points: int
    detail: str


@dataclass
class ScanResponse:
    input_url: str
    final_url: str | None = None
    redirect_count: int = 0
    hops: list[HopRecord] = field(default_factory=list)
    risk_score: int = 0
    risk_level: RiskLevel = RiskLevel.LOW
    signals: list[RiskSignal] = field(default_factory=list)
    blocked_reason: str | None = None
    url_category: str = "unknown"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["risk_level"] = self.risk_level.value
        return data
