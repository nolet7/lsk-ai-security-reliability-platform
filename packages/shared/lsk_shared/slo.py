"""SLO definitions, error-budget arithmetic and Prometheus rule generation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

# Multi-window, multi-burn-rate thresholds from the Google SRE Workbook (30-day window):
# (long, short, burn rate, severity). 14.4 spends 2% of the budget in one hour, 6 spends 5% in six hours,
# 1 spends 10% in three days. The short window makes the alert stop soon after the problem does.
BURN_RATES = (("1h", "5m", 14.4, "critical"), ("6h", "30m", 6.0, "critical"), ("3d", "6h", 1.0, "warning"))
WINDOWS = ("5m", "30m", "1h", "6h", "3d")


class Slo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    description: str
    service: str
    objective: float = Field(gt=0, lt=1)
    bad: str  # PromQL with $window
    total: str
    runbook: str

    @property
    def budget(self) -> float:
        return 1 - self.objective

    def error_ratio(self, window: str) -> str:
        bad, total = (text.replace("$window", window) for text in (self.bad, self.total))
        # "or 0 * total" keeps the ratio at 0 (not absent) when there is traffic but no failure series yet.
        return f"(({bad}) or (0 * ({total}))) / (({total}) > 0)"


class SloFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    window_days: int
    slos: list[Slo]


def load(path: Path) -> SloFile:
    return SloFile(**yaml.safe_load(path.read_text()))


def budget_consumed(error_ratio: float, objective: float) -> float:
    """Share of the window's error budget already spent. Above 1 the objective is missed."""
    return error_ratio / (1 - objective)


def rules(file: SloFile) -> dict[str, Any]:
    recording = [
        {"record": f"lsk:slo_error_ratio:{window}", "expr": slo.error_ratio(window), "labels": {"slo": slo.name}}
        for slo in file.slos
        for window in WINDOWS
    ]
    alerts = []
    for slo in file.slos:
        for long, short, rate, severity in BURN_RATES:
            threshold = round(rate * slo.budget, 6)
            series = f'{{slo="{slo.name}"}}'
            alerts.append(
                {
                    "alert": "SloBurnRateHigh",
                    "expr": (
                        f"lsk:slo_error_ratio:{long}{series} > {threshold}"
                        f" and lsk:slo_error_ratio:{short}{series} > {threshold}"
                    ),
                    "for": "2m" if severity == "critical" else "15m",
                    "labels": {"severity": severity, "service": slo.service, "slo": slo.name, "window": long},
                    "annotations": {
                        "summary": f"{slo.name} is burning its error budget at {rate}x over {long}",
                        "runbook": slo.runbook,
                    },
                }
            )
    return {
        "groups": [
            {"name": "lsk-slo-recording", "interval": "30s", "rules": recording},
            {"name": "lsk-slo-burn-rate", "rules": alerts},
        ]
    }
