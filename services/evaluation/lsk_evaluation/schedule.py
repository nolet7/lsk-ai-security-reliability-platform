"""Start postdeployment evaluations; run daily by a CronJob.

python -m lsk_evaluation.schedule --dataset=enterprise-assist support-assist@v1
"""

from __future__ import annotations

import argparse
import sys

import httpx
from lsk_shared.config import get_settings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", required=True)
    parser.add_argument("targets", nargs="+", help="model@version")
    arguments = parser.parse_args()
    settings = get_settings()
    failed = False
    with httpx.Client(timeout=300, trust_env=False) as client:
        grant = client.post(
            settings.token_url,
            data={"grant_type": "client_credentials"},
            auth=(settings.client_id, settings.client_secret.get_secret_value()),
        )
        grant.raise_for_status()
        headers = {"Authorization": f"Bearer {grant.json()['access_token']}"}
        for target in arguments.targets:
            model, _, version = target.partition("@")
            body = {"dataset": arguments.dataset, "model": model, "model_version": version, "stage": "postdeployment"}
            response = client.post(f"{settings.evaluation_url}/v1/runs", json=body, headers=headers)
            response.raise_for_status()
            result = response.json()
            print(f"{target}: gate_passed={result['gate_passed']} failures={result['gate_failures']}")
            failed |= not result["gate_passed"]
    # Alerting reports a failed gate through metrics; the exit code also marks the Job as failed.
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
