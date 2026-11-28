
import json
from pathlib import Path

from app.services.message_detection.engine import (
    analyze_message_intelligence,
)

DATASET_PATH = (
    Path(__file__).parent
    / "datasets"
    / "real_world_messages.json"
)


def main():
    with DATASET_PATH.open("r", encoding="utf-8") as file:
        dataset = json.load(file)

    print("\nTRACEON AI - FAILURE DIAGNOSTICS")
    print("=" * 75)

    for case in dataset["cases"]:
        result = analyze_message_intelligence(case["message"])

        assessment = result.get("risk_assessment", {})
        actual = assessment.get("risk_level", "UNKNOWN")
        expected = case["expected_risk"]

        if actual == expected:
            continue

        print(f"\nID: {case['id']}")
        print(f"Category: {case['category']}")
        print(f"Expected: {expected}")
        print(f"Actual: {actual}")
        print(f"Message: {case['message']}")

        print("\nContext Analysis:")
        print(json.dumps(
            result.get("context_analysis", {}),
            indent=2,
            ensure_ascii=False
        ))

        print("\nCandidate Categories:")
        print(json.dumps(
            result.get("candidate_categories", []),
            indent=2,
            ensure_ascii=False
        ))

        print("\nURL Analysis:")
        print(json.dumps(
            result.get("url_analysis", {}),
            indent=2,
            ensure_ascii=False
        ))

        print("\nRisk Assessment:")
        print(json.dumps(
            assessment,
            indent=2,
            ensure_ascii=False
        ))

        print("-" * 75)


if __name__ == "__main__":
    main()
