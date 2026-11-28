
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


def load_dataset():
    with DATASET_PATH.open("r", encoding="utf-8") as file:
        dataset = json.load(file)

    cases = dataset.get("cases", [])

    if not cases:
        raise ValueError("Dataset contains no test cases.")

    return cases


def test_real_world_dataset():
    cases = load_dataset()

    passed = 0
    failed = 0
    errors = 0

    results = []

    for case in cases:
        case_id = case.get("id", "UNKNOWN")
        category = case.get("category", "unknown")
        message = case.get("message", "")
        expected = case.get("expected_risk", "").upper()

        if not message or expected not in {"LOW", "MEDIUM", "HIGH"}:
            errors += 1
            results.append({
                "id": case_id,
                "status": "ERROR",
                "expected": expected,
                "actual": "NOT_RUN",
                "category": category,
            })
            continue

        try:
            result = analyze_message_intelligence(message)

            actual = (
                result["risk_assessment"]["risk_level"]
                .upper()
            )

            if actual == expected:
                passed += 1
                status = "PASS"
            else:
                failed += 1
                status = "FAIL"

            results.append({
                "id": case_id,
                "status": status,
                "expected": expected,
                "actual": actual,
                "category": category,
            })

        except Exception as exc:
            errors += 1

            results.append({
                "id": case_id,
                "status": "ERROR",
                "expected": expected,
                "actual": "EXCEPTION",
                "category": category,
                "error": str(exc),
            })

    print("\n" + "=" * 65)
    print("TRACEON AI - REAL WORLD DATASET TEST REPORT")
    print("=" * 65)

    for result in results:
        print(
            f"{result['id']} | "
            f"{result['status']} | "
            f"Expected: {result['expected']} | "
            f"Actual: {result['actual']} | "
            f"Category: {result['category']}"
        )

        if "error" in result:
            print(f"   Error: {result['error']}")

    total = len(cases)
    evaluated = passed + failed

    accuracy = (
        (passed / evaluated) * 100
        if evaluated
        else 0
    )

    print("\n" + "-" * 65)
    print(f"Total cases       : {total}")
    print(f"Passed            : {passed}")
    print(f"Failed            : {failed}")
    print(f"Errors            : {errors}")
    print(f"Evaluated cases   : {evaluated}")
    print(f"Exact match rate  : {accuracy:.2f}%")
    print("=" * 65)

    # Save detailed report
    report_path = (
        Path(__file__).parent
        / "datasets"
        / "real_world_test_report.json"
    )

    report = {
        "dataset": "TRACEON AI Real World Message Dataset",
        "total_cases": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "evaluated_cases": evaluated,
        "exact_match_rate": round(accuracy, 2),
        "results": results,
    }

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    print(f"\nDetailed report saved: {report_path}")

    assert failed == 0 and errors == 0, (
        f"\nDataset testing failed: "
        f"{failed} mismatches, {errors} errors."
    )
