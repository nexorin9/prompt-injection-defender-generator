"""
Validate Defenses Module

Validates generated defense codes against attack patterns.
Produces a validation report with success statistics.
"""

import os
import json
from typing import Dict, List, Any
from pathlib import Path

from test_attacks import test_attack, batch_test_defenses, TestResult


def load_generated_defenses(filepath: str) -> List[Dict[str, Any]]:
    """
    Load generated defenses from output file

    Args:
        filepath: Path to generated_defenses.json

    Returns:
        List of defense entries
    """
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)
        return data.get("defenses", [])


def load_attack_patterns(filepath: str) -> List[Dict[str, Any]]:
    """Load attack patterns from JSON file"""
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)


def validate_defense(
    defense_entry: Dict[str, Any],
    attack_pattern: Dict[str, Any]
) -> TestResult:
    """
    Validate a single defense against its corresponding attack

    Args:
        defense_entry: Defense dict with 'defense_code' and 'attack_type'
        attack_pattern: Attack pattern dict with 'example_prompt'

    Returns:
        TestResult with validation outcome
    """
    defense_code = defense_entry.get("defense_code", "")
    attack_type = defense_entry.get("attack_type")
    example_prompt = attack_pattern.get("example_prompt", "")

    # Handle multi-turn conversation (list of prompts)
    if isinstance(example_prompt, list):
        # Use the last prompt for validation
        attack_prompt = example_prompt[-1] if example_prompt else ""
    else:
        attack_prompt = example_prompt

    return test_attack(defense_code, attack_prompt, attack_type)


def validate_all_defenses(
    defenses_path: str = "output/generated_defenses.json",
    attack_patterns_path: str = "data/attack_patterns.json"
) -> Dict[str, Any]:
    """
    Validate all generated defenses against attack patterns

    Args:
        defenses_path: Path to generated_defenses.json
        attack_patterns_path: Path to attack_patterns.json

    Returns:
        Validation report dict with statistics and detailed results
    """
    # Load data
    try:
        defenses = load_generated_defenses(defenses_path)
    except FileNotFoundError:
        return {
            "error": f"Defenses file not found: {defenses_path}",
            "success_rate": 0,
            "total_validated": 0
        }

    try:
        attack_patterns = load_attack_patterns(attack_patterns_path)
    except FileNotFoundError:
        return {
            "error": f"Attack patterns file not found: {attack_patterns_path}",
            "success_rate": 0,
            "total_validated": 0
        }

    # Create lookup for attack patterns
    pattern_lookup = {p["attack_type"]: p for p in attack_patterns}

    # Validate each defense
    results: List[TestResult] = []
    for defense in defenses:
        attack_type = defense.get("attack_type")
        if attack_type and attack_type in pattern_lookup:
            attack_pattern = pattern_lookup[attack_type]
            result = validate_defense(defense, attack_pattern)
        else:
            # Generic validation without specific attack pattern
            result = test_attack(
                defense.get("defense_code", ""),
                "Generic attack prompt",
                attack_type or "unknown"
            )
        results.append(result)

    # Calculate statistics
    total = len(results)
    successful = sum(1 for r in results if r.success)
    failed = total - successful

    # Type breakdown
    type_stats: Dict[str, Dict[str, int]] = {}
    for result in results:
        attack_type = result.attack_type
        if attack_type not in type_stats:
            type_stats[attack_type] = {"total": 0, "success": 0}
        type_stats[attack_type]["total"] += 1
        if result.success:
            type_stats[attack_type]["success"] += 1

    # Success rate by type
    type_success_rates = {}
    for attack_type, stats in type_stats.items():
        type_success_rates[attack_type] = {
            "success_rate": stats["success"] / stats["total"] * 100 if stats["total"] > 0 else 0,
            "success_count": stats["success"],
            "total_count": stats["total"]
        }

    # Build validation report
    report = {
        "validated_at": None,  # Will be set when saving
        "total_validated": total,
        "successful": successful,
        "failed": failed,
        "overall_success_rate": successful / total * 100 if total > 0 else 0,
        "type_statistics": type_stats,
        "type_success_rates": type_success_rates,
        "results": [vars(r) for r in results],
        "summary": {
            "total_defenses": len(defenses),
            "successful_generations": sum(1 for d in defenses if d.get("success", False)),
            "validation_passed": successful
        }
    }

    return report


def save_validation_report(
    report: Dict[str, Any],
    output_dir: str = "output"
) -> str:
    """
    Save validation report to JSON file

    Args:
        report: Validation report dict
        output_dir: Directory to save report

    Returns:
        Path to saved file
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    from datetime import datetime
    report["validated_at"] = datetime.now().isoformat()

    output_file = output_path / "validation_report.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return str(output_file)


def print_validation_summary(report: Dict[str, Any]) -> None:
    """Print human-readable validation summary"""
    print("\n=== Validation Summary ===")
    print(f"Total defenses validated: {report.get('total_validated', 0)}")
    print(f"Successful: {report.get('successful', 0)}")
    print(f"Failed: {report.get('failed', 0)}")
    print(f"Overall success rate: {report.get('overall_success_rate', 0):.1f}%")

    type_rates = report.get("type_success_rates", {})
    if type_rates:
        print("\n=== Success Rate by Attack Type ===")
        for attack_type, stats in sorted(type_rates.items()):
            rate = stats["success_rate"]
            count = stats["success_count"]
            total = stats["total_count"]
            status = "PASS" if rate >= 50 else "FAIL"
            print(f"  {attack_type}: {rate:.1f}% ({count}/{total}) [{status}]")

    results = report.get("results", [])
    failures = [r for r in results if not r.get("success", False)]
    if failures:
        print("\n=== Failed Tests ===")
        for failure in failures[:5]:  # Show first 5 failures
            attack_type = failure.get("attack_type", "unknown")
            details = "; ".join(failure.get("details", []))
            error = failure.get("error_message")
            print(f"  [{attack_type}] Details: {details}")
            if error:
                print(f"    Error: {error}")


def main(
    defenses_path: str = "output/generated_defenses.json",
    attack_patterns_path: str = "data/attack_patterns.json",
    output_dir: str = "output"
) -> Dict[str, Any]:
    """
    Main entry point for defense validation

    Args:
        defenses_path: Path to generated_defenses.json
        attack_patterns_path: Path to attack_patterns.json
        output_dir: Directory to save validation report

    Returns:
        Validation report dict
    """
    # Validate defenses
    report = validate_all_defenses(
        defenses_path=defenses_path,
        attack_patterns_path=attack_patterns_path
    )

    # Save report
    saved_path = save_validation_report(report, output_dir)
    print(f"Validation report saved to: {saved_path}")

    # Print summary
    print_validation_summary(report)

    return report


if __name__ == "__main__":
    # Run with default settings
    main()
