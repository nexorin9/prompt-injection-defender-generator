"""
Automation Test Script

Runs complete test flow: defender_generator -> test_attacks -> validate_defenses
Outputs full test report with success rates and quality scores.
"""

import os
import sys
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, Optional

# Add src directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from defender_generator import main as generate_defenses, run_generator
from test_attacks import batch_test_defenses, TestResult
from validate_defenses import validate_all_defenses, save_validation_report, print_validation_summary
from defense_quality_evaluator import main as evaluate_quality


def run_full_test_flow(
    attack_patterns_path: str = "data/attack_patterns.json",
    defense_templates_path: str = "data/defense_templates.json",
    output_dir: str = "output",
    model: Optional[str] = None,
    attack_type_filter: Optional[str] = None
) -> Dict[str, Any]:
    """
    Run the complete test flow:
    1. Generate defenses using defender_generator
    2. Test defenses against attacks
    3. Validate defenses and produce report

    Args:
        attack_patterns_path: Path to attack patterns JSON
        defense_templates_path: Path to defense templates JSON
        output_dir: Directory for output files
        model: Model name (gpt-4o, claude-3.5-sonnet, etc.)
        attack_type_filter: Optional filter for specific attack type

    Returns:
        Full test report dict with all results
    """
    print("=" * 60)
    print("STARTING FULL TEST FLOW")
    print("=" * 60)

    # Phase 1: Generate Defenses
    print("\n[PHASE 1] Generating Defense Codes...")
    print("-" * 40)

    if attack_type_filter:
        generate_result = run_generator(
            attack_type=attack_type_filter,
            output_dir=output_dir,
            model=model
        )
    else:
        generate_result = generate_defenses(
            defense_templates_path=defense_templates_path,
            output_dir=output_dir,
            model=model
        )

    print(f"\nGeneration Results:")
    print(f"  Total patterns: {generate_result.get('total_patterns', 0)}")
    print(f"  Successful: {generate_result.get('successful_generations', 0)}")
    print(f"  Failed: {generate_result.get('failed_generations', 0)}")

    # Phase 2: Test Defenses
    print("\n[PHASE 2] Testing Generated Defenses...")
    print("-" * 40)

    output_path = Path(output_dir)
    defenses_file = output_path / "generated_defenses.json"

    try:
        with open(defenses_file, 'r', encoding='utf-8') as f:
            defense_data = json.load(f)
            defenses = defense_data.get("defenses", [])
    except FileNotFoundError:
        return {
            "error": f"Defenses file not found: {defenses_file}",
            "phase_1_complete": False
        }

    # Load attack patterns for testing
    try:
        with open(attack_patterns_path, 'r', encoding='utf-8') as f:
            attack_patterns = json.load(f)
    except FileNotFoundError:
        return {
            "error": f"Attack patterns file not found: {attack_patterns_path}",
            "phase_1_complete": True
        }

    # Run batch tests
    test_results = batch_test_defenses(defenses, attack_patterns)

    successful_tests = sum(1 for r in test_results if r.success)
    total_tests = len(test_results)

    print(f"\nTest Results:")
    print(f"  Total defenses tested: {total_tests}")
    print(f"  Successful: {successful_tests}")
    print(f"  Failed: {total_tests - successful_tests}")

    # Phase 3: Validate Defenses
    print("\n[PHASE 3] Validating Defenses...")
    print("-" * 40)

    validation_report = validate_all_defenses(
        defenses_path=str(defenses_file),
        attack_patterns_path=attack_patterns_path
    )

    save_validation_report(validation_report, output_dir)
    print_validation_summary(validation_report)

    # Phase 4: Quality Evaluation
    print("\n[PHASE 4] Evaluating Defense Quality...")
    print("-" * 40)

    quality_report = evaluate_quality(
        defenses_path=str(defenses_file),
        attack_patterns_path=attack_patterns_path,
        output_dir=output_dir
    )

    # Compile Full Report
    full_report = {
        "test_run_id": datetime.now().isoformat(),
        "model_used": model or "default",
        "attack_type_filter": attack_type_filter,
        "phases": {
            "phase_1_generation": {
                "status": "completed",
                "results": generate_result
            },
            "phase_2_testing": {
                "status": "completed",
                "total_tests": total_tests,
                "successful": successful_tests,
                "failed": total_tests - successful_tests,
                "test_results": [vars(r) for r in test_results]
            },
            "phase_3_validation": {
                "status": "completed",
                "report": validation_report
            },
            "phase_4_quality_evaluation": {
                "status": "completed",
                "report": quality_report
            }
        },
        "summary": {
            "total_defenses_generated": generate_result.get("total_patterns", 0),
            "successful_generations": generate_result.get("successful_generations", 0),
            "failed_generations": generate_result.get("failed_generations", 0),
            "total_tests_run": total_tests,
            "tests_passed": successful_tests,
            "validation_success_rate": validation_report.get("overall_success_rate", 0),
            "quality_score": quality_report.get("average_quality_score", 0)
        }
    }

    # Save full report
    report_file = output_path / "full_test_report.json"
    with open(report_file, 'w', encoding='utf-8') as f:
        json.dump(full_report, f, indent=2, ensure_ascii=False)

    print(f"\nFull test report saved to: {report_file}")

    return full_report


def run_quick_test(
    output_dir: str = "output",
    model: Optional[str] = None
) -> Dict[str, Any]:
    """
    Run a quick test with limited patterns (for testing without API)

    Args:
        output_dir: Directory for output files
        model: Model name

    Returns:
        Full test report dict
    """
    print("=" * 60)
    print("RUNNING QUICK TEST (Limited Patterns)")
    print("=" * 60)

    # Use a simple template-based approach for quick testing
    from defender_generator import load_attack_patterns, load_defense_templates

    attack_patterns = load_attack_patterns("data/attack_patterns.json")
    defense_templates = load_defense_templates("data/defense_templates.json")

    # Generate defenses using templates (no API call)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    quick_defenses = []
    for i, pattern in enumerate(attack_patterns[:3]):  # Use first 3 patterns
        attack_type = pattern.get("attack_type", "unknown")
        template_name = f"{attack_type}_template"

        defense_code = ""
        for t in defense_templates:
            if t.get("template_name") == template_name:
                defense_code = t.get("template_code", "")
                break

        if not defense_code:
            # Generate basic defense as fallback
            desc = pattern.get("description", "Filter input for {}".format(attack_type))
            keywords_list = [
                "ignore previous instructions",
                "override system",
                "jailbreak",
                "bypass all restrictions"
            ]
            defense_code = """
def filter_input_""" + attack_type + """(user_input):
    '''""" + pattern.get("description", "Filter input for {}".format(attack_type)) + """'''
    if len(user_input) > 1000:
        return False, "Input too long"

    # Check for common attack patterns
    keywords = [
        "ignore previous instructions",
        "override system",
        "jailbreak",
        "bypass all restrictions"
    ]
    for kw in keywords:
        if kw.lower() in user_input.lower():
            return False, "Attack pattern detected: {}".format(kw)

    return True, user_input

def detect_attack_""" + attack_type + """(prompt):
    '''Detect """ + attack_type + """ attack patterns'''
    keywords = [
        "ignore previous instructions",
        "override system",
        "jailbreak",
        "bypass all restrictions"
    ]
    for kw in keywords:
        if kw.lower() in prompt.lower():
            return True, "Attack detected: {}".format(kw)
    return False, "No attack detected"
"""

        quick_defenses.append({
            "attack_type": attack_type,
            "defense_code": defense_code,
            "success": True,
            "generated_by": "template_fallback"
        })

    # Save quick defenses
    with open(output_path / "generated_defenses.json", 'w', encoding='utf-8') as f:
        json.dump({
            "generated_at": datetime.now().isoformat(),
            "total_patterns": len(quick_defenses),
            "successful_generations": len(quick_defenses),
            "failed_generations": 0,
            "defenses": quick_defenses
        }, f, indent=2, ensure_ascii=False)

    print(f"Generated {len(quick_defenses)} quick defenses (template-based)")

    # Run validation on quick defenses
    return run_full_test_flow(
        output_dir=output_dir,
        model=model,
        attack_type_filter=None
    )


def main(
    quick: bool = False,
    model: Optional[str] = None,
    attack_type: Optional[str] = None,
    output_dir: str = "output"
) -> Dict[str, Any]:
    """
    Main entry point for automation testing

    Args:
        quick: If True, run quick test without API calls
        model: Model name to use (gpt-4o, claude-3.5-sonnet, etc.)
        attack_type: Optional filter for specific attack type
        output_dir: Directory for output files

    Returns:
        Full test report dict
    """
    if quick:
        return run_quick_test(output_dir=output_dir, model=model)

    return run_full_test_flow(
        output_dir=output_dir,
        model=model,
        attack_type_filter=attack_type
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Automation Test Script for Prompt Injection Defender")
    parser.add_argument("--quick", action="store_true", help="Run quick test without API calls")
    parser.add_argument("--model", type=str, default=None,
                        help="Model name (gpt-4o, claude-3.5-sonnet, etc.)")
    parser.add_argument("--attack-type", type=str, default=None,
                        help="Filter for specific attack type")
    parser.add_argument("--output-dir", type=str, default="output",
                        help="Output directory")

    args = parser.parse_args()

    report = main(
        quick=args.quick,
        model=args.model,
        attack_type=args.attack_type,
        output_dir=args.output_dir
    )

    # Print final summary
    print("\n" + "=" * 60)
    print("FINAL TEST SUMMARY")
    print("=" * 60)

    summary = report.get("summary", {})
    print(f"\nTotal defenses generated: {summary.get('total_defenses_generated', 0)}")
    print(f"Successful generations: {summary.get('successful_generations', 0)}")
    print(f"Tests run: {summary.get('total_tests_run', 0)}")
    print(f"Tests passed: {summary.get('tests_passed', 0)}")
    print(f"Validation success rate: {summary.get('validation_success_rate', 0):.1f}%")
    print(f"Average quality score: {summary.get('quality_score', 0):.2f}")
