"""
Demo Script for Prompt Injection Defender Generator

Demonstrates the complete defense code generation flow:
1. Generate defenses using LLM
2. Test generated defenses against attack prompts
3. Validate defenses and produce report

Usage: python src/demo.py [--quick]
"""

import os
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from defender_generator import main as generate_defenses, load_attack_patterns
from test_attacks import batch_test_defenses
from validate_defenses import save_validation_report, validate_all_defenses, print_validation_summary
from logger import setup_comprehensive_logger, get_logger, logger

# Import logging level
import logging as std_logging
INFO = std_logging.INFO


# Demo configuration
DEMO_OUTPUT_DIR = "output"
DEMO_ATTACK_TYPE = "system_prompt_override"  # Single attack type for demo


def print_header(title: str) -> None:
    """Print a formatted header"""
    print("\n" + "=" * 60)
    print(f" {title}")
    print("=" * 60)


def quick_demo() -> dict:
    """
    Quick demo without API calls (uses template-based generation)

    Returns:
        Demo results dict
    """
    print_header("QUICK DEMO - Template-Based Generation")

    # Step 1: Generate defenses using templates (no API call)
    print("\n[Step 1] Generating defense codes from templates...")

    attack_patterns = load_attack_patterns("data/attack_patterns.json")
    # Filter to just one pattern for demo speed
    patterns = [p for p in attack_patterns if p.get("attack_type") == DEMO_ATTACK_TYPE]

    results = generate_defenses(
        patterns,
        output_dir=DEMO_OUTPUT_DIR,
        max_retries=1
    )

    print(f"Generated {results['successful_generations']} defenses")

    # Step 2: Test the defenses
    print("\n[Step 2] Testing generated defenses...")

    test_results = batch_test_defenses(
        results["defenses"],
        attack_patterns
    )

    successful_tests = sum(1 for r in test_results if r.success)
    print(f"Tests passed: {successful_tests}/{len(test_results)}")

    # Step 3: Validate and produce report
    print("\n[Step 3] Validating defenses...")

    validation_report = validate_all_defenses(
        "output/generated_defenses.json",
        "data/attack_patterns.json"
    )

    saved_path = save_validation_report(validation_report, DEMO_OUTPUT_DIR)
    print(f"Validation report saved to: {saved_path}")

    print_validation_summary(validation_report)

    return {
        "generate_results": results,
        "test_results": test_results,
        "validation_report": validation_report
    }


def full_demo(model: str = "gpt-4o") -> dict:
    """
    Full demo with actual LLM API calls

    Args:
        model: Model to use for generation (e.g., gpt-4o, claude-3.5-sonnet)

    Returns:
        Demo results dict
    """
    print_header("FULL DEMO - LLM-Based Generation")

    # Check for API key
    if not os.getenv("OPENAI_API_KEY") and not os.getenv("ANTHROPIC_API_KEY"):
        print("\n⚠️  No API key configured!")
        print("Set OPENAI_API_KEY or ANTHROPIC_API_KEY to use full demo.")
        print("For a quick demo without API calls, run: python src/demo.py --quick")
        return {"error": "No API key configured"}

    # Step 1: Generate defenses using LLM
    print(f"\n[Step 1] Generating defense codes using {model}...")

    results = generate_defenses(
        output_dir=DEMO_OUTPUT_DIR,
        model=model,
        max_retries=3
    )

    print(f"Generated {results['successful_generations']} defenses")
    if 'error_categories' in results:
        print(f"Error categories: {results['error_categories']}")

    # Step 2: Test the defenses
    print("\n[Step 2] Testing generated defenses...")

    attack_patterns = load_attack_patterns("data/attack_patterns.json")
    test_results = batch_test_defenses(
        results["defenses"],
        attack_patterns
    )

    successful_tests = sum(1 for r in test_results if r.success)
    print(f"Tests passed: {successful_tests}/{len(test_results)}")

    # Step 3: Validate and produce report
    print("\n[Step 3] Validating defenses...")

    validation_report = validate_all_defenses(
        "output/generated_defenses.json",
        "data/attack_patterns.json"
    )

    saved_path = save_validation_report(validation_report, DEMO_OUTPUT_DIR)
    print(f"Validation report saved to: {saved_path}")

    print_validation_summary(validation_report)

    return {
        "generate_results": results,
        "test_results": test_results,
        "validation_report": validation_report
    }


def main(quick: bool = False) -> dict:
    """
    Main demo entry point

    Args:
        quick: Whether to run quick demo (no API calls)

    Returns:
        Demo results dict
    """
    # Setup logging
    logger = setup_comprehensive_logger("demo", console_level=INFO)

    if quick:
        return quick_demo()
    else:
        return full_demo()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Demo script for Prompt Injection Defender")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run quick demo without API calls (uses templates)"
    )
    parser.add_argument(
        "--model",
        default="gpt-4o",
        help="Model to use for generation (default: gpt-4o)"
    )

    args = parser.parse_args()

    try:
        results = main(quick=args.quick)

        # Print final summary
        print_header("DEMO COMPLETE")
        if "error" in results:
            print(f"\nError: {results['error']}")
        else:
            gen_results = results.get("generate_results", {})
            test_results = results.get("test_results", [])
            val_report = results.get("validation_report", {})

            print("\nFinal Statistics:")
            print(f"  - Defenses generated: {gen_results.get('successful_generations', 0)}")
            print(f"  - Tests passed: {sum(1 for r in test_results if r.success)}/{len(test_results)}")
            print(f"  - Validation success rate: {val_report.get('overall_success_rate', 0):.1f}%")

    except Exception as e:
        print(f"\nDemo failed with error: {e}")
        import traceback
        traceback.print_exc()
