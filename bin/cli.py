#!/usr/bin/env python3
"""
CLI Entry Point for Prompt Injection Defender Generator

Supports command-line arguments for model selection, attack type filtering,
and output directory configuration.
"""

import argparse
import sys
import os

# Add src directory to path for imports
src_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'src')
sys.path.insert(0, src_dir)

import defender_generator
import test_attacks
import validate_defenses

main = defender_generator.main
run_generator = defender_generator.run_generator


def get_version() -> str:
    """Return version string"""
    return "1.0.0"


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser with all supported options"""
    parser = argparse.ArgumentParser(
        prog="prompt-injection-defender",
        description="Generate defensive code to抵御 Prompt Injection 攻击",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                         # Run with default settings
  %(prog)s --model gpt-4o          # Use specific model
  %(prog)s --attack-type system_prompt_override  # Filter by attack type
  %(prog)s --output-dir ./results  # Custom output directory
  %(prog)s --help                  # Show this help message
"""
    )

    parser.add_argument(
        "--model",
        "-m",
        choices=["gpt-4o", "gpt-4-turbo", "gpt-3.5-turbo",
                 "claude-3.5-sonnet", "claude-3-opus", "claude-3-haiku"],
        default=None,
        help="LLM model to use (default: gpt-4o or from DEFAULT_MODEL env)"
    )

    parser.add_argument(
        "--attack-type",
        "-a",
        type=str,
        default=None,
        help="Filter by specific attack type (e.g., system_prompt_override, instruction_hijacking)"
    )

    parser.add_argument(
        "--output-dir",
        "-o",
        type=str,
        default="output",
        help="Output directory for generated defenses (default: output)"
    )

    parser.add_argument(
        "--attack-patterns",
        "-p",
        type=str,
        default=None,
        help="Path to attack patterns JSON file (default: data/attack_patterns.json)"
    )

    parser.add_argument(
        "--defense-templates",
        "-t",
        type=str,
        default=None,
        help="Path to defense templates JSON file (default: data/defense_templates.json)"
    )

    # Note: --help/-h are automatically provided by argparse

    parser.add_argument(
        "--version",
        "-v",
        action="store_true",
        help="Show version information"
    )

    return parser


def main_cli(args: argparse.Namespace) -> int:
    """Execute CLI command based on parsed arguments"""

    if args.version:
        print(f"prompt-injection-defender v{get_version()}")
        return 0

    # Set environment variables if provided
    if args.model:
        os.environ["DEFAULT_MODEL"] = args.model

    try:
        if args.attack_type:
            # Use filtered generator
            results = run_generator(
                attack_type=args.attack_type,
                output_dir=args.output_dir,
                model=args.model
            )
        else:
            # Use full generator with custom paths
            results = main(
                attack_patterns_path=args.attack_patterns,
                defense_templates_path=args.defense_templates,
                output_dir=args.output_dir,
                model=args.model
            )

        # Print summary
        print("\n=== Generation Summary ===")
        print(f"Total patterns: {results['total_patterns']}")
        print(f"Successful: {results['successful_generations']}")
        print(f"Failed: {results['failed_generations']}")

        return 0 if results["successful_generations"] > 0 else 1

    except FileNotFoundError as e:
        print(f"Error: File not found - {e}")
        return 1
    except Exception as e:
        print(f"Error: {str(e)}")
        return 1


def entry_point():
    """Main entry point for CLI"""
    # Handle --version before parsing (help is auto-provided by argparse)
    if "--version" in sys.argv or "-v" in sys.argv:
        print(f"prompt-injection-defender v{get_version()}")
        sys.exit(0)

    args = create_parser().parse_args()
    exit_code = main_cli(args)
    sys.exit(exit_code)


if __name__ == "__main__":
    entry_point()
