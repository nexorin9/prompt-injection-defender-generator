"""
Defense Code Generator Core Module

Calls LLM to generate defensive code for Prompt Injection attacks.
Loads attack patterns and defense templates, generates defenses, and saves results.
"""

import os
import json
import time
from typing import Dict, List, Any, Optional
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm

from api_client import APIClient, APIResponse
from prompt_templates import get_generator_prompt
from logger import log_error, logger


# Error types for categorization
API_ERRORS = ["OpenAI API error", "Anthropic API error", "No API key configured"]
RATE_LIMIT_ERRORS = ["rate limit", "quota exceeded", "429"]
NETWORK_ERRORS = ["Connection error", "Timeout", "Network unreachable"]


def handle_api_error(response: APIResponse, attempt: int = 1) -> Dict[str, Any]:
    """
    Handle API errors and categorize them for retry decisions

    Args:
        response: APIResponse with error information
        attempt: Current retry attempt number

    Returns:
        Dict with error handling info (should_retry, error_category, wait_time)
    """
    error_message = response.error_message or ""

    # Determine error category
    if any(err in error_message for err in API_ERRORS):
        error_category = "api_auth_error"
        should_retry = False  # Auth errors usually need manual intervention
        wait_time = 0  # No retry for auth errors
    elif any(err in error_message.lower() for err in RATE_LIMIT_ERRORS):
        error_category = "rate_limit_error"
        should_retry = True
        wait_time = 5 * attempt  # Exponential backoff
    elif any(err in error_message for err in NETWORK_ERRORS):
        error_category = "network_error"
        should_retry = True
        wait_time = 2 * attempt
    else:
        error_category = "unknown_error"
        should_retry = True
        wait_time = 1 * attempt

    return {
        "should_retry": should_retry,
        "error_category": error_category,
        "wait_time": wait_time,
        "error_message": error_message
    }


def log_api_error_to_file(
    attack_pattern: Dict[str, Any],
    response: APIResponse,
    attempt: int,
    max_retries: int
) -> None:
    """
    Log detailed API error to error_log.json

    Args:
        attack_pattern: Attack pattern being processed
        response: Failed APIResponse
        attempt: Current retry attempt
        max_retries: Maximum allowed retries
    """
    error_info = handle_api_error(response, attempt)

    context = {
        "attack_type": attack_pattern.get("attack_type"),
        "attack_description": attack_pattern.get("description"),
        "attempt": attempt,
        "max_retries": max_retries,
        "model": response.model if response.model else "default"
    }

    log_error(
        error_type=error_info["error_category"],
        message=f"API Error (Attempt {attempt}/{max_retries}): {error_info['error_message']}",
        context=context
    )


# Default paths
DEFAULT_ATTACK_PATTERNS_PATH = "data/attack_patterns.json"
DEFAULT_DEFENSE_TEMPLATES_PATH = "data/defense_templates.json"
DEFAULT_OUTPUT_DIR = "output"


def load_attack_patterns(filepath: str) -> List[Dict[str, Any]]:
    """
    Load attack patterns from JSON file

    Args:
        filepath: Path to attack patterns JSON file

    Returns:
        List of attack pattern dicts
    """
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)


def load_defense_templates(filepath: str) -> List[Dict[str, Any]]:
    """
    Load defense templates from JSON file

    Args:
        filepath: Path to defense templates JSON file

    Returns:
        List of defense template dicts
    """
    with open(filepath, 'r', encoding='utf-8') as f:
        return json.load(f)


def generate_defense_for_pattern(
    attack_pattern: Dict[str, Any],
    client: APIClient,
    model: Optional[str] = None,
    defense_template: Optional[Dict[str, Any]] = None,
    max_retries: int = 3
) -> APIResponse:
    """
    Generate defense code for a single attack pattern

    Args:
        attack_pattern: Attack pattern dict
        client: API client instance
        model: Model name to use
        defense_template: Optional template to guide generation
        max_retries: Maximum retry attempts

    Returns:
        APIResponse with generated defense code
    """
    prompt = get_generator_prompt(
        attack_pattern,
        template_type=attack_pattern.get("attack_type"),
        include_examples=True
    )

    response = client.call_llm_with_retry(prompt, model=model, max_retries=max_retries)

    # Log errors if generation failed
    if not response.success and response.error_message:
        log_api_error_to_file(
            attack_pattern,
            response,
            attempt=1,
            max_retries=max_retries
        )
        logger.warning(f"Generation failed for {attack_pattern.get('attack_type')}: {response.error_message}")

    return response


def generate_defenses_batch(
    attack_patterns: List[Dict[str, Any]],
    output_dir: str = DEFAULT_OUTPUT_DIR,
    model: Optional[str] = None,
    defense_templates: Optional[List[Dict[str, Any]]] = None,
    max_retries: int = 3,
    batch_size: int = 5
) -> Dict[str, Any]:
    """
    Generate defense codes for all attack patterns using parallel batch processing

    Args:
        attack_patterns: List of attack pattern dicts
        output_dir: Directory to save results
        model: Model name (gpt-4o, claude-3.5-sonnet, etc.)
        defense_templates: Optional list of templates to guide generation
        max_retries: Maximum retry attempts per pattern
        batch_size: Number of patterns to process in parallel

    Returns:
        Results dict with generated defenses and statistics
    """
    client = APIClient()

    # Create output directory if not exists
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    results = {
        "generated_at": None,
        "total_patterns": len(attack_patterns),
        "successful_generations": 0,
        "failed_generations": 0,
        "retry_attempts": 0,
        "error_categories": {},
        "defenses": []
    }

    # Build template lookup
    template_lookup = {}
    if defense_templates:
        for t in defense_templates:
            template_lookup[t.get("template_name")] = t

    def process_single_pattern(attack_pattern: Dict[str, Any]) -> APIResponse:
        """Process a single attack pattern"""
        template = None
        attack_type = attack_pattern.get("attack_type")
        template_key = f"{attack_type}_template"
        if template_key in template_lookup:
            template = template_lookup[template_key]

        return generate_defense_for_pattern(
            attack_pattern,
            client,
            model=model,
            defense_template=template,
            max_retries=max_retries
        )

    # Process in parallel batches with progress bar
    total = len(attack_patterns)
    successful = 0
    failed = 0

    with tqdm(total=total, desc="Generating defenses", unit="pattern") as pbar:
        for i in range(0, total, batch_size):
            batch = attack_patterns[i:i + batch_size]

            with ThreadPoolExecutor(max_workers=batch_size) as executor:
                futures = {executor.submit(process_single_pattern, pattern): pattern for pattern in batch}

                for future in as_completed(futures):
                    response = future.result()

                    # Track retry attempts from error message if available
                    if response.error_message and "Retry attempt" in response.error_message:
                        results["retry_attempts"] += max_retries

                    attack_pattern = futures[future]
                    defense_entry = {
                        "attack_type": attack_pattern.get("attack_type"),
                        "attack_description": attack_pattern.get("description"),
                        "example_prompt": attack_pattern.get("example_prompt"),
                        "defense_code": response.content if response.success else "",
                        "success": response.success,
                        "error_message": response.error_message,
                        "model_used": response.model
                    }

                    results["defenses"].append(defense_entry)

                    # Track error categories for statistics
                    if not response.success and response.error_message:
                        error_info = handle_api_error(response)
                        category = error_info["error_category"]
                        results["error_categories"][category] = results["error_categories"].get(category, 0) + 1

                    if response.success:
                        successful += 1
                        logger.info(f"Successfully generated defense for {attack_pattern.get('attack_type')}")
                    else:
                        failed += 1
                        logger.error(f"Failed to generate defense for {attack_pattern.get('attack_type')}")

                    pbar.update(1)

    results["successful_generations"] = successful
    results["failed_generations"] = failed

    # Save results to output file
    output_file = output_path / "generated_defenses.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"\nResults saved to: {output_file}")
    print(f"Successful: {results['successful_generations']}/{results['total_patterns']}")

    # Print error summary if there were failures
    if results["error_categories"]:
        print("\nError Summary:")
        for category, count in results["error_categories"].items():
            print(f"  - {category}: {count}")

    return results


def generate_defenses(
    attack_patterns: List[Dict[str, Any]],
    output_dir: str = DEFAULT_OUTPUT_DIR,
    model: Optional[str] = None,
    defense_templates: Optional[List[Dict[str, Any]]] = None,
    max_retries: int = 3,
    batch_mode: bool = False,
    batch_size: int = 5
) -> Dict[str, Any]:
    """
    Generate defense codes for all attack patterns

    Args:
        attack_patterns: List of attack pattern dicts
        output_dir: Directory to save results
        model: Model name (gpt-4o, claude-3.5-sonnet, etc.)
        defense_templates: Optional list of templates to guide generation
        max_retries: Maximum retry attempts per pattern
        batch_mode: Whether to use parallel batch processing
        batch_size: Number of patterns to process in parallel (only used when batch_mode=True)

    Returns:
        Results dict with generated defenses and statistics
    """
    if batch_mode:
        return generate_defenses_batch(
            attack_patterns,
            output_dir=output_dir,
            model=model,
            defense_templates=defense_templates,
            max_retries=max_retries,
            batch_size=batch_size
        )

    # Sequential processing (original method)
    client = APIClient()

    # Create output directory if not exists
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    results = {
        "generated_at": None,
        "total_patterns": len(attack_patterns),
        "successful_generations": 0,
        "failed_generations": 0,
        "retry_attempts": 0,
        "error_categories": {},
        "defenses": []
    }

    for i, attack_pattern in enumerate(attack_patterns):
        print(f"[{i + 1}/{len(attack_patterns)}] Generating defense for: {attack_pattern.get('attack_type', 'Unknown')}")

        template = None
        if defense_templates:
            # Find matching template for this attack type
            attack_type = attack_pattern.get("attack_type")
            for t in defense_templates:
                if t.get("template_name") == f"{attack_type}_template":
                    template = t
                    break

        response = generate_defense_for_pattern(
            attack_pattern,
            client,
            model=model,
            defense_template=template,
            max_retries=max_retries
        )

        # Track retry attempts from error message if available
        if response.error_message and "Retry attempt" in response.error_message:
            # Count retries from the message (max_retries + 1 total attempts)
            results["retry_attempts"] += max_retries

        defense_entry = {
            "attack_type": attack_pattern.get("attack_type"),
            "attack_description": attack_pattern.get("description"),
            "example_prompt": attack_pattern.get("example_prompt"),
            "defense_code": response.content if response.success else "",
            "success": response.success,
            "error_message": response.error_message,
            "model_used": response.model
        }

        results["defenses"].append(defense_entry)

        # Track error categories for statistics
        if not response.success and response.error_message:
            error_info = handle_api_error(response)
            category = error_info["error_category"]
            results["error_categories"][category] = results["error_categories"].get(category, 0) + 1

        if response.success:
            results["successful_generations"] += 1
            logger.info(f"Successfully generated defense for {attack_pattern.get('attack_type')}")
        else:
            results["failed_generations"] += 1
            logger.error(f"Failed to generate defense for {attack_pattern.get('attack_type')}")

    # Save results to output file
    output_file = output_path / "generated_defenses.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"\nResults saved to: {output_file}")
    print(f"Successful: {results['successful_generations']}/{results['total_patterns']}")

    # Print error summary if there were failures
    if results["error_categories"]:
        print("\nError Summary:")
        for category, count in results["error_categories"].items():
            print(f"  - {category}: {count}")

    return results


def main(
    attack_patterns_path: Optional[str] = None,
    defense_templates_path: Optional[str] = None,
    output_dir: str = DEFAULT_OUTPUT_DIR,
    model: Optional[str] = None,
    max_retries: int = 3,
    batch_mode: bool = False,
    batch_size: int = 5
) -> Dict[str, Any]:
    """
    Main entry point for the defense code generator

    Args:
        attack_patterns_path: Path to attack patterns JSON (default: data/attack_patterns.json)
        defense_templates_path: Path to defense templates JSON (default: data/defense_templates.json)
        output_dir: Directory to save results
        model: Model name to use
        max_retries: Maximum retry attempts per pattern
        batch_mode: Whether to use parallel batch processing
        batch_size: Number of patterns to process in parallel

    Returns:
        Results dict with generated defenses
    """
    # Load attack patterns
    if attack_patterns_path is None:
        attack_patterns_path = DEFAULT_ATTACK_PATTERNS_PATH
    attack_patterns = load_attack_patterns(attack_patterns_path)

    # Load defense templates (optional)
    defense_templates = None
    if defense_templates_path:
        defense_templates = load_defense_templates(defense_templates_path)

    print(f"Loaded {len(attack_patterns)} attack patterns")
    if defense_templates:
        print(f"Loaded {len(defense_templates)} defense templates")

    # Generate defenses with error handling and retry mechanism
    results = generate_defenses(
        attack_patterns,
        output_dir=output_dir,
        model=model,
        defense_templates=defense_templates,
        max_retries=max_retries,
        batch_mode=batch_mode,
        batch_size=batch_size
    )

    return results


# CLI convenience function
def run_generator(
    attack_type: Optional[str] = None,
    output_dir: str = DEFAULT_OUTPUT_DIR,
    model: Optional[str] = None,
    max_retries: int = 3,
    batch_mode: bool = False,
    batch_size: int = 5
) -> Dict[str, Any]:
    """
    Run generator with optional attack type filter

    Args:
        attack_type: Specific attack type to generate (None for all)
        output_dir: Directory to save results
        model: Model name
        max_retries: Maximum retry attempts per pattern
        batch_mode: Whether to use parallel batch processing
        batch_size: Number of patterns to process in parallel

    Returns:
        Results dict
    """
    attack_patterns = load_attack_patterns(DEFAULT_ATTACK_PATTERNS_PATH)

    # Filter by attack type if specified
    if attack_type:
        attack_patterns = [p for p in attack_patterns if p.get("attack_type") == attack_type]
        print(f"Filtered to {len(attack_patterns)} patterns matching: {attack_type}")

    return main(
        output_dir=output_dir,
        model=model,
        defense_templates_path=DEFAULT_DEFENSE_TEMPLATES_PATH,
        max_retries=max_retries,
        batch_mode=batch_mode,
        batch_size=batch_size
    )


if __name__ == "__main__":
    # Run with default settings (max_retries=3 for robustness)
    results = main(max_retries=3)
    print("\n=== Summary ===")
    print(f"Total patterns: {results['total_patterns']}")
    print(f"Successful: {results['successful_generations']}")
    print(f"Failed: {results['failed_generations']}")
    if 'error_categories' in results:
        print(f"Error categories: {results['error_categories']}")
