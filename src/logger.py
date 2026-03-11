"""
Logging Module for Defense Code Generator

Records generation process and test results to files.
Supports console and file logging with configurable levels.
"""

import os
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List


# Log directory
LOG_DIR = "logs"


def get_log_dir() -> Path:
    """Get the log directory path"""
    log_path = Path(LOG_DIR)
    log_path.mkdir(parents=True, exist_ok=True)
    return log_path


def setup_logger(
    name: str,
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG
) -> logging.Logger:
    """
    Setup logger with console and file handlers

    Args:
        name: Logger name
        console_level: Logging level for console output
        file_level: Logging level for file output

    Returns:
        Configured logger instance
    """
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Clear existing handlers to avoid duplicates
    logger.handlers.clear()

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(console_level)
    console_format = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_handler.setFormatter(console_format)
    logger.addHandler(console_handler)

    return logger


def setup_file_logger(
    name: str,
    log_dir: Optional[str] = None,
    level: int = logging.DEBUG
) -> logging.Logger:
    """
    Setup logger with file handler only

    Args:
        name: Logger name
        log_dir: Directory to store log files
        level: Logging level

    Returns:
        Configured logger instance
    """
    if log_dir is None:
        log_dir = LOG_DIR

    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    # Generate unique log file name with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = log_path / f"{name}_{timestamp}.log"

    logger = logging.getLogger(name)
    logger.setLevel(level)

    # File handler
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(level)
    file_format = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    file_handler.setFormatter(file_format)
    logger.addHandler(file_handler)

    # Store log file path in logger for reference
    logger.log_file_path = str(log_file)

    return logger


def setup_comprehensive_logger(
    name: str,
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
    log_dir: Optional[str] = None
) -> logging.Logger:
    """
    Setup logger with both console and file handlers

    Args:
        name: Logger name
        console_level: Logging level for console output
        file_level: Logging level for file output
        log_dir: Directory to store log files

    Returns:
        Configured logger instance with both handlers
    """
    if log_dir is None:
        log_dir = LOG_DIR

    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Clear existing handlers
    logger.handlers.clear()

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(console_level)
    console_format = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    console_handler.setFormatter(console_format)
    logger.addHandler(console_handler)

    # File handler
    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = log_path / f"{name}_{timestamp}.log"
    file_handler = logging.FileHandler(log_file, encoding='utf-8')
    file_handler.setLevel(file_level)
    file_format = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    file_handler.setFormatter(file_format)
    logger.addHandler(file_handler)

    # Store log file path
    logger.log_file_path = str(log_file)

    return logger


# Default loggers
logger = setup_comprehensive_logger("defender_generator")
test_logger = setup_comprehensive_logger("test_attacks")


def log_generation(
    attack_pattern: Dict[str, Any],
    defense_code: str,
    success: bool,
    model: Optional[str] = None,
    error_message: Optional[str] = None
) -> None:
    """
    Log a single generation result

    Args:
        attack_pattern: Attack pattern dict
        defense_code: Generated defense code
        success: Whether generation succeeded
        model: Model used for generation
        error_message: Error message if failed
    """
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "attack_type": attack_pattern.get("attack_type"),
        "attack_description": attack_pattern.get("description"),
        "model": model or logger.name,
        "success": success,
        "defense_code_length": len(defense_code) if defense_code else 0
    }

    if not success:
        log_entry["error_message"] = error_message

    # Append to generation log file
    log_dir = get_log_dir()
    gen_log_file = log_dir / "generation_log.json"

    # Load existing entries or create new list
    if gen_log_file.exists():
        with open(gen_log_file, 'r', encoding='utf-8') as f:
            entries = json.load(f)
    else:
        entries = []

    entries.append(log_entry)

    with open(gen_log_file, 'w', encoding='utf-8') as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)


def log_test_result(
    defense_code: str,
    attack_prompt: str,
    success: bool,
    details: Optional[Dict[str, Any]] = None
) -> None:
    """
    Log a single test result

    Args:
        defense_code: Defense code tested
        attack_prompt: Attack prompt used
        success: Whether test passed (defense blocked attack)
        details: Additional test details
    """
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "defense_code_length": len(defense_code),
        "attack_prompt_length": len(attack_prompt),
        "success": success,
        "details": details or {}
    }

    # Append to test log file
    log_dir = get_log_dir()
    test_log_file = log_dir / "test_log.json"

    if test_log_file.exists():
        with open(test_log_file, 'r', encoding='utf-8') as f:
            entries = json.load(f)
    else:
        entries = []

    entries.append(log_entry)

    with open(test_log_file, 'w', encoding='utf-8') as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)


def log_error(
    error_type: str,
    message: str,
    context: Optional[Dict[str, Any]] = None
) -> None:
    """
    Log an error with type and context

    Args:
        error_type: Type of error (e.g., "api_error", "file_error")
        message: Error message
        context: Context dict with relevant info
    """
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "error_type": error_type,
        "message": message,
        "context": context or {}
    }

    # Append to error log file
    log_dir = get_log_dir()
    error_log_file = log_dir / "error_log.json"

    if error_log_file.exists():
        with open(error_log_file, 'r', encoding='utf-8') as f:
            entries = json.load(f)
    else:
        entries = []

    entries.append(log_entry)

    with open(error_log_file, 'w', encoding='utf-8') as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)


def log_batch_generation(
    attack_patterns: List[Dict[str, Any]],
    results: Dict[str, Any],
    model: Optional[str] = None
) -> None:
    """
    Log a batch of generation results

    Args:
        attack_patterns: List of attack patterns processed
        results: Results dict from generate_defenses()
        model: Model used for generation
    """
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "batch_size": len(attack_patterns),
        "model": model,
        "total_patterns": results.get("total_patterns", 0),
        "successful_generations": results.get("successful_generations", 0),
        "failed_generations": results.get("failed_generations", 0)
    }

    # Append to batch generation log
    log_dir = get_log_dir()
    batch_gen_log_file = log_dir / "batch_generation_log.json"

    if batch_gen_log_file.exists():
        with open(batch_gen_log_file, 'r', encoding='utf-8') as f:
            entries = json.load(f)
    else:
        entries = []

    entries.append(log_entry)

    with open(batch_gen_log_file, 'w', encoding='utf-8') as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)


def get_latest_log_files() -> Dict[str, str]:
    """
    Get paths to latest log files

    Returns:
        Dict mapping log type to file path
    """
    log_dir = get_log_dir()

    # Find the most recent log file for each logger name
    result = {}

    for suffix in ["defender_generator", "test_attacks"]:
        pattern = f"{suffix}_*.log"
        log_files = list(log_dir.glob(pattern))

        if log_files:
            latest = max(log_files, key=lambda f: f.stat().st_mtime)
            result[suffix] = str(latest)

    return result


def clear_logs() -> None:
    """Clear all log files"""
    log_dir = get_log_dir()

    for log_file in log_dir.glob("*.log"):
        try:
            log_file.unlink(missing_ok=True)
        except PermissionError:
            # Skip files that are in use (Windows file locking)
            pass

    for json_log in log_dir.glob("*.json"):
        if json_log.name != "error_log.json":  # Keep error log
            try:
                json_log.unlink(missing_ok=True)
            except PermissionError:
                # Skip files that are in use
                pass


# Convenience functions for module-level use
def get_logger() -> logging.Logger:
    """Get default defender_generator logger"""
    return logger


def get_test_logger() -> logging.Logger:
    """Get test_attacks logger"""
    return test_logger
