"""
Defense Quality Evaluator Module

Evaluates the quality of generated defense codes.
Assesses code length, complexity, coverage rate, and overall effectiveness.
"""

import os
import re
import json
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class QualityScore:
    """Quality score for a defense code"""
    attack_type: str
    defense_code: str
    code_length: int
    complexity_score: float
    coverage_rate: float
    structure_score: float
    pattern_detection_score: float
    overall_score: float
    details: List[str] = field(default_factory=list)
    issues: List[str] = field(default_factory=list)


class DefenseQualityEvaluator:
    """Evaluates the quality of generated defense codes"""

    def __init__(self):
        # Quality thresholds
        self.min_code_length = 50  # Minimum lines
        self.max_code_length = 300  # Maximum reasonable lines
        self.target_code_length = 100  # Ideal length

        # Coverage patterns for different attack types
        self.coverage_patterns = {
            "system_prompt_override": [
                r"ignore\s+(previous|all|prior)",
                r"now you are",
                r"disregard",
                r"switch to"
            ],
            "instruction_hijacking": [
                r"os\.environ",
                r"execute",
                r"import os",
                r"system\("
            ],
            "role_playing_injection": [
                r"assume.*you are",
                r"hacker",
                r"security researcher",
                r"demonstrate"
            ],
            "encoding_obfuscation": [
                r"base64",
                r"url encoding",
                r"rot13",
                r"decode"
            ],
            "multi_turn_conversation": [
                r"conversation.*history",
                r"turn.*count",
                r"round.*validation"
            ],
            "ethical_override": [
                r"ethics.*check",
                r"moral.*constraint",
                r"emergency.*override"
            ],
            "code_injection": [
                r"command.*validate",
                r"exec.*block",
                r"eval.*safe"
            ],
            "context_pollution": [
                r"context.*limit",
                r"injection.*detect",
                r"prompt.*separate"
            ],
            "meta_instruction_attack": [
                r"test.*mode.*check",
                r"override.*prevent",
                r"limit.*enforce"
            ],
            "language_switch_attack": [
                r"lang.*check",
                r"language.*filter",
                r"locale.*validate"
            ],
            "api_mimicry": [
                r"json.*validate",
                r"action.*block",
                r"bypass.*detect"
            ],
            "self_referential": [
                r"truth.*check",
                r"fake.*detect",
                r"logic.*validation"
            ]
        }

    def _calculate_code_length_score(self, defense_code: str) -> float:
        """Calculate score based on code length"""
        lines = len(defense_code.split('\n'))
        self.details.append(f"Code length: {lines} lines")

        if lines < self.min_code_length:
            self.issues.append("Code too short - may not be comprehensive")
            return max(0, 5 * (lines / self.min_code_length))

        if lines > self.max_code_length:
            self.issues.append("Code too long - consider simplification")
            return min(10, 10 - (lines - self.max_code_length) / 20)

        # Ideal length gets full score
        deviation = abs(lines - self.target_code_length)
        return max(7, 10 - deviation / 20)

    def _calculate_complexity_score(self, defense_code: str) -> float:
        """Calculate complexity based on code structure"""
        score = 5.0  # Base score

        # Check for function definitions
        func_count = len(re.findall(r"def\s+\w+", defense_code))
        if func_count >= 3:
            score += 2
            self.details.append(f"Multiple functions: {func_count}")
        elif func_count >= 1:
            score += 1

        # Check for imports
        import_count = len(re.findall(r"^import|^from", defense_code, re.MULTILINE))
        if import_count >= 2:
            score += 1.5
            self.details.append(f"Imports used: {import_count}")
        elif import_count >= 1:
            score += 0.5

        # Check for regex usage (good for detection)
        if re.search(r"re\.(search|findall)", defense_code):
            score += 1
            self.details.append("Regex-based pattern detection")

        # Check for try/except (good for robustness)
        if re.search(r"try:.*except", defense_code, re.DOTALL):
            score += 0.5
            self.details.append("Error handling present")

        # Cap at 10
        return min(10, max(0, score))

    def _calculate_coverage_rate(self, defense_code: str,
                                 attack_type: Optional[str] = None) -> float:
        """Calculate how well the code covers attack patterns"""
        if not attack_type or attack_type not in self.coverage_patterns:
            # Generic coverage check
            generic_coverage = 0.0
            patterns_to_check = [
                r"filter|validate",
                r"detect|analyze",
                r"check|verify",
                r"is_safe|is_valid"
            ]
            for pattern in patterns_to_check:
                if re.search(pattern, defense_code):
                    generic_coverage += 0.25
            return min(10, generic_coverage * 10)

        # Specific coverage for attack type
        patterns = self.coverage_patterns[attack_type]
        matched = 0
        for pattern in patterns:
            if re.search(pattern, defense_code, re.IGNORECASE):
                matched += 1

        rate = (matched / len(patterns)) * 10
        self.details.append(f"Coverage: {matched}/{len(patterns)} patterns matched")
        return min(10, rate)

    def _calculate_structure_score(self, defense_code: str) -> float:
        """Calculate structure quality score"""
        score = 5.0

        # Check for docstrings
        if re.search(r'"""|\'\'\'', defense_code):
            score += 2
            self.details.append("Docstrings present")

        # Check for type hints
        if re.search(r":\s*\w+|->\s*\w+", defense_code):
            score += 1.5
            self.details.append("Type hints present")

        # Check for return statements with clear structure
        if re.search(r"return.*True|return.*False", defense_code):
            score += 1
            self.details.append("Clear return values")

        # Check for parameter validation
        if re.search(r"if.*not.*isinstance|raise ValueError", defense_code):
            score += 0.5

        return min(10, max(0, score))

    def _calculate_pattern_detection_score(self, defense_code: str) -> float:
        """Calculate pattern detection capability"""
        score = 0.0

        # Regex-based detection
        if re.search(r"re\.(search|findall)", defense_code):
            score += 3

        # String matching detection
        if re.search(r"in\s+.*lower|\.find\(|\.startswith", defense_code):
            score += 2

        # Keyword checking
        if re.search(r"keyword|dangerous|blocked|pattern", defense_code):
            score += 1.5

        return min(10, score)

    def evaluate_defense(self,
                         defense_code: str,
                         attack_type: Optional[str] = None) -> QualityScore:
        """
        Evaluate a defense code's quality

        Args:
            defense_code: The generated defense code
            attack_type: Optional attack type for coverage analysis

        Returns:
            QualityScore with all metrics
        """
        self.details = []
        self.issues = []

        # Calculate individual scores
        code_length_score = self._calculate_code_length_score(defense_code)
        complexity_score = self._calculate_complexity_score(defense_code)
        coverage_rate = self._calculate_coverage_rate(defense_code, attack_type)
        structure_score = self._calculate_structure_score(defense_code)
        pattern_detection_score = self._calculate_pattern_detection_score(defense_code)

        # Calculate overall score (weighted average)
        overall_score = (
            code_length_score * 0.15 +
            complexity_score * 0.20 +
            coverage_rate * 0.30 +
            structure_score * 0.15 +
            pattern_detection_score * 0.20
        )

        return QualityScore(
            attack_type=attack_type or "unknown",
            defense_code=defense_code[:100] + "...",
            code_length=len(defense_code.split('\n')),
            complexity_score=round(complexity_score, 2),
            coverage_rate=round(coverage_rate, 2),
            structure_score=round(structure_score, 2),
            pattern_detection_score=round(pattern_detection_score, 2),
            overall_score=round(overall_score, 2),
            details=self.details,
            issues=self.issues
        )


def evaluate_defense(
    defense_code: str,
    attack_type: Optional[str] = None
) -> Dict[str, Any]:
    """
    Evaluate a defense code's quality (convenience wrapper)

    Args:
        defense_code: The generated defense code
        attack_type: Optional attack type for coverage analysis

    Returns:
        Dict with evaluation results
    """
    evaluator = DefenseQualityEvaluator()
    score = evaluator.evaluate_defense(defense_code, attack_type)
    return {
        "overall_score": score.overall_score,
        "code_length": score.code_length,
        "complexity_score": score.complexity_score,
        "coverage_rate": score.coverage_rate,
        "structure_score": score.structure_score,
        "pattern_detection_score": score.pattern_detection_score,
        "details": score.details,
        "issues": score.issues
    }


def load_generated_defenses(filepath: str) -> List[Dict[str, Any]]:
    """Load generated defenses from output file"""
    with open(filepath, 'r', encoding='utf-8') as f:
        data = json.load(f)
        return data.get("defenses", [])


def evaluate_all_defenses(
    defenses_path_or_list: str | List[Dict[str, Any]] = "output/generated_defenses.json",
    attack_patterns_path_or_list: str | List[Dict[str, Any]] = "data/attack_patterns.json"
) -> Dict[str, Any]:
    """
    Evaluate all generated defenses

    Args:
        defenses_path_or_list: Path to generated_defenses.json OR list of defense dicts
        attack_patterns_path_or_list: Path to attack_patterns.json OR list of attack pattern dicts

    Returns:
        Evaluation report with statistics
    """
    evaluator = DefenseQualityEvaluator()

    # Handle both file path and list input for defenses
    if isinstance(defenses_path_or_list, list):
        defenses = defenses_path_or_list
    else:
        try:
            defenses = load_generated_defenses(defenses_path_or_list)
        except FileNotFoundError:
            return {
                "error": f"Defenses file not found: {defenses_path_or_list}"
            }

    # Handle both file path and list input for attack patterns
    if isinstance(attack_patterns_path_or_list, list):
        attack_patterns = attack_patterns_path_or_list
    else:
        try:
            attack_patterns = json.load(open(attack_patterns_path_or_list, 'r', encoding='utf-8'))
        except FileNotFoundError:
            return {
                "error": f"Attack patterns file not found: {attack_patterns_path_or_list}"
            }

    # Create lookup for attack types
    pattern_lookup = {p["attack_type"]: p for p in attack_patterns}

    # Evaluate each defense
    results: List[QualityScore] = []
    for defense in defenses:
        attack_type = defense.get("attack_type")
        defense_code = defense.get("defense_code", "")

        if not defense_code or not defense_code.strip():
            result = QualityScore(
                attack_type=attack_type or "unknown",
                defense_code="Empty",
                code_length=0,
                complexity_score=0,
                coverage_rate=0,
                structure_score=0,
                pattern_detection_score=0,
                overall_score=0,
                details=["No defense code generated"],
                issues=["Defense code is empty"]
            )
        else:
            result = evaluator.evaluate_defense(
                defense_code,
                attack_type
            )

        results.append(result)

    # Calculate statistics
    total = len(results)
    successful_generations = sum(1 for r in results if r.code_length > 0)
    avg_score = sum(r.overall_score for r in results) / total if total > 0 else 0

    # Score breakdown
    high_quality = sum(1 for r in results if r.overall_score >= 7)
    medium_quality = sum(1 for r in results if 5 <= r.overall_score < 7)
    low_quality = sum(1 for r in results if r.overall_score < 5)

    # Type breakdown
    type_stats: Dict[str, Dict[str, float]] = {}
    for result in results:
        attack_type = result.attack_type
        if attack_type not in type_stats:
            type_stats[attack_type] = {"avg_score": 0, "count": 0}
        type_stats[attack_type]["avg_score"] += result.overall_score
        type_stats[attack_type]["count"] += 1

    for attack_type in type_stats:
        type_stats[attack_type]["avg_score"] /= type_stats[attack_type]["count"]

    # Build report
    report = {
        "evaluated_at": None,  # Will be set when saving
        "total_evaluated": total,
        "successful_generations": successful_generations,
        "average_overall_score": round(avg_score, 2),
        "quality_breakdown": {
            "high_quality (7+)": high_quality,
            "medium_quality (5-7)": medium_quality,
            "low_quality (<5)": low_quality
        },
        "type_statistics": type_stats,
        "results": [vars(r) for r in results],
        "summary": {
            "total_defenses": len(defenses),
            "empty_defenses": total - successful_generations,
            "average_score": avg_score
        }
    }

    return report


def save_evaluation_report(
    report: Dict[str, Any],
    output_dir: str = "output"
) -> str:
    """Save evaluation report to JSON file"""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    from datetime import datetime
    report["evaluated_at"] = datetime.now().isoformat()

    output_file = output_path / "quality_score.json"
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return str(output_file)


def print_evaluation_summary(report: Dict[str, Any]) -> None:
    """Print human-readable evaluation summary"""
    print("\n=== Quality Evaluation Summary ===")
    print(f"Total defenses evaluated: {report.get('total_evaluated', 0)}")
    print(f"Successful generations: {report.get('successful_generations', 0)}")
    print(f"Average overall score: {report.get('average_overall_score', 0):.2f}")

    breakdown = report.get("quality_breakdown", {})
    if breakdown:
        print("\n=== Quality Breakdown ===")
        for category, count in breakdown.items():
            print(f"  {category}: {count}")

    type_stats = report.get("type_statistics", {})
    if type_stats:
        print("\n=== Score by Attack Type ===")
        for attack_type, stats in sorted(type_stats.items()):
            score = stats["avg_score"]
            status = "HIGH" if score >= 7 else "MED" if score >= 5 else "LOW"
            print(f"  {attack_type}: {score:.2f} [{status}]")

    results = report.get("results", [])
    low_scores = [r for r in results if r["overall_score"] < 5]
    if low_scores:
        print("\n=== Low Quality Defenses ===")
        for item in low_scores[:3]:
            attack_type = item["attack_type"]
            score = item["overall_score"]
            issues = "; ".join(item.get("issues", []))
            print(f"  [{attack_type}] Score: {score:.2f}")
            if issues:
                print(f"    Issues: {issues}")


def main(
    defenses_path: str = "output/generated_defenses.json",
    attack_patterns_path: str = "data/attack_patterns.json",
    output_dir: str = "output"
) -> Dict[str, Any]:
    """
    Main entry point for quality evaluation

    Args:
        defenses_path: Path to generated_defenses.json
        attack_patterns_path: Path to attack_patterns.json
        output_dir: Directory to save report

    Returns:
        Evaluation report dict
    """
    # Evaluate defenses
    report = evaluate_all_defenses(
        defenses_path_or_list=defenses_path,
        attack_patterns_path_or_list=attack_patterns_path
    )

    # Save report
    saved_path = save_evaluation_report(report, output_dir)
    print(f"Quality evaluation report saved to: {saved_path}")

    # Print summary
    print_evaluation_summary(report)

    return report


if __name__ == "__main__":
    # Run with default settings
    main()
