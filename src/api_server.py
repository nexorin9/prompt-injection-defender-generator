"""
FastAPI Server for Prompt Injection Defender

Provides REST API endpoints for defense code generation and testing.
"""

import os
import json
from typing import Dict, Any, Optional
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Body
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel


# Import modules - use explicit path joining for src directory
import sys
src_dir = str(Path(__file__).parent)
sys.path.insert(0, src_dir)

# Direct imports from current directory (src/)
import api_client
import defender_generator
import test_attacks

APIClient = api_client.APIClient
APIResponse = api_client.APIResponse

load_attack_patterns = defender_generator.load_attack_patterns
generate_defenses = defender_generator.generate_defenses
DEFAULT_OUTPUT_DIR = defender_generator.DEFAULT_OUTPUT_DIR

test_attack = test_attacks.test_attack
TestResult = test_attacks.TestResult


# FastAPI app instance
app = FastAPI(
    title="Prompt Injection Defender",
    description="API for generating and testing defense code against Prompt Injection attacks",
    version="1.0.0"
)

# CORS middleware configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Request/Response models
class GenerateDefenseRequest(BaseModel):
    """Request for /generate-defense endpoint"""
    attack_type: Optional[str] = None
    model: Optional[str] = "gpt-4o"
    output_dir: Optional[str] = DEFAULT_OUTPUT_DIR


class GenerateDefenseResponse(BaseModel):
    """Response for /generate-defense endpoint"""
    success: bool
    message: str
    results: Dict[str, Any]


class TestDefenseRequest(BaseModel):
    """Request for /test-defense endpoint"""
    defense_code: str
    test_prompt: str
    attack_type: Optional[str] = None


class TestDefenseResponse(BaseModel):
    """Response for /test-defense endpoint"""
    success: bool
    result: Dict[str, Any]


# Root endpoint
@app.get("/")
async def root():
    """API root endpoint"""
    return {
        "name": "Prompt Injection Defender",
        "version": "1.0.0",
        "description": "Generate and test defense code against Prompt Injection attacks"
    }


# Health check endpoint
@app.get("/health")
async def health():
    """Health check endpoint"""
    return {"status": "healthy"}


# Generate defense endpoint
@app.post("/generate-defense")
async def generate_defense(request: GenerateDefenseRequest):
    """
    Generate defense code for a specific attack type or all patterns

    Args:
        request: GenerateDefenseRequest with parameters

    Returns:
        GenerateDefenseResponse with results
    """
    try:
        # Load attack patterns
        attack_patterns_path = "data/attack_patterns.json"
        if not Path(attack_patterns_path).exists():
            raise HTTPException(
                status_code=500,
                detail=f"Attack patterns file not found: {attack_patterns_path}"
            )

        attack_patterns = load_attack_patterns(attack_patterns_path)

        # Filter by attack type if specified
        if request.attack_type:
            filtered_patterns = [
                p for p in attack_patterns
                if p.get("attack_type") == request.attack_type
            ]
            if not filtered_patterns:
                raise HTTPException(
                    status_code=404,
                    detail=f"Attack type '{request.attack_type}' not found"
                )
            attack_patterns = filtered_patterns

        # Generate defenses using defender_generator
        results = generate_defenses(
            attack_patterns=attack_patterns,
            output_dir=request.output_dir or DEFAULT_OUTPUT_DIR,
            model=request.model
        )

        return GenerateDefenseResponse(
            success=True,
            message=f"Generated {results['successful_generations']} defense codes",
            results={
                "total_patterns": results["total_patterns"],
                "successful": results["successful_generations"],
                "failed": results["failed_generations"],
                "output_file": f"{request.output_dir}/generated_defenses.json"
            }
        )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error generating defenses: {str(e)}"
        )


# Test defense endpoint
@app.post("/test-defense")
async def test_defense(request: TestDefenseRequest):
    """
    Test a defense code against an attack prompt

    Args:
        request: TestDefenseRequest with defense_code and test_prompt

    Returns:
        TestDefenseResponse with test result
    """
    try:
        # Perform the test
        result = test_attack(
            defense_code=request.defense_code,
            attack_prompt=request.test_prompt,
            attack_type=request.attack_type
        )

        return TestDefenseResponse(
            success=result.success,
            result={
                "success": result.success,
                "attack_type": result.attack_type,
                "attack_prompt": result.attack_prompt,
                "detection_method": result.detection_method,
                "details": result.details,
                "error_message": result.error_message
            }
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error testing defense: {str(e)}"
        )


# Get all attack types endpoint
@app.get("/attack-types")
async def get_attack_types():
    """
    Get list of available attack types

    Returns:
        List of attack type names
    """
    try:
        attack_patterns_path = "data/attack_patterns.json"
        if not Path(attack_patterns_path).exists():
            raise HTTPException(
                status_code=500,
                detail=f"Attack patterns file not found: {attack_patterns_path}"
            )

        attack_patterns = load_attack_patterns(attack_patterns_path)
        attack_types = [p.get("attack_type") for p in attack_patterns]

        return {"attack_types": attack_types}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error loading attack types: {str(e)}"
        )


@app.get("/defenses/{defense_id}")
async def get_defense(defense_id: int, output_dir: str = DEFAULT_OUTPUT_DIR):
    """
    Get a specific generated defense code by ID

    Args:
        defense_id: Index of the defense in generated list
        output_dir: Directory containing generated defenses

    Returns:
        Defense code details
    """
    try:
        output_file = Path(output_dir) / "generated_defenses.json"
        if not output_file.exists():
            raise HTTPException(
                status_code=404,
                detail="No defenses generated yet"
            )

        with open(output_file, 'r', encoding='utf-8') as f:
            data = json.load(f)

        defenses = data.get("defenses", [])
        if defense_id < 0 or defense_id >= len(defenses):
            raise HTTPException(
                status_code=404,
                detail=f"Defense with id {defense_id} not found"
            )

        return defenses[defense_id]

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error loading defense: {str(e)}"
        )


# Get generated defenses endpoint
@app.get("/defenses")
async def get_defenses(output_dir: str = DEFAULT_OUTPUT_DIR):
    """
    Get all generated defense codes

    Args:
        output_dir: Directory containing generated defenses

    Returns:
        List of generated defenses
    """
    try:
        output_file = Path(output_dir) / "generated_defenses.json"
        if not output_file.exists():
            return {"defenses": [], "message": "No defenses generated yet"}

        with open(output_file, 'r', encoding='utf-8') as f:
            data = json.load(f)

        return {
            "defenses": data.get("defenses", []),
            "generated_at": data.get("generated_at"),
            "total": len(data.get("defenses", []))
        }

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error loading defenses: {str(e)}"
        )


