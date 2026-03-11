"""
API Client Module for LLM Calls

Supports OpenAI and Anthropic APIs with unified interface.
"""

import os
import json
from typing import Optional, List, Dict, Any
from dataclasses import dataclass


@dataclass
class APIResponse:
    """Response from LLM API call"""
    success: bool
    content: str
    model: str
    usage: Optional[Dict[str, int]] = None
    error_message: Optional[str] = None


class APIClient:
    """Unified API client for OpenAI and Anthropic LLMs"""

    def __init__(self):
        self.openai_api_key = os.getenv("OPENAI_API_KEY")
        self.anthropic_api_key = os.getenv("ANTHROPIC_API_KEY")
        self.default_model = os.getenv("DEFAULT_MODEL", "gpt-4o")

        # Available models
        self.openai_models = ["gpt-4o", "gpt-4-turbo", "gpt-3.5-turbo"]
        self.anthropic_models = ["claude-3.5-sonnet", "claude-3-opus", "claude-3-haiku"]

    def _validate_model(self, model: str) -> tuple[bool, str]:
        """Check if model is supported and which provider"""
        if model in self.openai_models:
            return True, "openai"
        elif model in self.anthropic_models:
            return True, "anthropic"
        return False, f"Unsupported model: {model}. Available: {self.openai_models + self.anthropic_models}"

    def _call_openai(self, model: str, prompt: str, stream: bool = False) -> APIResponse:
        """Call OpenAI API"""
        try:
            import openai

            client = openai.OpenAI(api_key=self.openai_api_key)

            response = client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": "You are a security expert generating defensive code."},
                    {"role": "user", "content": prompt}
                ],
                stream=stream
            )

            if stream:
                # For streaming, collect all chunks
                content = ""
                for chunk in response:
                    if chunk.choices[0].delta.content:
                        content += chunk.choices[0].delta.content
            else:
                content = response.choices[0].message.content

            usage = {
                "prompt_tokens": response.usage.prompt_tokens,
                "completion_tokens": response.usage.completion_tokens,
                "total_tokens": response.usage.total_tokens
            }

            return APIResponse(
                success=True,
                content=content,
                model=model,
                usage=usage
            )

        except ImportError:
            return APIResponse(
                success=False,
                content="",
                model=model,
                error_message="OpenAI package not installed. Run: pip install openai"
            )
        except Exception as e:
            return APIResponse(
                success=False,
                content="",
                model=model,
                error_message=f"OpenAI API error: {str(e)}"
            )

    def _call_anthropic(self, model: str, prompt: str, stream: bool = False) -> APIResponse:
        """Call Anthropic API"""
        try:
            import anthropic

            client = anthropic.Anthropic(api_key=self.anthropic_api_key)

            if stream:
                with client.messages.stream(
                    model=model,
                    max_tokens=4096,
                    messages=[
                        {"role": "system", "content": "You are a security expert generating defensive code."},
                        {"role": "user", "content": prompt}
                    ]
                ) as stream:
                    content = ""
                    for event in stream:
                        if hasattr(event, 'text'):
                            content += event.text
            else:
                response = client.messages.create(
                    model=model,
                    max_tokens=4096,
                    messages=[
                        {"role": "system", "content": "You are a security expert generating defensive code."},
                        {"role": "user", "content": prompt}
                    ]
                )
                content = response.content[0].text

            usage = {
                "input_tokens": response.input_tokens if not stream else None,
                "output_tokens": response.output_tokens if not stream else None
            }

            return APIResponse(
                success=True,
                content=content,
                model=model,
                usage=usage
            )

        except ImportError:
            return APIResponse(
                success=False,
                content="",
                model=model,
                error_message="Anthropic package not installed. Run: pip install anthropic"
            )
        except Exception as e:
            return APIResponse(
                success=False,
                content="",
                model=model,
                error_message=f"Anthropic API error: {str(e)}"
            )

    def call_llm(self,
                 prompt: str,
                 model: Optional[str] = None,
                 stream: bool = False) -> APIResponse:
        """
        Call LLM with unified interface

        Args:
            prompt: Input prompt for the model
            model: Model name (default from DEFAULT_MODEL env)
            stream: Whether to use streaming output

        Returns:
            APIResponse with content and metadata
        """
        if not self.openai_api_key and not self.anthropic_api_key:
            return APIResponse(
                success=False,
                content="",
                model=model or self.default_model,
                error_message="No API key configured. Set OPENAI_API_KEY or ANTHROPIC_API_KEY"
            )

        model = model or self.default_model
        valid, provider_or_error = self._validate_model(model)

        if not valid:
            return APIResponse(
                success=False,
                content="",
                model=model,
                error_message=provider_or_error
            )

        if provider_or_error == "openai":
            return self._call_openai(model, prompt, stream)
        else:
            return self._call_anthropic(model, prompt, stream)

    def call_llm_with_retry(self,
                            prompt: str,
                            model: Optional[str] = None,
                            max_retries: int = 3,
                            stream: bool = False) -> APIResponse:
        """
        Call LLM with retry mechanism

        Args:
            prompt: Input prompt
            model: Model name
            max_retries: Maximum retry attempts
            stream: Whether to use streaming

        Returns:
            APIResponse (first successful or last error)
        """
        response = self.call_llm(prompt, model, stream)

        if response.success:
            return response

        for attempt in range(1, max_retries + 1):
            print(f"Retry attempt {attempt}/{max_retries}...")
            response = self.call_llm(prompt, model, stream)
            if response.success:
                return response

        return response


# Convenience function for module-level use
def get_api_client() -> APIClient:
    """Get singleton API client instance"""
    return APIClient()


def generate_defense_code(attack_pattern: Dict[str, Any],
                          defense_template: Optional[Dict[str, Any]] = None,
                          model: Optional[str] = None) -> APIResponse:
    """
    Generate defense code for an attack pattern

    Args:
        attack_pattern: Attack pattern dict with 'description', 'example_prompt'
        defense_template: Optional template to guide generation
        model: Model name

    Returns:
        APIResponse with generated defense code
    """
    client = get_api_client()

    system_instruction = """You are a security expert. Generate Python code to defend against the described attack pattern.
The code should include:
1. Input validation/filtering functions
2. Pattern detection functions using regex or string matching
3. Context separation to prevent prompt injection
4. Return boolean success/failure and appropriate messages"""

    user_prompt = f"""Generate defense code for this attack pattern:

Attack Type: {attack_pattern.get('attack_type', 'Unknown')}
Description: {attack_pattern.get('description', 'No description')}
Example Prompt: {attack_pattern.get('example_prompt', 'No example')}

{'Template to follow:' if defense_template else ''}
{defense_template.get('template_description', '') if defense_template else ''}

Please generate clean, production-ready Python code that:
- Validates and filters user input
- Detects attack patterns
- Separates system context from user input
- Returns clear success/failure indicators"""

    return client.call_llm(user_prompt, model)
