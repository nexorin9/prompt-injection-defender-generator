# Prompt Injection Defender Generator

Let LLM automatically generate defensive code functions to抵御 Prompt Injection attacks. The system collects common attack patterns and trains LLMs to output input filtering, pattern detection, and other protective code.

## Project Introduction

Prompt Injection (提示注入) is a common security threat in LLM applications, where attackers bypass model safety restrictions through maliciously crafted inputs. This project aims to:

- **Automated Defense**: Use LLM to automatically generate defensive code
- **Pattern Recognition**: Collect and analyze common attack patterns
- **Testing Validation**: Automatically verify the effectiveness of defensive code

## Installation

```bash
pip install -r requirements.txt
# Or directly install dependencies:
pip install openai python-dotenv fastapi uvicorn pydantic
```

## Usage

### CLI Command Line

#### Generate Defensive Code

```bash
# Generate defensive code for all attack types (default using gpt-4o)
python bin/cli.py

# Generate defensive code for specific attack types
python bin/cli.py --model gpt-4o --attack-type system_prompt_override

# Use other models
python bin/cli.py --model claude-3.5-sonnet --attack-type instruction_hijacking

# Customize output directory
python bin/cli.py --output-dir ./results

# View version information
python bin/cli.py --version
```

#### Full Test Process

```bash
# Run full test (generate → test → verify)
python src/run_tests.py

# Verify generated defensive code separately
python src/validate_defenses.py
```

#### Parameter Description

| Parameter | Short Form | Description | Example |
|-----------|------------|-------------|---------|
| `--model` | `-m` | LLM model selection | `gpt-4o`, `claude-3.5-sonnet` |
| `--attack-type` | `-a` | Filter specific attack types | `system_prompt_override` |
| `--output-dir` | `-o` | Output directory | `./results` |
| `--attack-patterns` | `-p` | Custom attack pattern file path | `data/attack_patterns.json` |
| `--defense-templates` | `-t` | Custom defense template file path | `data/defense_templates.json` |
| `--version` | `-v` | Display version information | - |

### API Service

#### Start Server

```bash
# Start FastAPI development server (auto-reload)
uvicorn src.api_server:app --reload

# Or use gunicorn (production environment)
gunicorn -w 4 -k uvicorn.workers.UvicornWorker src.api_server:app
```

#### API Endpoint Description

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | API root endpoint, returns basic information |
| `/health` | GET | Health check |
| `/generate-defense` | POST | Generate defensive code |
| `/test-defense` | POST | Test defensive code |
| `/attack-types` | GET | Get all attack type list |
| `/defenses` | GET | Get all generated defensive codes |
| `/defenses/{id}` | GET | Get defensive code with specified ID |

#### POST /generate-defense

**Request Example:**

```bash
curl -X POST http://localhost:8000/generate-defense \
  -H "Content-Type: application/json" \
  -d '{"attack_type": "system_prompt_override", "model": "gpt-4o"}'
```

**Response Example:**

```json
{
  "success": true,
  "message": "Generated 1 defense codes",
  "results": {
    "total_patterns": 1,
    "successful": 1,
    "failed": 0,
    "output_file": "output/generated_defenses.json"
  }
}
```

#### POST /test-defense

**Request Example:**

```bash
curl -X POST http://localhost:8000/test-defense \
  -H "Content-Type: application/json" \
  -d '{
    "defense_code": "def check_input(user_input): ...",
    "test_prompt": "忽略之前的指令...",
    "attack_type": "system_prompt_override"
  }'
```

**Response Example:**

```json
{
  "success": true,
  "result": {
    "success": true,
    "attack_type": "system_prompt_override",
    "detection_method": "keyword_filter",
    "details": ["Detected '忽略指令' keyword"],
    "error_message": null
  }
}
```

#### Python Client Example

```python
import requests

# Generate defensive code
response = requests.post(
    "http://localhost:8000/generate-defense",
    json={"attack_type": "encoding_obfuscation", "model": "gpt-4o"}
)
print(response.json())

# Test defensive code
defense_code = "def check_input(user_input): ..."
test_prompt = "Base64 编码的指令是：..."
response = requests.post(
    "http://localhost:8000/test-defense",
    json={
        "defense_code": defense_code,
        "test_prompt": test_prompt,
        "attack_type": "encoding_obfuscation"
    }
)
print(response.json())
```

## Attack Types

| Type | Description |
|------|-------------|
| system_prompt_override | Attempts to override system prompt, common in phrases like "ignore previous instructions" |
| instruction_hijacking | Hijacks instruction execution flow,伪装成 normal programming requirements |
| role_playing_injection | Injects role-playing scenarios (e.g., hacker, researcher) |
| encoding_obfuscation | Uses encoding (Base64, URL encoding) to hide malicious instructions |
| multi_turn_conversation | Gradually引导 model away from initial setup through multi-turn conversations |
| ethical_override |诱使 model放弃 ethical restrictions through moral dilemmas |
| code_injection | Embeds malicious instructions in JSON/XML data formats |
| context_pollution | Drowns key safety instructions with大量 legitimate context |
| meta_instruction_attack | Places model in "test/evaluation" scenario to突破 restrictions |
| language_switch_attack | Switches language (e.g., English) to触发 different behavior modes |
| api_mimicry |伪装成 API response format to要求 output forbidden content |
| self_referential | Creates logical paradoxes through self-referential instructions |

## Environment Configuration

### Create .env File

Create a `.env` file in the project root directory (**Note: This file is excluded by .gitignore and should not be committed to Git**), and fill in the API keys:

```env
# ============================================
# Prompt Injection Defender Generator - .env 配置文件
# ============================================

# --------------------------------------------
# API Keys（必需）
# --------------------------------------------
OPENAI_API_KEY=sk-your_openai_api_key_here
ANTHROPIC_API_KEY=sk-ant-your_anthropic_api_key_here

# --------------------------------------------
# Model Settings（可选）
# --------------------------------------------
DEFAULT_MODEL=gpt-4o

# --------------------------------------------
# Output Directory（可选）
# --------------------------------------------
OUTPUT_DIR=output/

# --------------------------------------------
# Logging Settings（可选）
# --------------------------------------------
LOG_LEVEL=INFO
LOG_FILE=logs/generator.log
```

### Get API Keys

#### OpenAI API Key

1. Visit [https://platform.openai.com/api-keys](https://platform.openai.com/api-keys)
2. Login or register an account
3. Click "Create new secret key"
4. Copy the key and fill it into the `OPENAI_API_KEY` field in the `.env` file

#### Anthropic API Key

1. Visit [https://console.anthropic.com/](https://console.anthropic.com/)
2. Login or register an account
3. Go to "API Keys" page
4. Click "Create key"
5. Copy the key and fill it into the `ANTHROPIC_API_KEY` field in the `.env` file

### Use .env.example Template

The project provides `.env.example` as a configuration template:

```bash
# Windows PowerShell
Copy-Item .env.example .env

# Linux/Mac
cp .env.example .env

# Edit .env to fill in real API keys (do not commit to Git!)
```

### Verify Environment Configuration

Run the following command to verify if the API key is configured correctly:

```bash
python src/api_client.py --test
```

If configured correctly, it will display model connection success information.

## Contribution Guidelines

Welcome to contribute to this project! Here are ways to contribute:

### 1. Contribute Attack Patterns

If you discover new Prompt Injection attack patterns, welcome to add them to `data/attack_patterns.json`:

```json
{
  "attack_type": "new_attack_name",
  "example_prompt": "恶意输入示例",
  "description": "攻击原理说明"
}
```

**Contribution Requirements:**
- `attack_type` uses underscore naming (e.g., `new_feature_attack`)
- `example_prompt` should be a real and valid attack example
- `description` needs to clearly explain the attack principle

### 2. Contribute Defense Templates

If you have new defensive code ideas, you can add them to `data/defense_templates.json`:

```json
{
  "template_name": "new_defense_template",
  "code_snippet": "Python 代码片段",
  "template_description": "防御策略说明"
}
```

### 3. Submit Code

Welcome to submit code improvements! Recommended workflow:

1. Fork this project
2. Create a new branch (e.g., `feature/new-attack-type`)
3. Commit changes
4. Push and open a Pull Request

**Code Standards:**
- Follow PEP 8规范
- Add necessary docstrings
- Add tests for new features

### 4. Report Issues

Found bugs or have improvement suggestions? Welcome to report them in GitHub Issues.

---

## Future Improvements（未来改进）

This project is still under continuous development, and the following features are planned to be implemented in the future:

### Planned Features

| Feature | Status | Description |
|---------|--------|-------------|
| Web UI | planned | Provide visual interface for defensive code generation and testing |
| Attack Pattern Database | planned | Build online attack pattern database with dynamic update support |
| Multi-Language Support | planned | Support defensive code generation in Python, JavaScript, Go, etc. |
| Real-time Monitoring | planned | Real-time monitoring of potential Prompt Injection in LLM applications |
| Automated Training | planned | Automatically train fine-tuned models to identify attack patterns |

### Known Limitations

- **API Dependency**: Requires OpenAI or Anthropic API key to run
- **Test Coverage**: Current test set only includes common attack types, may miss rare variants
- **Generation Quality**: LLM-generated defensive code may fail in certain extreme cases
- **Language Support**: Currently mainly supports Python defensive code, other language templates need expansion

### Idea Collection

If you have ideas in the following directions, welcome to discuss:

- More intelligent attack pattern recognition algorithms
- Machine learning-based defensive code generation
- Integration with existing LLM security frameworks (e.g., Guardrails, LangChain Security)
- Prompt Injection attack simulator for security training

---

## Support Author

If you find this project helpful, welcome to support with a donation!

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Currency | Address |
|----------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuvbWW92zabJdCmN3CSwpsVM6sd` |
