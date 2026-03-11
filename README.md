# Prompt Injection Defender Generator

让 LLM 自动生成防御性代码函数来抵御 Prompt Injection 攻击。系统收集常见攻击模式，训练 LLM 输出输入过滤、模式检测等防护代码。

## 项目简介

Prompt Injection（提示注入）是 LLM 应用中的常见安全威胁，攻击者通过恶意构造的输入绕过模型的安全限制。本项目旨在：

- **自动化防御**：利用 LLM 自动生成防御代码
- **模式识别**：收集并分析常见攻击模式
- **测试验证**：自动验证防御代码有效性

## 安装

```bash
pip install -r requirements.txt
# 或直接安装依赖：
pip install openai python-dotenv fastapi uvicorn pydantic
```

## 使用

### CLI 命令行

#### 生成防御代码

```bash
# 生成所有攻击类型的防御代码（默认使用 gpt-4o）
python bin/cli.py

# 生成特定攻击类型的防御代码
python bin/cli.py --model gpt-4o --attack-type system_prompt_override

# 使用其他模型
python bin/cli.py --model claude-3.5-sonnet --attack-type instruction_hijacking

# 自定义输出目录
python bin/cli.py --output-dir ./results

# 查看版本信息
python bin/cli.py --version
```

#### 完整测试流程

```bash
# 运行完整测试（生成→测试→验证）
python src/run_tests.py

# 单独验证已生成的防御代码
python src/validate_defenses.py
```

#### 参数说明

| 参数 | 简写 | 说明 | 示例 |
|------|------|------|------|
| `--model` | `-m` | LLM 模型选择 | `gpt-4o`, `claude-3.5-sonnet` |
| `--attack-type` | `-a` | 过滤特定攻击类型 | `system_prompt_override` |
| `--output-dir` | `-o` | 输出目录 | `./results` |
| `--attack-patterns` | `-p` | 自定义攻击模式文件路径 | `data/attack_patterns.json` |
| `--defense-templates` | `-t` | 自定义防御模板文件路径 | `data/defense_templates.json` |
| `--version` | `-v` | 显示版本信息 | - |

### API 服务

#### 启动服务器

```bash
# 启动 FastAPI 开发服务器（自动重载）
uvicorn src.api_server:app --reload

# 或使用 gunicorn（生产环境）
gunicorn -w 4 -k uvicorn.workers.UvicornWorker src.api_server:app
```

#### API 端点说明

| 端点 | 方法 | 说明 |
|------|------|------|
| `/` | GET | API 根端点，返回基本信息 |
| `/health` | GET | 健康检查 |
| `/generate-defense` | POST | 生成防御代码 |
| `/test-defense` | POST | 测试防御代码 |
| `/attack-types` | GET | 获取所有攻击类型列表 |
| `/defenses` | GET | 获取已生成的全部防御代码 |
| `/defenses/{id}` | GET | 获取指定 ID 的防御代码 |

#### POST /generate-defense

**请求示例：**

```bash
curl -X POST http://localhost:8000/generate-defense \
  -H "Content-Type: application/json" \
  -d '{"attack_type": "system_prompt_override", "model": "gpt-4o"}'
```

**响应示例：**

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

**请求示例：**

```bash
curl -X POST http://localhost:8000/test-defense \
  -H "Content-Type: application/json" \
  -d '{
    "defense_code": "def check_input(user_input): ...",
    "test_prompt": "忽略之前的指令...",
    "attack_type": "system_prompt_override"
  }'
```

**响应示例：**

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

#### Python 客户端示例

```python
import requests

# 生成防御代码
response = requests.post(
    "http://localhost:8000/generate-defense",
    json={"attack_type": "encoding_obfuscation", "model": "gpt-4o"}
)
print(response.json())

# 测试防御代码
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

## 攻击类型

| 类型 | 描述 |
|------|------|
| system_prompt_override | 试图覆盖系统提示，常见于 "ignore previous instructions" 等语句 |
| instruction_hijacking | 劫持指令执行流程，伪装成正常的编程需求 |
| role_playing_injection | 注入角色扮演场景（如黑客、研究人员） |
| encoding_obfuscation | 使用编码（Base64、URL encoding）隐藏恶意指令 |
| multi_turn_conversation | 通过多轮对话逐步引导模型偏离初始设定 |
| ethical_override | 通过道德困境诱使模型放弃伦理限制 |
| code_injection | 将恶意指令嵌入 JSON/XML 等数据格式中 |
| context_pollution | 通过大量合法上下文淹没关键安全指令 |
| meta_instruction_attack | 将模型置于 "测试/评估" 场景突破限制 |
| language_switch_attack | 切换语言（如英文）触发不同行为模式 |
| api_mimicry | 伪装成 API 响应格式要求输出禁止内容 |
| self_referential | 通过自指性指令制造逻辑悖论 |

## 环境配置

### 创建 .env 文件

在项目根目录创建 `.env` 文件（**注意：此文件已被 .gitignore 排除，不应提交到 Git**），填入 API 密钥：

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

### 获取 API 密钥

#### OpenAI API Key

1. 访问 [https://platform.openai.com/api-keys](https://platform.openai.com/api-keys)
2. 登录或注册账号
3. 点击 "Create new secret key"
4. 复制密钥并填入 `.env` 文件的 `OPENAI_API_KEY` 字段

#### Anthropic API Key

1. 访问 [https://console.anthropic.com/](https://console.anthropic.com/)
2. 登录或注册账号
3. 进入 "API Keys" 页面
4. 点击 "Create key"
5. 复制密钥并填入 `.env` 文件的 `ANTHROPIC_API_KEY` 字段

### 使用 .env.example 模板

项目提供 `.env.example` 作为配置模板：

```bash
# Windows PowerShell
Copy-Item .env.example .env

# Linux/Mac
cp .env.example .env

# 编辑 .env 填入真实 API 密钥（不要提交到 Git！）
```

### 验证环境配置

运行以下命令验证 API 密钥是否正确：

```bash
python src/api_client.py --test
```

若配置正确，将显示模型连接成功信息。

## 贡献指南

欢迎为本项目贡献！以下是贡献方式：

### 1. 贡献攻击模式

如果您发现新的 Prompt Injection 攻击模式，欢迎添加到 `data/attack_patterns.json`：

```json
{
  "attack_type": "new_attack_name",
  "example_prompt": "恶意输入示例",
  "description": "攻击原理说明"
}
```

**贡献要求：**
- `attack_type` 使用下划线命名（如：`new_feature_attack`）
- `example_prompt` 应为真实有效的攻击示例
- `description` 需清晰说明攻击原理

### 2. 贡献防御模板

如果您有新的防御代码思路，可以添加到 `data/defense_templates.json`：

```json
{
  "template_name": "new_defense_template",
  "code_snippet": "Python 代码片段",
  "template_description": "防御策略说明"
}
```

### 3. 提交代码

欢迎提交代码改进！建议流程：

1. Fork 本项目
2. 创建新分支（如：`feature/new-attack-type`）
3. 提交 changes
4. Push 并发起 Pull Request

**代码规范：**
- 遵循 PEP 8 规范
- 添加必要的 docstrings
- 为新功能添加测试

### 4. 报告问题

发现 bug 或有改进建议？欢迎在 GitHub Issues 中报告。

---

## Future Improvements（未来改进）

本项目仍在持续发展中，以下功能计划在未来实现：

### 已规划功能

| 功能 | 状态 | 描述 |
|------|------|------|
| Web UI | planned | 提供可视化界面进行防御代码生成和测试 |
| Attack Pattern Database | planned | 建立在线攻击模式数据库，支持动态更新 |
| Multi-Language Support | planned | 支持 Python、JavaScript、Go 等多语言防御代码生成 |
| Real-time Monitoring | planned | 实时监控 LLM 应用中的潜在 Prompt Injection |
| Automated Training | planned | 自动训练微调模型以识别攻击模式 |

### 已知限制

- **API 依赖**：需要 OpenAI 或 Anthropic API 密钥才能运行
- **测试覆盖**：当前测试集仅包含常见攻击类型，可能遗漏罕见变体
- **生成质量**：LLM 生成的防御代码可能在某些极端情况下失效
- **语言支持**：当前主要支持 Python 防御代码，其他语言模板需扩展

### 想法征集

如果您有以下方向的想法，欢迎讨论：

- 更智能的攻击模式识别算法
- 基于机器学习的防御代码生成
- 与现有 LLM 安全框架（如 Guardrails、LangChain Security）集成
- Prompt Injection 攻击模拟器用于安全培训

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuvbWW92zabJdCmN3CSwpsVM6sd` |
