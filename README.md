# 敏感信息识别与脱敏智能体（Sensitive Guard Agent）

面向本地文档与表格（`txt` / `md` / `csv`）的敏感数据识别与脱敏智能体：自动识别人名、地址、身份证号、银行卡号、手机号、邮箱，按角色策略决定放行、脱敏、阻断或需审批，并把处理结果写入审计日志，防止敏感内容外流。

> 本项目基于课程实验 16 复习助手（`ch06-review-agent`）改写，复用其 `src/inherit/` 下的 LLM 客户端、工具注册、提示词管理与记忆模块；独立完成了检测器、校验算法、策略引擎、脱敏器、审计与评测模块。

## 功能

- **规则 + 校验检测**：身份证（校验位）、银行卡（Luhn）、手机号、邮箱，纯本地执行，校验位抑制订单号等误报
- **企业敏感信息**：内部密级、财务数据、客户名单、密钥凭证（规则整行保护 + 本地模型语义判断）
- **本地模型检测**：调用本地 Ollama 模型（默认 `qwen3.5:4b`）识别姓名、地址和企业敏感句子，模型不可用时自动降级为规则检测
- **模型可随时切换**：`config.yaml` 改 `base_url/model/api_key_env`，或命令行 `--model`、`--base-url` 覆盖，兼容 Ollama / DeepSeek / Qwen / OpenAI
- **策略引擎**：`policies.yaml` 按角色配置 `allow / mask / block / approve`（分析员对机密需审批、外部请求阻断）
- **脱敏**：按类型掩码（身份证保留前 3 后 4、手机号 138****8000、只保留银行卡后 4 位、企业敏感整行替换为提示）
- **审计日志**：JSONL 持久化，只记录类型/动作/数量/理由，不保存原始敏感值

## 目录结构

```
sensitive-guard-agent/
├── config.yaml.example        # 配置示例（复制为 config.yaml 使用，不提交）
├── policies.yaml              # 脱敏策略（角色 → 动作）
├── requirements.txt
├── README.md
├── prompts/
│   └── agents/redactor/
│       ├── name_detector/     # 姓名/地址识别提示词
│       │   ├── system.j2
│       │   └── detect.j2
│       ├── confidential_detector/  # 企业敏感信息识别提示词
│       │   ├── system.j2
│       │   └── detect.j2
│       └── policy_explainer/  # 合规解释提示词
│           ├── system.j2
│           └── explain.j2
├── data/
│   ├── samples/               # 演示与评测样本（均为虚构数据）
│   │   ├── doc1.txt
│   │   ├── customers.csv
│   │   ├── noise.txt
│   │   └── eval_labels.json
│   └── audit/                 # 运行后生成 audit.jsonl
└── src/
    ├── main.py                # CLI 入口
    ├── config.py              # Pydantic 配置模型
    ├── agents/redactor/
    │   ├── redact_agent.py    # 主编排器：检测 → 策略 → 脱敏/阻断 → 审计
    │   ├── models.py          # 数据模型
    │   ├── detectors.py       # 规则检测（含 CSV 列识别）
    │   ├── validators.py      # 身份证校验位、Luhn 等
    │   ├── llm_detector.py    # 本地模型识别姓名/地址
    │   ├── policy_engine.py   # 策略引擎
    │   ├── masker.py          # 脱敏执行
    │   ├── auditor.py         # 审计日志
    │   └── evaluator.py       # 评测：精确率/召回率/F1
    └── inherit/               # 课程继承代码（未修改）
```

## 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 配置

```bash
cp config.yaml.example config.yaml
```

默认关闭本地模型（纯规则检测，速度快、结果稳定）。需要演示本地模型识别姓名/地址时，确保 Ollama 已启动，然后在命令中加 `--llm`（模型在 CPU 上推理较慢，耐心等待）。

### 3. 运行

在项目根目录执行：

```bash
# 分析员角色：身份证、银行卡、姓名、地址脱敏，手机号邮箱放行
python src/main.py --input data/samples/doc1.txt --role analyst

# 管理员角色：全部放行，仍记审计
python src/main.py --input data/samples/doc1.txt --role admin

# 外部请求：命中身份证等直接阻断
python src/main.py --input data/samples/doc1.txt --role external

# 企业敏感信息：分析员挂起需审批，外部请求直接阻断
python src/main.py --input data/samples/secret.txt --role analyst
python src/main.py --input data/samples/secret.txt --role external

# 处理 CSV 表格
python src/main.py --input data/samples/customers.csv --role analyst

# 启用本地模型识别姓名/地址（确保 Ollama 已启动）
python src/main.py --input data/samples/doc1.txt --role analyst --llm

# 让本地模型生成合规解释
python src/main.py --input data/samples/doc1.txt --role analyst --explain

# 查看审计日志
python src/main.py --audit 10

# 运行评测（规则模式，不需要本地模型）
python src/main.py --eval data/samples/eval_labels.json

# 查看策略中定义的角色
python src/main.py --roles

# 临时切换模型（任意 OpenAI 兼容接口）
python src/main.py --input data/samples/doc1.txt --role analyst --llm --model qwen3.5:4b
```

## 切换模型

默认使用本地 Ollama。要换模型，改 `config.yaml` 里的三项即可：

| 平台 | base_url | model |
|---|---|---|
| Ollama 本地 | `http://localhost:11434/v1` | `qwen3.5:4b` |
| DeepSeek | `https://api.deepseek.com` | `deepseek-chat` |
| Qwen | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| OpenAI | `https://api.openai.com/v1` | `gpt-4o-mini` |

也可以不改文件，直接用 `--model` / `--base-url` 临时覆盖。`config.yaml` 已被 `.gitignore` 排除，不会提交密钥。

## 策略说明

`policies.yaml` 中每个角色可对每种敏感类型指定动作，未列出的类型使用 `default_action`：

| 动作 | 含义 |
|---|---|
| `allow` | 放行，保留原文 |
| `mask` | 脱敏后输出 |
| `block` | 阻断，整个文件不输出 |
| `approve` | 挂起，需人工审批 |

## 评测

`data/samples/eval_labels.json` 为标注样本，`--eval` 会输出按敏感类型和整体的精确率、召回率、F1 以及 TP/FP/FN。`noise.txt` 用于检验是否把订单号、无效号码等误判为敏感信息。

## 安全说明

- 模型默认使用本地 Ollama，敏感原文不出本机
- `config.yaml` 与 `data/audit/*.jsonl` 已在 `.gitignore` 中排除
- 仓库中的样本全部为虚构数据，请勿提交真实客户信息或 API 密钥
