"""应用配置 — 基于 Pydantic v2，从 config.yaml 加载。

配置文件结构参照 config.yaml.example：
  llm:        本地模型连接配置（Ollama 的 OpenAI 兼容接口）
  generation: 温度、Top-P、max_tokens 等生成参数
  policy:     脱敏策略文件路径
"""

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from inherit.utils.path import get_prj_root

_DEFAULT_CONFIG_PATH: Path = get_prj_root() / "config.yaml"


class LLMConfig(BaseModel):
	"""LLM 连接配置 — 默认指向本地 Ollama。"""

	model_config = ConfigDict(extra="forbid", validate_assignment=True)

	provider: str = Field(default="ollama", description="模型提供商（本地默认 ollama）")
	base_url: str = Field(default="http://localhost:11434/v1", description="API 基础地址")
	model: str = Field(default="qwen3.5:4b", description="模型名称")
	api_key_env: str = Field(default="ollama", description="API 密钥或环境变量名（本地模型随便填）")
	enabled: bool = Field(default=False, description="是否启用本地模型识别（默认关闭，用 --llm 开启）")


class GenerationConfig(BaseModel):
	"""生成参数配置 — 控制 LLM 输出的随机性、长度。"""

	model_config = ConfigDict(extra="forbid", validate_assignment=True)

	temperature: float | None = Field(default=0.2, ge=0.0, le=2.0, description="温度（0-2），越高越随机")
	top_p: float | None = Field(default=0.9, ge=0.0, le=1.0, description="核采样阈值")
	max_tokens: int | None = Field(default=1024, ge=1, description="最大输出 token 数")


class PolicyConfig(BaseModel):
	"""策略配置 — 脱敏策略 YAML 文件路径（相对项目根目录）。"""

	model_config = ConfigDict(extra="forbid", validate_assignment=True)

	path: str = Field(default="policies.yaml", description="策略文件路径")


class Config(BaseModel):
	"""应用根配置模型 — 聚合 llm / generation / policy 子配置。"""

	model_config = ConfigDict(extra="forbid", validate_assignment=True)

	llm: LLMConfig
	generation: GenerationConfig
	policy: PolicyConfig = Field(default_factory=PolicyConfig)

	@classmethod
	def from_yaml(cls, path: str | Path | None = None) -> "Config":
		"""从 YAML 配置文件加载，默认读取项目根目录的 config.yaml。"""
		path = Path(path) if path else _DEFAULT_CONFIG_PATH
		if not path.exists():
			raise FileNotFoundError(
				f"配置文件不存在：{path}\n"
				"请复制 config.yaml.example 为 config.yaml 后再运行。"
			)
		with open(path, encoding="utf-8") as f:
			raw: dict = yaml.safe_load(f)
		return cls.model_validate(raw)
