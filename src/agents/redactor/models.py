"""敏感信息识别与脱敏智能体 — 数据模型。

定义敏感类型、策略动作、检测结果、策略决策、审计记录与处理结果，
全部基于 Pydantic，便于 JSON 序列化与校验。
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class SensitiveType(str, Enum):
	"""支持的敏感信息类型。"""

	ID_CARD = "id_card"
	BANK_CARD = "bank_card"
	PHONE = "phone"
	EMAIL = "email"
	NAME = "name"
	ADDRESS = "address"
	CONFIDENTIAL = "confidential"


class Action(str, Enum):
	"""策略动作：放行 / 脱敏 / 阻断 / 需审批。"""

	ALLOW = "allow"
	MASK = "mask"
	BLOCK = "block"
	APPROVE = "approve"


class Detection(BaseModel):
	"""一次敏感信息检测结果。"""

	type: SensitiveType = Field(description="敏感信息类型")
	value: str = Field(description="命中的原始文本")
	start: int = Field(description="起始位置（含）")
	end: int = Field(description="结束位置（不含）")
	source: str = Field(default="rule", description="检测来源：rule / llm")
	note: str = Field(default="", description="检测说明")


class PolicyDecision(BaseModel):
	"""一条检测结果对应的策略决策。"""

	type: SensitiveType
	value: str
	start: int
	end: int
	action: Action
	reason: str = ""


class AuditEvent(BaseModel):
	"""审计日志中的聚合事件（同一类型 + 同一动作合并计数）。"""

	type: SensitiveType
	action: Action
	count: int


class AuditRecord(BaseModel):
	"""一次文件处理对应的审计记录（不保存任何原始敏感值）。"""

	timestamp: str
	file: str
	role: str
	blocked: bool
	total: int
	events: list[AuditEvent] = Field(default_factory=list)
	explanation: str = ""


class ProcessResult(BaseModel):
	"""一次文件处理的完整结果。"""

	file: str
	role: str
	detections: list[Detection] = Field(default_factory=list)
	decisions: list[PolicyDecision] = Field(default_factory=list)
	blocked: bool = False
	redacted_text: str | None = None
	message: str = ""
	explanation: str = ""
