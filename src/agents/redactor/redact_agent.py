"""敏感信息识别与脱敏智能体 — 主编排器。

处理流水线（固定工作流）：
  读取文件 → 敏感信息检测（规则+校验+本地模型）→ 策略匹配
  → 脱敏或阻断 → 输出结果 → 写入审计日志

设计要点：
- 检测/策略/脱敏函数注册到 inherit 的 ToolRegistry，以工具形式调用
- 策略与脱敏均可配置、可追溯；模型只负责姓名/地址这类非结构化信息
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from inherit.llm.client import LLMClient
from inherit.llm.tool_registry import ToolDef, ToolRegistry
from inherit.prompt.prompt_manager import PromptManager

from .auditor import AuditLogger
from .detectors import (
	detect_addresses_by_rule,
	detect_confidential_by_rule,
	detect_csv_columns,
	detect_names_by_rule,
	detect_structured,
	merge_detections,
)
from .llm_detector import LLMConfidentialDetector, LLMNameDetector
from .masker import apply_masks, mask_value
from .models import (
	Action,
	AuditEvent,
	AuditRecord,
	Detection,
	PolicyDecision,
	ProcessResult,
	SensitiveType,
)
from .policy_engine import PolicyEngine


class RedactAgent:
	"""敏感信息识别与脱敏智能体。"""

	def __init__(
		self,
		policy_engine: PolicyEngine,
		auditor: AuditLogger,
		prompt_manager: PromptManager,
		llm_client: LLMClient | None = None,
		llm_enabled: bool = True,
	) -> None:
		self._policy: PolicyEngine = policy_engine
		self._auditor: AuditLogger = auditor
		self._pm: PromptManager = prompt_manager
		self._llm: LLMClient | None = llm_client
		self._llm_detector: LLMNameDetector = LLMNameDetector(llm_client, prompt_manager, enabled=llm_enabled)
		self._llm_confidential: LLMConfidentialDetector = LLMConfidentialDetector(
			llm_client, prompt_manager, enabled=llm_enabled
		)
		self._registry: ToolRegistry = ToolRegistry()
		self._register_tools()

	@property
	def registry(self) -> ToolRegistry:
		"""工具注册表（供检查/扩展）。"""
		return self._registry

	@property
	def llm_enabled(self) -> bool:
		"""本地模型是否可用。"""
		return self._llm_detector.enabled

	# ================================================================
	# 工具注册
	# ================================================================

	def _register_tools(self) -> None:
		"""将检测、策略、脱敏能力注册为工具。"""
		self._registry.register(
			ToolDef(
				name="detect_sensitive",
				description="检测文本中的身份证号、银行卡号、手机号、邮箱，返回 JSON 列表。",
				parameters={"text": {"type": "string", "description": "待检测文本"}},
				required=["text"],
				func=self._tool_detect_structured,
			)
		)
		self._registry.register(
			ToolDef(
				name="detect_non_structured",
				description="检测文本中的姓名、地址（规则兜底 + 本地模型），返回 JSON 列表。",
				parameters={"text": {"type": "string", "description": "待检测文本"}},
				required=["text"],
				func=self._tool_detect_non_structured,
			)
		)
		self._registry.register(
			ToolDef(
				name="detect_confidential",
				description="检测企业敏感信息（内部密级、财务数据、客户名单、密钥凭证），返回 JSON 列表。",
				parameters={"text": {"type": "string", "description": "待检测文本"}},
				required=["text"],
				func=self._tool_detect_confidential,
			)
		)
		self._registry.register(
			ToolDef(
				name="check_policy",
				description="查询某角色对某敏感类型应执行的动作（allow/mask/block/approve）。",
				parameters={
					"role": {"type": "string", "description": "角色名，如 analyst / admin / external"},
					"type": {"type": "string", "description": "敏感类型，如 id_card / name"},
				},
				required=["role", "type"],
				func=self._tool_check_policy,
			)
		)
		self._registry.register(
			ToolDef(
				name="mask_value",
				description="把单个敏感值按类型掩码，返回脱敏后的字符串。",
				parameters={
					"value": {"type": "string", "description": "原始敏感值"},
					"type": {"type": "string", "description": "敏感类型"},
				},
				required=["value", "type"],
				func=self._tool_mask_value,
			)
		)

	def _tool_detect_structured(self, text: str) -> str:
		detections = detect_structured(text)
		return json.dumps([d.model_dump(mode="json") for d in detections], ensure_ascii=False)

	def _tool_detect_non_structured(self, text: str) -> str:
		detections = detect_names_by_rule(text) + detect_addresses_by_rule(text) + detect_csv_columns(text)
		if self._llm_detector.enabled:
			detections += self._llm_detector.detect(text)
		merged = merge_detections(detections)
		return json.dumps([d.model_dump(mode="json") for d in merged], ensure_ascii=False)

	def _tool_detect_confidential(self, text: str) -> str:
		detections = detect_confidential_by_rule(text)
		if self._llm_confidential.enabled:
			detections += self._llm_confidential.detect(text)
		merged = merge_detections(detections)
		return json.dumps([d.model_dump(mode="json") for d in merged], ensure_ascii=False)

	def _tool_check_policy(self, role: str, type: str) -> str:
		action, reason = self._policy.action_for(role, SensitiveType(type))
		return json.dumps({"action": action.value, "reason": reason}, ensure_ascii=False)

	def _tool_mask_value(self, value: str, type: str) -> str:
		return mask_value(value, SensitiveType(type))

	# ================================================================
	# 检测
	# ================================================================

	def detect(self, text: str) -> list[Detection]:
		"""对文本执行完整检测，返回去重后的 Detection 列表。"""
		detections: list[Detection] = []
		for tool_name in ("detect_sensitive", "detect_non_structured", "detect_confidential"):
			raw = self._registry.execute(tool_name, text=text)
			detections.extend(self._parse_detections(raw))
		return merge_detections(detections)

	@staticmethod
	def _parse_detections(raw: str) -> list[Detection]:
		try:
			items: Any = json.loads(raw)
		except json.JSONDecodeError:
			return []
		if not isinstance(items, list):
			return []
		result: list[Detection] = []
		for item in items:
			try:
				result.append(Detection.model_validate(item))
			except Exception:
				continue
		return result

	# ================================================================
	# 主流程
	# ================================================================

	def process_file(self, path: Path, role: str, explain: bool = False) -> ProcessResult:
		"""处理一个本地文件：检测 → 策略 → 脱敏/阻断 → 审计。"""
		path = Path(path)
		text = path.read_text(encoding="utf-8", errors="replace")

		detections = self.detect(text)
		decisions: list[PolicyDecision] = []
		for d in detections:
			raw = self._registry.execute("check_policy", role=role, type=d.type.value)
			try:
				payload = json.loads(raw)
			except json.JSONDecodeError as exc:
				raise ValueError(f"策略查询失败：{raw}") from exc
			decisions.append(
				PolicyDecision(
					type=d.type,
					value=d.value,
					start=d.start,
					end=d.end,
					action=Action(payload["action"]),
					reason=payload.get("reason", ""),
				)
			)

		blocked = any(d.action in (Action.BLOCK, Action.APPROVE) for d in decisions)
		redacted_text: str | None = None if blocked else apply_masks(text, decisions)

		events = self._aggregate_events(decisions)
		explanation = self._explain(role, path.name, events) if explain else ""

		record = AuditRecord(
			timestamp=datetime.now().isoformat(timespec="seconds"),
			file=path.name,
			role=role,
			blocked=blocked,
			total=len(decisions),
			events=events,
			explanation=explanation,
		)
		self._auditor.write(record)

		if blocked:
			blocked_types = sorted({d.type.value for d in decisions if d.action == Action.BLOCK})
			approve_types = sorted({d.type.value for d in decisions if d.action == Action.APPROVE})
			parts: list[str] = []
			if blocked_types:
				parts.append(f"已阻断：命中禁止外发的敏感类型（{'、'.join(blocked_types)}）")
			if approve_types:
				parts.append(f"已挂起：命中需人工审批的敏感类型（{'、'.join(approve_types)}）")
			message = "；".join(parts) + "，不输出任何内容。"
		else:
			message = f"处理完成：检测到 {len(detections)} 处敏感信息，已输出脱敏文本。"

		return ProcessResult(
			file=path.name,
			role=role,
			detections=detections,
			decisions=decisions,
			blocked=blocked,
			redacted_text=redacted_text,
			message=message,
			explanation=explanation,
		)

	@staticmethod
	def _aggregate_events(decisions: list[PolicyDecision]) -> list[AuditEvent]:
		counts: dict[tuple[SensitiveType, Action], int] = {}
		for d in decisions:
			key = (d.type, d.action)
			counts[key] = counts.get(key, 0) + 1
		return [
			AuditEvent(type=t, action=a, count=c)
			for (t, a), c in sorted(counts.items(), key=lambda item: (item[0][0].value, item[0][1].value))
		]

	def _explain(self, role: str, filename: str, events: list[AuditEvent]) -> str:
		"""可选：让本地模型用自然语言解释本次处理结果。"""
		if self._llm is None or not events:
			return ""
		try:
			messages = [
				{"role": "system", "content": self._pm.render("agents/redactor/policy_explainer/system.j2")},
				{
					"role": "user",
					"content": self._pm.render(
						"agents/redactor/policy_explainer/explain.j2",
						role=role,
						file=filename,
						events=[e.model_dump(mode="json") for e in events],
					),
				},
			]
			return self._llm.chat(messages, max_tokens=256).strip()
		except Exception as exc:
			print(f"[提示] 本地模型解释不可用，已跳过：{exc}")
			return ""
