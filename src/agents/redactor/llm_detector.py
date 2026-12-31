"""本地模型检测器 — 调用本地 Ollama 模型识别姓名、地址等非结构化信息。

设计要点：
- 只在本地模型可用时启用；模型不可用或调用失败时自动降级为规则检测
- 输出受提示词约束为 JSON：{"entities":[{"type":"name"|"address","value":"..."}]}
- 模型返回的实体必须真实出现在原文中，否则丢弃，避免模型编造
"""

from __future__ import annotations

import json
from typing import Any

from inherit.llm.client import LLMClient
from inherit.prompt.prompt_manager import PromptManager

from .models import Detection, SensitiveType


class LLMNameDetector:
	"""基于本地大模型的姓名/地址识别器。"""

	def __init__(
		self,
		llm_client: LLMClient | None,
		prompt_manager: PromptManager,
		enabled: bool = True,
	) -> None:
		self._llm: LLMClient | None = llm_client
		self._pm: PromptManager = prompt_manager
		self._enabled: bool = enabled and llm_client is not None

	@property
	def enabled(self) -> bool:
		"""当前是否启用本地模型检测。"""
		return self._enabled

	def detect(self, text: str) -> list[Detection]:
		"""识别文本中的人名与地址，失败时返回空列表（由规则兜底）。"""
		if not self._enabled or not text.strip():
			return []
		try:
			messages = [
				{"role": "system", "content": self._pm.render("agents/redactor/name_detector/system.j2")},
				{"role": "user", "content": self._pm.render("agents/redactor/name_detector/detect.j2", text=text[:4000])},
			]
			raw = self._llm.chat_with_json(messages)
			data: Any = json.loads(raw) if raw else {}
			entities = data.get("entities", []) if isinstance(data, dict) else []
		except Exception as exc:  # 本地模型未启动、超时等，降级为规则
			print(f"[提示] 本地模型识别不可用，已降级为规则检测：{exc}")
			self._enabled = False
			return []
		return self._to_detections(text, entities if isinstance(entities, list) else [])

	def _to_detections(self, text: str, entities: list[Any]) -> list[Detection]:
		"""把模型返回的实体定位回原文，返回 Detection 列表。"""
		results: list[Detection] = []
		for item in entities:
			if not isinstance(item, dict):
				continue
			etype = str(item.get("type", "")).strip()
			value = str(item.get("value", "")).strip()
			if etype not in ("name", "address") or len(value) < 2:
				continue
			sensitive_type = SensitiveType.NAME if etype == "name" else SensitiveType.ADDRESS
			start = text.find(value)
			while start != -1:
				results.append(
					Detection(
						type=sensitive_type,
						value=value,
						start=start,
						end=start + len(value),
						source="llm",
						note="本地模型识别",
					)
				)
				start = text.find(value, start + len(value))
		return results


class LLMConfidentialDetector:
	"""基于本地大模型的企业敏感信息检测器（按句/行语义判断）。"""

	def __init__(
		self,
		llm_client: LLMClient | None,
		prompt_manager: PromptManager,
		enabled: bool = True,
	) -> None:
		self._llm: LLMClient | None = llm_client
		self._pm: PromptManager = prompt_manager
		self._enabled: bool = enabled and llm_client is not None

	@property
	def enabled(self) -> bool:
		return self._enabled

	def detect(self, text: str) -> list[Detection]:
		"""识别企业敏感句子，返回 Detection 列表；失败时返回空列表。"""
		if not self._enabled or not text.strip():
			return []
		try:
			messages = [
				{"role": "system", "content": self._pm.render("agents/redactor/confidential_detector/system.j2")},
				{"role": "user", "content": self._pm.render("agents/redactor/confidential_detector/detect.j2", text=text[:4000])},
			]
			raw = self._llm.chat_with_json(messages)
			data: Any = json.loads(raw) if raw else {}
			items = data.get("items", []) if isinstance(data, dict) else []
		except Exception as exc:
			print(f"[提示] 本地模型企业敏感识别不可用，已降级为规则检测：{exc}")
			self._enabled = False
			return []
		results: list[Detection] = []
		for item in items if isinstance(items, list) else []:
			if not isinstance(item, dict):
				continue
			snippet = str(item.get("text", "")).strip()
			category = str(item.get("category", "企业敏感")).strip() or "企业敏感"
			if len(snippet) < 4:
				continue
			start = text.find(snippet)
			while start != -1:
				results.append(
					Detection(
						type=SensitiveType.CONFIDENTIAL,
						value=snippet,
						start=start,
						end=start + len(snippet),
						source="llm",
						note=f"本地模型识别：{category}",
					)
				)
				start = text.find(snippet, start + len(snippet))
		return results
