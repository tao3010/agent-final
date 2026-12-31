"""策略引擎 — 读取 policies.yaml，按角色与敏感类型决定处理动作。

动作四种：
- allow   放行（保留原文）
- mask    脱敏（掩码后输出）
- block   阻断（整个文件不输出）
- approve 需人工审批（挂起，不输出原文）
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .models import Action, Detection, PolicyDecision, SensitiveType

_VALID_ACTIONS: set[str] = {a.value for a in Action}


class PolicyEngine:
	"""基于 YAML 配置的脱敏策略引擎。"""

	def __init__(self, policy_path: str | Path) -> None:
		self._path: Path = Path(policy_path)
		if not self._path.exists():
			raise FileNotFoundError(f"策略文件不存在：{self._path}")
		raw = yaml.safe_load(self._path.read_text(encoding="utf-8")) or {}
		self._default_action: str = str(raw.get("default_action", "mask"))
		self._roles: dict[str, dict[str, str]] = raw.get("roles", {}) or {}
		if self._default_action not in _VALID_ACTIONS:
			raise ValueError(f"default_action 非法：{self._default_action}")
		for role, rules in self._roles.items():
			for stype, act in (rules or {}).items():
				if act not in _VALID_ACTIONS:
					raise ValueError(f"角色 {role} 的策略动作非法：{stype} -> {act}")

	@property
	def roles(self) -> list[str]:
		"""配置文件里定义的全部角色。"""
		return list(self._roles.keys())

	def action_for(self, role: str, sensitive_type: SensitiveType) -> tuple[Action, str]:
		"""查询某角色对某敏感类型应执行的动作与理由。"""
		if role not in self._roles:
			raise ValueError(f"未知角色：{role}，可选角色：{', '.join(self._roles)}")
		rules = self._roles[role] or {}
		action = rules.get(sensitive_type.value, self._default_action)
		reason = f"角色[{role}]对[{sensitive_type.value}]的规则为 {action}"
		return Action(action), reason

	def decide(self, role: str, detection: Detection) -> PolicyDecision:
		"""把一条检测结果交给策略引擎，得到完整决策。"""
		action, reason = self.action_for(role, detection.type)
		return PolicyDecision(
			type=detection.type,
			value=detection.value,
			start=detection.start,
			end=detection.end,
			action=action,
			reason=reason,
		)
