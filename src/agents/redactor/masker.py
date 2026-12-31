"""脱敏执行 — 对命中项做掩码并替换回原文。"""

from __future__ import annotations

from .models import Action, PolicyDecision, SensitiveType


def mask_value(value: str, sensitive_type: SensitiveType) -> str:
	"""按敏感类型把原始值替换为掩码形式。"""
	if sensitive_type == SensitiveType.ID_CARD:
		# 保留前 3 位与后 4 位，如 110***********002X
		if len(value) <= 7:
			return "*" * len(value)
		return value[:3] + "*" * (len(value) - 7) + value[-4:]
	if sensitive_type == SensitiveType.BANK_CARD:
		# 只保留后 4 位
		if len(value) <= 4:
			return "*" * len(value)
		return "*" * (len(value) - 4) + value[-4:]
	if sensitive_type == SensitiveType.PHONE:
		# 138****8000
		if len(value) < 7:
			return "*" * len(value)
		return value[:3] + "****" + value[-4:]
	if sensitive_type == SensitiveType.EMAIL:
		local, _, domain = value.partition("@")
		if not domain:
			return "***"
		return f"{local[:1]}***@{domain}"
	if sensitive_type == SensitiveType.NAME:
		# 张*
		return value[:1] + "*" * max(len(value) - 1, 1)
	if sensitive_type == SensitiveType.ADDRESS:
		# 北京市***
		return value[:3] + "***" if len(value) > 3 else "***"
	if sensitive_type == SensitiveType.CONFIDENTIAL:
		# 整句/整行替换为企业敏感标记
		return "【企业敏感信息已脱敏】"
	return "***"


def apply_masks(text: str, decisions: list[PolicyDecision]) -> str:
	"""把所有 mask 决策作用到文本上（从右向左替换，避免位置偏移）。"""
	result = text
	for d in sorted(decisions, key=lambda x: x.start, reverse=True):
		if d.action != Action.MASK:
			continue
		result = result[: d.start] + mask_value(d.value, d.type) + result[d.end :]
	return result
