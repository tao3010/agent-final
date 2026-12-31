"""校验算法 — 用校验位抑制误报。

- 身份证号：GB 11643 校验码算法
- 银行卡号：Luhn 算法
- 手机号、邮箱：格式校验

只有通过校验的候选串才被认定为敏感信息，避免把订单号、流水号误判为
身份证号或银行卡号。
"""

from __future__ import annotations

import re

# 身份证前 17 位权重与校验码映射表
_ID_WEIGHTS: list[int] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK_MAP: str = "10X98765432"


def is_valid_id_card(value: str) -> bool:
	"""校验 18 位身份证号（格式 + 出生年份大致范围 + 校验位）。"""
	value = value.strip().upper()
	if not re.fullmatch(r"[1-9]\d{5}\d{8}\d{3}[\dX]", value):
		return False
	# 出生日期粗校验：年份在 1900-2100 之间
	birth_year = value[6:10]
	if not ("1900" <= birth_year <= "2100"):
		return False
	total = sum(int(value[i]) * _ID_WEIGHTS[i] for i in range(17))
	return _ID_CHECK_MAP[total % 11] == value[-1]


def luhn_check(digits: str) -> bool:
	"""Luhn 校验算法，用于银行卡号。"""
	digits = re.sub(r"\D", "", digits)
	if not (15 <= len(digits) <= 19):
		return False
	total = 0
	for i, ch in enumerate(reversed(digits)):
		n = int(ch)
		if i % 2 == 1:
			n *= 2
			if n > 9:
				n -= 9
		total += n
	return total % 10 == 0


def is_valid_bank_card(value: str) -> bool:
	"""校验银行卡号：去分隔符后长度 16-19 位且通过 Luhn 校验。"""
	digits = re.sub(r"\D", "", value)
	if not (16 <= len(digits) <= 19):
		return False
	if digits[0] not in "3456":
		return False
	return luhn_check(digits)


def is_valid_phone(value: str) -> bool:
	"""校验中国大陆手机号。"""
	return re.fullmatch(r"1[3-9]\d{9}", value.strip()) is not None


def is_valid_email(value: str) -> bool:
	"""校验邮箱格式。"""
	return re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value.strip()) is not None
