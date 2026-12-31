"""敏感信息检测器 — 正则 + 校验位，规则部分完全在本地执行。

支持：
- 结构化信息：身份证号、银行卡号、手机号、邮箱（正则 + 校验位）
- 非结构化信息：姓名、地址（规则兜底，本地模型在 llm_detector 中补充）
"""

from __future__ import annotations

import re

from .models import Detection, SensitiveType
from .validators import (
	is_valid_bank_card,
	is_valid_email,
	is_valid_id_card,
	is_valid_phone,
)

# 18 位身份证号候选
ID_RE = re.compile(
	r"(?<!\d)([1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)"
)
# 银行卡号候选（允许 4 位一组用空格或短横线分隔）
BANK_RE = re.compile(r"(?<!\d)((?:\d[ -]?){15,18}\d)(?!\d)")
# 中国大陆手机号
PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
# 邮箱
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])")

# 姓名、地址的规则兜底（自然语言写法与 CSV 列写法）
NAME_RULE_RE = re.compile(
	r"(?:客户姓名|姓名|客户名称|联系人|负责人|户名|持卡人)\s*[:：]\s*([\u4e00-\u9fa5·]{2,4})"
)
NAME_CSV_RE = re.compile(
	r"(?:客户姓名|姓名|联系人)\s*[,，]\s*([\u4e00-\u9fa5·]{2,4})\s*(?=[,，\r\n])"
)
ADDRESS_RULE_RE = re.compile(
	r"(?:联系地址|收货地址|住址|地址)\s*[:：]\s*([^\s，,。;；\r\n]{4,})"
)
ADDRESS_CSV_RE = re.compile(
	r"(?:联系地址|收货地址|住址|地址)\s*[,，]\s*([^,，\r\n]{4,})\s*(?=[,，\r\n])"
)

# 企业敏感信息规则：类别 -> 触发正则（命中后整行视为企业敏感）
CONFIDENTIAL_RULES: list[tuple[str, re.Pattern[str]]] = [
	("内部密级", re.compile(r"(?:绝密|机密|内部资料|内部文件|仅限内部|禁止外传|请勿外传)")),
	(
		"财务数据",
		re.compile(r"(?:合同额|合同金额|成本|毛利率|预算|营收|利润|报价)\s*[:：]?\s*[^，,。\n]*?\d+(?:\.\d+)?\s*(?:万|亿|元|%)"),
	),
	("客户名单", re.compile(r"(?:客户名单|客户清单|客户名录)\s*[:：]")),
	(
		"密钥凭证",
		re.compile(r"sk-[A-Za-z0-9-]{8,}|(?:api[_-]?key|password|passwd|token|secret)\s*[=:]\s*\S+", re.IGNORECASE),
	),
]

# 重叠时的优先级：企业敏感整行保护优先于单个个人信息
_TYPE_PRIORITY: dict[SensitiveType, int] = {
	SensitiveType.CONFIDENTIAL: 7,
	SensitiveType.ID_CARD: 6,
	SensitiveType.BANK_CARD: 5,
	SensitiveType.PHONE: 4,
	SensitiveType.EMAIL: 3,
	SensitiveType.NAME: 2,
	SensitiveType.ADDRESS: 1,
}


def _add(detections: list[Detection], m: re.Match[str], stype: SensitiveType, note: str) -> None:
	"""把一次正则匹配转换为 Detection。"""
	detections.append(
		Detection(
			type=stype,
			value=m.group(1),
			start=m.start(1),
			end=m.end(1),
			source="rule",
			note=note,
		)
	)


def detect_structured(text: str) -> list[Detection]:
	"""规则检测结构化敏感信息（身份证、银行卡、手机号、邮箱）。"""
	found: list[Detection] = []

	for m in ID_RE.finditer(text):
		if is_valid_id_card(m.group(1)):
			_add(found, m, SensitiveType.ID_CARD, "正则+身份证校验位")

	for m in PHONE_RE.finditer(text):
		if is_valid_phone(m.group(1)):
			_add(found, m, SensitiveType.PHONE, "手机号号段规则")

	for m in BANK_RE.finditer(text):
		if is_valid_bank_card(m.group(1)):
			_add(found, m, SensitiveType.BANK_CARD, "正则+Luhn校验")

	for m in EMAIL_RE.finditer(text):
		if is_valid_email(m.group(1)):
			_add(found, m, SensitiveType.EMAIL, "邮箱格式规则")

	return _resolve_overlaps(found)


_NAME_COLUMNS: set[str] = {"姓名", "客户姓名", "联系人", "负责人", "户名"}
_ADDRESS_COLUMNS: set[str] = {"地址", "联系地址", "住址", "收货地址"}


def detect_csv_columns(text: str) -> list[Detection]:
	"""识别 CSV 表格中“姓名”“地址”列的值（按表头列定位）。"""
	lines = text.splitlines(keepends=True)
	if len(lines) < 2:
		return []
	header_line = lines[0].rstrip("\r\n")
	if header_line.count(",") + header_line.count("，") < 2:
		return []
	header = [h.strip() for h in re.split(r"[,，]", header_line)]
	column_types: dict[int, SensitiveType] = {}
	for idx, name in enumerate(header):
		if name in _NAME_COLUMNS:
			column_types[idx] = SensitiveType.NAME
		elif name in _ADDRESS_COLUMNS:
			column_types[idx] = SensitiveType.ADDRESS
	if not column_types:
		return []

	found: list[Detection] = []
	offset = len(lines[0])
	for line in lines[1:]:
		stripped = line.rstrip("\r\n")
		if stripped:
			parts = re.split(r"[,，]", stripped)
			cur = 0
			for idx, part in enumerate(parts):
				value = part.strip()
				if idx in column_types and value:
					start = offset + cur + part.find(value)
					found.append(
						Detection(
							type=column_types[idx],
							value=value,
							start=start,
							end=start + len(value),
							source="rule",
							note="CSV列识别",
						)
					)
				cur += len(part) + 1
		offset += len(line)
	return _resolve_overlaps(found)


_NAME_BLACKLIST: set[str] = {
	"手机号", "身份证号", "银行卡号", "邮箱", "联系地址", "地址", "备注",
	"客户编号", "姓名", "客户姓名", "联系人",
}
_ADDRESS_BLACKLIST: set[str] = {
	"备注", "邮箱", "手机号", "身份证号", "银行卡号", "地址", "联系地址", "客户姓名", "姓名",
}


def detect_names_by_rule(text: str) -> list[Detection]:
	"""规则兜底：识别“姓名：张伟”或 CSV 中“姓名,张伟,”这类姓名字段。"""
	found: list[Detection] = []
	for m in NAME_RULE_RE.finditer(text):
		if m.group(1) not in _NAME_BLACKLIST:
			_add(found, m, SensitiveType.NAME, "姓名字段规则")
	for m in NAME_CSV_RE.finditer(text):
		if m.group(1) not in _NAME_BLACKLIST:
			_add(found, m, SensitiveType.NAME, "CSV姓名字段规则")
	return _resolve_overlaps(found)


def detect_confidential_by_rule(text: str) -> list[Detection]:
	"""规则检测企业敏感信息：内部密级、财务数据、客户名单、密钥凭证（整行保护）。"""
	found: list[Detection] = []
	offset = 0
	for line in text.splitlines(keepends=True):
		stripped = line.rstrip("\r\n")
		content = stripped.strip()
		if content:
			for category, pattern in CONFIDENTIAL_RULES:
				if pattern.search(content):
					start = offset + stripped.find(content)
					found.append(
						Detection(
							type=SensitiveType.CONFIDENTIAL,
							value=content,
							start=start,
							end=start + len(content),
							source="rule",
							note=f"企业敏感：{category}",
						)
					)
					break
		offset += len(line)
	return found


def detect_addresses_by_rule(text: str) -> list[Detection]:
	"""规则兜底：识别“地址：北京市海淀区……”或 CSV 中的地址字段。"""
	found: list[Detection] = []
	for m in ADDRESS_RULE_RE.finditer(text):
		if m.group(1) not in _ADDRESS_BLACKLIST:
			_add(found, m, SensitiveType.ADDRESS, "地址字段规则")
	for m in ADDRESS_CSV_RE.finditer(text):
		if m.group(1) not in _ADDRESS_BLACKLIST:
			_add(found, m, SensitiveType.ADDRESS, "CSV地址字段规则")
	return _resolve_overlaps(found)


def _resolve_overlaps(detections: list[Detection]) -> list[Detection]:
	"""按类型优先级与长度消除重叠，返回按位置排序的结果。"""
	ordered = sorted(detections, key=lambda d: (-_TYPE_PRIORITY[d.type], -len(d.value)))
	kept: list[Detection] = []
	for d in ordered:
		if any(not (d.end <= k.start or d.start >= k.end) for k in kept):
			continue
		kept.append(d)
	return sorted(kept, key=lambda d: d.start)


def merge_detections(detections: list[Detection]) -> list[Detection]:
	"""合并多路检测结果（规则 + 本地模型），去重并消除重叠。"""
	unique: dict[tuple[str, int, int], Detection] = {}
	for d in detections:
		key = (d.type.value, d.start, d.end)
		if key not in unique:
			unique[key] = d
	return _resolve_overlaps(list(unique.values()))
