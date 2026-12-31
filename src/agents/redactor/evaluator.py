"""评测模块 — 在标注样本上统计识别效果。

标签文件格式：
{
  "samples": [
    {
      "file": "doc1.txt",
      "expected": [{"type": "id_card", "value": "11010519491231002X"}]
    }
  ]
}

指标：按类型与整体统计 TP / FP / FN、精确率、召回率、F1。
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from .models import Detection


def _norm(value: str) -> str:
	"""归一化：只保留字母数字并转小写，避免格式差异影响匹配。"""
	return "".join(ch for ch in value if ch.isalnum()).lower()


def _prf(tp: int, fp: int, fn: int) -> dict[str, Any]:
	precision = tp / (tp + fp) if (tp + fp) else 1.0
	recall = tp / (tp + fn) if (tp + fn) else 1.0
	f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
	return {
		"tp": tp,
		"fp": fp,
		"fn": fn,
		"precision": round(precision, 4),
		"recall": round(recall, 4),
		"f1": round(f1, 4),
	}


def evaluate(labels_path: str | Path, detect_fn: Callable[[str], list[Detection]]) -> dict[str, Any]:
	"""运行评测，返回按类型与整体的指标。"""
	labels_path = Path(labels_path)
	data = json.loads(labels_path.read_text(encoding="utf-8"))
	base_dir = labels_path.parent

	tp: dict[str, int] = defaultdict(int)
	fp: dict[str, int] = defaultdict(int)
	fn: dict[str, int] = defaultdict(int)

	for sample in data.get("samples", []):
		text = (base_dir / sample["file"]).read_text(encoding="utf-8")
		expected = {(e["type"], _norm(e["value"])) for e in sample.get("expected", [])}
		predicted = {(d.type.value, _norm(d.value)) for d in detect_fn(text)}
		for stype, _ in expected & predicted:
			tp[stype] += 1
		for stype, _ in predicted - expected:
			fp[stype] += 1
		for stype, _ in expected - predicted:
			fn[stype] += 1

	types = sorted(set(tp) | set(fp) | set(fn))
	per_type = {t: _prf(tp[t], fp[t], fn[t]) for t in types}
	overall = _prf(sum(tp.values()), sum(fp.values()), sum(fn.values()))
	return {"per_type": per_type, "overall": overall}
