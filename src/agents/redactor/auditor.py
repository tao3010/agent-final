"""审计日志 — 以 JSONL 形式持久化处理记录。

审计记录只保存类型、动作、数量与理由，不保存任何原始敏感值，
实现可追溯又不二次泄露。
"""

from __future__ import annotations

from pathlib import Path

from .models import AuditRecord


class AuditLogger:
	"""审计日志读写器。"""

	def __init__(self, storage_dir: Path) -> None:
		self._dir: Path = Path(storage_dir)

	@property
	def log_path(self) -> Path:
		"""审计日志文件完整路径。"""
		return self._dir / "audit.jsonl"

	def write(self, record: AuditRecord) -> None:
		"""追加写入一条审计记录。"""
		self._dir.mkdir(parents=True, exist_ok=True)
		with open(self.log_path, "a", encoding="utf-8") as f:
			f.write(record.model_dump_json() + "\n")

	def tail(self, n: int = 10) -> list[AuditRecord]:
		"""读取最近 n 条审计记录（按时间正序返回）。"""
		if not self.log_path.exists():
			return []
		lines = self.log_path.read_text(encoding="utf-8").splitlines()[-n:]
		return [AuditRecord.model_validate_json(line) for line in lines if line.strip()]
