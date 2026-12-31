#!/usr/bin/env python3
"""敏感信息识别与脱敏智能体 — CLI 入口。

用法：
    python src/main.py --input data/samples/doc1.txt --role analyst
    python src/main.py --input data/samples/doc1.txt --role admin
    python src/main.py --input data/samples/doc1.txt --role external
    python src/main.py --input data/samples/doc1.txt --role analyst --explain
    python src/main.py --input data/samples/doc1.txt --role analyst --no-llm
    python src/main.py --audit 10
    python src/main.py --eval data/samples/eval_labels.json --no-llm
    python src/main.py --roles
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from agents.redactor.auditor import AuditLogger
from agents.redactor.evaluator import evaluate
from agents.redactor.masker import mask_value
from agents.redactor.models import ProcessResult
from agents.redactor.policy_engine import PolicyEngine
from agents.redactor.redact_agent import RedactAgent
from config import Config
from inherit.llm.client import LLMClient
from inherit.prompt.prompt_manager import PromptManager
from inherit.utils.path import get_prj_root


def _resolve_path(raw: str) -> Path:
	"""把相对路径解析为项目根目录下的路径；绝对路径原样返回。"""
	path = Path(raw)
	if path.is_absolute():
		return path
	if path.exists():
		return path.resolve()
	return (get_prj_root() / path).resolve()


def _print_result(result: ProcessResult, agent: RedactAgent) -> None:
	"""在终端打印处理结果。"""
	print("=" * 64)
	print(f"文件：{result.file}    角色：{result.role}")
	print(f"本地模型：{'启用' if agent.llm_enabled else '未启用（仅规则检测）'}")
	if result.decisions:
		print(f"\n检测到 {len(result.decisions)} 处敏感信息：")
		for i, d in enumerate(result.decisions, 1):
			masked = mask_value(d.value, d.type)
			print(f"  {i}. [{d.type.value}] {masked}  (位置 {d.start}-{d.end}，动作：{d.action.value})")
			print(f"     理由：{d.reason}")
	else:
		print("\n未检测到敏感信息。")
	print(f"\n{result.message}")
	if result.redacted_text is not None:
		print("\n--- 脱敏后文本 ---")
		print(result.redacted_text.strip())
	if result.explanation:
		print("\n--- 合规解释（本地模型生成）---")
		print(result.explanation)
	print(f"\n审计日志：{get_prj_root() / 'data' / 'audit' / 'audit.jsonl'}")


def _print_metrics(metrics: dict) -> None:
	"""打印评测指标表。"""
	print(f"{'类型':<12}{'精确率':>8}{'召回率':>8}{'F1':>8}{'TP':>6}{'FP':>6}{'FN':>6}")
	print("-" * 54)
	for stype, m in metrics["per_type"].items():
		print(
			f"{stype:<12}{m['precision']:>8.2f}{m['recall']:>8.2f}"
			f"{m['f1']:>8.2f}{m['tp']:>6}{m['fp']:>6}{m['fn']:>6}"
		)
	o = metrics["overall"]
	print("-" * 54)
	print(
		f"{'总计':<12}{o['precision']:>8.2f}{o['recall']:>8.2f}"
		f"{o['f1']:>8.2f}{o['tp']:>6}{o['fp']:>6}{o['fn']:>6}"
	)


def main() -> None:
	if hasattr(sys.stdout, "reconfigure"):
		sys.stdout.reconfigure(errors="replace")

	root = get_prj_root()
	parser = argparse.ArgumentParser(
		description="敏感信息识别与脱敏智能体",
		formatter_class=argparse.RawDescriptionHelpFormatter,
	)
	parser.add_argument("--input", "-i", type=str, default=None, help="待检测文件路径（txt/md/csv）")
	parser.add_argument("--role", type=str, default="analyst", help="访问角色（analyst/admin/external）")
	parser.add_argument("--explain", action="store_true", help="调用本地模型生成合规解释")
	parser.add_argument("--llm", action="store_true", help="启用本地 Ollama 模型识别姓名/地址（较慢）")
	parser.add_argument("--no-llm", action="store_true", help="禁用本地模型，仅使用规则检测")
	parser.add_argument("--audit", nargs="?", const=10, type=int, default=None, help="查看最近 N 条审计日志")
	parser.add_argument("--eval", type=str, default=None, help="评测标签文件路径")
	parser.add_argument("--roles", action="store_true", help="查看策略中定义的角色")
	parser.add_argument("--model", type=str, default=None, help="临时覆盖配置中的模型名")
	parser.add_argument("--base-url", type=str, default=None, help="临时覆盖配置中的 API 地址")
	parser.add_argument("--config", "-c", type=str, default=None, help="配置文件路径")
	args = parser.parse_args()

	config = Config.from_yaml(args.config)
	policy = PolicyEngine(root / config.policy.path)

	if args.roles:
		print("策略中定义的角色：" + "、".join(policy.roles))
		return

	auditor = AuditLogger(root / "data" / "audit")

	if args.audit is not None:
		records = auditor.tail(args.audit)
		if not records:
			print("暂无审计记录。")
			return
		print(f"最近 {len(records)} 条审计记录：")
		for r in records:
			events = "，".join(f"{e.type.value}:{e.action.value}×{e.count}" for e in r.events) or "无命中"
			print(f"  [{r.timestamp}] 文件={r.file} 角色={r.role} 阻断={r.blocked} 共{r.total}处 | {events}")
		return

	llm_client: LLMClient | None = None
	llm_enabled: bool = (config.llm.enabled or args.llm) and not args.no_llm
	if llm_enabled:
		api_key = os.getenv(config.llm.api_key_env, config.llm.api_key_env)
		llm_client = LLMClient(
			api_key=api_key,
			base_url=args.base_url or config.llm.base_url,
			model=args.model or config.llm.model,
			temperature=config.generation.temperature,
			top_p=config.generation.top_p,
			max_tokens=config.generation.max_tokens,
		)

	pm = PromptManager(root / "prompts")
	agent = RedactAgent(
		policy_engine=policy,
		auditor=auditor,
		prompt_manager=pm,
		llm_client=llm_client,
		llm_enabled=llm_enabled,
	)

	if args.eval:
		metrics = evaluate(_resolve_path(args.eval), agent.detect)
		_print_metrics(metrics)
		return

	if not args.input:
		parser.print_help()
		return

	input_path = _resolve_path(args.input)
	if not input_path.exists():
		print(f"文件不存在：{input_path}")
		sys.exit(1)

	try:
		result = agent.process_file(input_path, args.role, explain=args.explain)
	except ValueError as exc:
		print(f"处理失败：{exc}")
		sys.exit(1)

	_print_result(result, agent)


if __name__ == "__main__":
	main()
