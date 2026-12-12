# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/logger.py
"""
日志模块 - 修复版
日志输出到控制台和文件（文件日志默认写入 _runtime_cache/logs/）
"""

import logging
import sys
import os
import time
import json
import re
import threading
import uuid
from datetime import datetime

# No longer import paths (to avoid circular dependencies in lower-level modules), directly use 4-level derivation.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))))

LOG_DIR = os.path.join(PROJECT_ROOT, "_runtime_cache", "logs")
os.makedirs(LOG_DIR, exist_ok=True)

# Historical issue: One round of scan produces `scan_<ts>.log` (file log) + `scan_<ts>.stdout.log` (console redirection),
# After a dozen rounds, there are more than twenty log files. Now **all rounds are appended in chronological order to the same all.log**
LOG_FILE = os.path.join(LOG_DIR, "all.log")


def _write_session_banner() -> None:
    """在统一日志里写入一条"轮次开始"分隔（失败静默，绝不影响扫描）。"""
    try:
        import sys as _sys
        argv = " ".join(_sys.argv[1:])[:200]
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write("\n%s\n" % ("=" * 78))
            f.write("===== 轮次开始 %s | pid=%d | argv=%s =====\n"
                    % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), os.getpid(), argv))
            f.write("%s\n" % ("=" * 78))
    except Exception:  # # noqa: BLE001 - Do not affect scanning if write separation fails
        pass


_write_session_banner()

class _RedactFilter(logging.Filter):
    """输出前把日志中的明文凭据替换为掩码（Authorization/Cookie/token/私钥等）。

    默认走 core.utils.redact_secrets 的**保守内置规则**（Authorization/Cookie/
    key=value 凭据/PEM 私钥）。可选传入 ``extra_pattern`` 做自定义正则脱敏：
    命中片段整体替换为 ``[REDACTED]``。任何异常都 fail-open 放行原日志。
    """

    def __init__(self, extra_pattern=None, mask="[REDACTED]"):
        super().__init__()
        self.extra_pattern = re.compile(extra_pattern) if extra_pattern is not None else None
        self.mask = mask

    def _redact(self, value):
        if not isinstance(value, str):
            return value
        try:
            from vulnclaw.core.utils import redact_secrets  # Delayed import to avoid circular dependencies
            out = redact_secrets(value)
            if self.extra_pattern is not None:
                out = self.extra_pattern.sub(self.mask, out)
            return out
        except Exception:  # # noqa: BLE001 - Log must be allowed if desensitization fails
            return value

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str):
                record.msg = self._redact(record.msg)
            else:
                record.msg = self._redact(str(record.msg))
            if record.args:
                if isinstance(record.args, tuple):
                    record.args = tuple(self._redact(a) for a in record.args)
                elif isinstance(record.args, dict):
                    record.args = {k: self._redact(v) for k, v in record.args.items()}
                else:
                    record.args = self._redact(record.args)
        except Exception:  # # noqa: BLE001 - Log must be allowed if desensitization fails
            pass
        return True


_LOCAL = threading.local()


def set_trace_context(trace_id: str) -> None:
    """设置当前线程/协程的 trace_id（透传到结构化日志）。"""
    _LOCAL.trace_id = trace_id


def get_trace_context() -> str:
    """获取当前线程的 trace_id（未设置返回空串）。"""
    return getattr(_LOCAL, "trace_id", "")


def new_trace_id() -> str:
    """生成新 trace_id（uuid4 hex）并设为当前上下文。"""
    tid = uuid.uuid4().hex
    set_trace_context(tid)
    return tid


class _JsonFormatter(logging.Formatter):
    """输出 {ts, level, name, trace_id, message} 的 JSON 行（不引入第三方依赖）。"""

    def format(self, record: logging.LogRecord) -> str:
        try:
            return json.dumps({
                "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
                "level": record.levelname,
                "name": record.name,
                "trace_id": get_trace_context(),
                "message": record.getMessage(),
            }, ensure_ascii=False)
        except Exception:  # # noqa: BLE001 - Standard format for failure rollback
            return super().format(record)


def _memory_capacity() -> int:
    """文件日志缓冲阈值（条）。

    默认 50 条一刷（瓶颈6：避免每条日志同步刷盘阻塞事件循环）。
    **调试用覆盖**（2026-09-20，VS Code 场景）：设环境变量
    ``PENTEST_LOG_MEMORY_CAPACITY=1`` ⇒ 每条日志立即落盘，
    这样在调试器里"代码跑到哪、日志出到哪"实时可对上（否则收尾/静默期
    文件看着是 0 字节，会被误判为卡死）。
    """
    try:
        raw = os.environ.get('PENTEST_LOG_MEMORY_CAPACITY') \
            or getattr(__builtins__, 'PENTEST_LOG_MEMORY_CAPACITY', 50)
        return int(raw) or 50
    except (TypeError, ValueError):
        return 50


if not logging.getLogger().handlers:
    _structured = os.environ.get("STRUCTURED_LOG", "0") == "1"

    # MCP / stdio protocol uses stdout for JSON-RPC transmission, logs must be left to stderr.
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(logging.INFO)
    if _structured:
        console_format: logging.Formatter = _JsonFormatter()  # type: ignore[assignment]
    else:
        console_format = logging.Formatter(
            '[%(asctime)s] [%(levelname)s] %(message)s',
            datefmt='%H:%M:%S'
        )
    console_handler.setFormatter(console_format)
    console_handler.addFilter(_RedactFilter())

    from logging.handlers import RotatingFileHandler, MemoryHandler
    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=50 * 1024 * 1024,
        backupCount=3,
        encoding='utf-8'
    )
    file_handler.setLevel(logging.DEBUG)
    if _structured:
        file_format: logging.Formatter = _JsonFormatter()  # type: ignore[assignment]
    else:
        file_format = logging.Formatter(
            '[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
    file_handler.setFormatter(file_format)
    file_handler.addFilter(_RedactFilter())

    # ============================================================
    #
    # Prevent critical errors from causing process crash while buffer is still in use
    # ============================================================
    LOG_MEMORY_CAPACITY = _memory_capacity()
    buffered_file_handler = MemoryHandler(
        capacity=LOG_MEMORY_CAPACITY,
        flushLevel=logging.WARNING,
        target=file_handler,
    )
    buffered_file_handler.setLevel(logging.DEBUG)

    logging.basicConfig(
        level=logging.INFO,
        handlers=[console_handler, buffered_file_handler]
    )

logger = logging.getLogger("pentest_agent")


def flush_logs() -> None:
    """立即把缓冲中的日志刷入文件（**长静默期可见性**用）。

    见 docs/records/incidents/2026-09-20-heartbeat-and-buffered-log-hang.md —— 文件侧是
    ``MemoryHandler(capacity=50)``，收尾阶段（AI 分析 / PoC 生成 / 报告渲染，约 10 分钟）
    日志记录不足 50 条 ⇒ 日志看着像 0 字节、用户以为扫描卡死（真扫实证）。心跳/阶段边界处
    调用本函数，保证"正在干什么"随时可见。失败一律静默。
    """
    for handler in logging.getLogger().handlers:
        try:
            handler.flush()
        except Exception:  # noqa: BLE001 - Disk write failure does not affect the main process
            pass


try:
    from vulnclaw.core.container import get_container
    get_container().register("logger", logger)
except Exception:  # noqa: BLE001 - Container unavailability does not affect the log module itself
    pass

# ============================================================
# ============================================================
#
#
# 3. Never throw exceptions - audit failure also fail-open, must not affect business
_SUPPRESSED_AUDIT_PATH = os.path.join(LOG_DIR, "suppressed_exceptions.jsonl")
_SUPPRESSED_AUDIT_LOCK = threading.Lock()


def audit_suppressed(site: str = "", **extra) -> str:
    """记录一个被吞掉的异常（结构化 + 落盘）。

    **必须在 except 块内调用**（依赖 ``sys.exc_info()`` 取当前异常）；
    在 except 块外调用不会报错，但 type/message 为空。

    Args:
        site: 语义位置标签（如 ``"orchestrator.gc"``）；留空则自动用
              调用点 ``文件名:行号``（异常路径低频，inspect 开销可接受）。
        **extra: 附加结构化字段（如 ``phase="verify"``）。

    Returns:
        实际使用的 site 字符串（失败返回空串）。
    """
    try:
        exc = sys.exc_info()[1]
        exc_type = type(exc).__name__ if exc is not None else ""
        exc_msg = str(exc)[:300] if exc is not None else ""

        caller = ""
        try:
            frame = sys._getframe(1)
            caller = f"{os.path.basename(frame.f_code.co_filename)}:{frame.f_lineno}"
        except Exception:  # noqa: BLE001 - Failure to retrieve call point does not affect audit semantics
            caller = ""

        resolved_site = site or caller
        event = {
            "kind": "suppressed_exception",
            "ts": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
            "site": resolved_site,
            "caller": caller,
            "type": exc_type,
            "message": exc_msg,
            "trace_id": get_trace_context(),
        }
        for k, v in extra.items():
            event[str(k)] = v

        logger.debug(
            f"suppressed exception [{exc_type or '?'}] {resolved_site}: {exc_msg}")

        # 2) Structured audit logging (append JSONL; silent failure, does not affect business)
        # 2026-12-07 Round73: 体积轮转——审计文件无限追加曾涨到 104MB；超 64MB 改名归档（task_ledger 先例同款）
        try:
            with _SUPPRESSED_AUDIT_LOCK:
                try:
                    if os.path.exists(_SUPPRESSED_AUDIT_PATH) and os.path.getsize(_SUPPRESSED_AUDIT_PATH) > 64 * 1024 * 1024:
                        os.replace(
                            _SUPPRESSED_AUDIT_PATH,
                            _SUPPRESSED_AUDIT_PATH.replace(".jsonl", "") + "." + str(int(time.time() * 1000)) + ".jsonl",
                        )
                except Exception:  # noqa: BLE001 - 轮转失败不影响本次写入
                    pass
                with open(_SUPPRESSED_AUDIT_PATH, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001 - Audit logging failure does not affect the main process
            pass
        return resolved_site
    except Exception:  # noqa: BLE001 - Audit itself is fail-open
        return ""


def read_suppressed_audit(limit: int = 0) -> list:
    """读回被吞异常审计（离线排查/统计用）。

    Args:
        limit: 最多返回最近 N 条；0 表示全量。

    Returns:
        结构化事件列表（文件缺失/损坏返回已解析部分，不抛异常）。
    """
    out: list = []
    try:
        if not os.path.exists(_SUPPRESSED_AUDIT_PATH):
            return out
        with open(_SUPPRESSED_AUDIT_PATH, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except Exception:  # noqa: BLE001
        return out
    return out[-limit:] if limit and limit > 0 else out


__all__ = ['logger', 'LOG_DIR', 'LOG_FILE', 'set_trace_context', 'get_trace_context', 'new_trace_id',
           'audit_suppressed', 'read_suppressed_audit']
