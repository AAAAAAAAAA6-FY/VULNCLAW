#!/usr/bin/env python3
"""VULNCLAW CLI 入口（薄壳）——实际逻辑在 src/vulnclaw/"""
import sys
from pathlib import Path
_SRC = str((Path(__file__).parent / "src").resolve())  # src 必须优先于 site-packages（杜绝 egg-link 加载旧拷贝）
while _SRC in sys.path:
    sys.path.remove(_SRC)
sys.path.insert(0, _SRC)
from vulnclaw.core.numpy_compat import install_numpy_compat_stub_if_needed  # noqa: E402
install_numpy_compat_stub_if_needed()  # numpy 兼容桩须早于任何 vulnclaw 子模块（3.13+/Windows 防 import 段错误）
from vulnclaw.core.tool_registry import install_kill_on_exit_job  # noqa: E402
install_kill_on_exit_job()  # Job Object kill-on-close：强杀也带走工具子进程（函数内部已全量容错，失败静默）
from vulnclaw.cli import main  # noqa: E402
if __name__ == "__main__":
    main()
