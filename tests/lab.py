"""测试用靶场基址**单一事实源**（P2-1）。

为什么需要这个文件
------------------
改造前 45 个测试文件各自写死基址字面量（实测 173 行）。后果有两层：

1. **换靶场/换端口要改 173 处**——改漏一处就是「断言写死 A、mock 喂 B」的假失败；
2. 更糟的是**新测试一出生就带字面量**：上一轮清理到 173 处，文件数却从 37 涨到 45
   （实测），说明「边清理边新增」收敛不了。守卫 `tests/test_lab_base_guard.py` 就是为此立的。

两套常量，别用错
----------------
**A. 靶场基址（随环境变量漂移）** —— 拼路径、拼端点、mock 入参这类**纯字符串逻辑**用它：

    LAB_BASE          "http://<回环主机>:<端口>"   （无尾斜杠）
    LAB_HOSTPORT      "<回环主机>:<端口>"
    LAB_HOST          "<回环主机>"
    LAB_PORT          <端口>
    LAB_BASE_HTTPS    "https://<回环主机>:<端口>"
    lab_url(path)     LAB_BASE + path

**B. 回环语义常量（不随环境变量漂移）** —— 测的东西**本身**就是 loopback 行为
（回环限速豁免、回环靶场豁免、host 归一、同主机异端口 scope 判定）时用它：

    LOOPBACK_BASE     与 _DEFAULT 同值
    LOOPBACK_HOSTPORT
    LOOPBACK_HOST
    LOOPBACK_PORT
    loopback_url(path)

为什么必须分两套：把「回环豁免」测试改成读 `LAB_BASE`，一旦有人用另一个基址跑
（例如内网某台机器），被测逻辑会正确地**不再豁免**那台机器 ⇒ 测试红。这不是
"参数化不彻底"，而是**测的对象根本是 loopback 语义**，不该跟着靶场基址漂。
（方案 §5.2 注记说的就是这件事。）

换基址冒烟
----------
    VULNCLAW_TEST_LAB_BASE=<另一个基址> pytest tests/ -q

只对「A 类/纯字符串逻辑」那批文件有意义；B 类（loopback 语义）按设计不受影响。
"""
from __future__ import annotations

import os

# ---------------------------------------------------------------------------
# A. 靶场基址：可被环境变量覆盖
# ---------------------------------------------------------------------------
# 全仓库测试侧唯一允许出现的基址字面量（守卫会扫；别在别处再写一份）。
_DEFAULT = "http://127.0.0.1:8090"

ENV_VAR = "VULNCLAW_TEST_LAB_BASE"

#: 靶场基址（无尾斜杠）。由 `VULNCLAW_TEST_LAB_BASE` 覆盖。
LAB_BASE = os.environ.get(ENV_VAR, _DEFAULT).rstrip("/")

#: `host:port` 形态，**必须从 LAB_BASE 派生**。
#: 独立写死会出现「改了基址、裸 host 形态没跟着改」⇒ mock 与断言双错 ⇒ 假绿（方案 R3）。
LAB_HOSTPORT = LAB_BASE.split("://", 1)[-1].rstrip("/")

#: 仅主机名（不含端口）。
LAB_HOST = LAB_HOSTPORT.rsplit(":", 1)[0] if ":" in LAB_HOSTPORT else LAB_HOSTPORT

#: 端口号（int）。基址不带端口时回落 80/443。
LAB_PORT = int(LAB_HOSTPORT.rsplit(":", 1)[1]) if (
    LAB_HOSTPORT.count(":") == 1 and LAB_HOSTPORT.rsplit(":", 1)[1].isdigit()
) else (443 if LAB_BASE.startswith("https://") else 80)

#: https 形态的同主机基址（协议推断类测试用，避免再写死一份 https 形态）。
LAB_BASE_HTTPS = "https://" + LAB_HOSTPORT

# ---------------------------------------------------------------------------
# B. 回环语义常量：**刻意不跟随环境变量**
# ---------------------------------------------------------------------------
# 用这些的地方，被测逻辑判断的是「这是不是回环/本机」，换成别的主机语义就变了。
LOOPBACK_HOSTPORT = _DEFAULT.split("://", 1)[-1]
LOOPBACK_BASE = _DEFAULT
LOOPBACK_BASE_HTTPS = "https://" + LOOPBACK_HOSTPORT
LOOPBACK_HOST = LOOPBACK_HOSTPORT.rsplit(":", 1)[0]
LOOPBACK_PORT = int(LOOPBACK_HOSTPORT.rsplit(":", 1)[1])


def _require_absolute(path: str) -> None:
    """path 必须以 / 开头。

    否则 `lab_url("xss")` 会拼出 "http://host:portxss" 这种畸形串；而测试往往只断言
    「包含目标路径」，畸形串会**静默通过**。用 `raise` 而不是 `assert`：`python -O` 会删掉
    assert，校验就没了（方案 R7）。
    """
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError(f"lab_url 只接受以 / 开头的绝对路径，收到 {path!r}")


def lab_url(path: str) -> str:
    """把绝对路径拼到可漂移的靶场基址上。"""
    _require_absolute(path)
    return LAB_BASE + path


def loopback_url(path: str) -> str:
    """把绝对路径拼到固定的回环基址上（用于 loopback 语义测试）。"""
    _require_absolute(path)
    return LOOPBACK_BASE + path


def lab_hostport(rest: str = "") -> str:
    """`host:port` 形态，可选拼上以 / 或 ? 开头的尾部。

    用于被测函数只吃裸 host:port 的场景（如 `_fallback_crawl`、请求计数桶）。
    """
    if rest and not rest.startswith(("/", "?")):
        raise ValueError(f"lab_hostport 的尾部必须以 / 或 ? 开头，收到 {rest!r}")
    return LAB_HOSTPORT + rest
