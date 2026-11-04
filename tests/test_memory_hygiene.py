"""记忆库自检：过期/矛盾的记忆**必须被发现**，不能静默误导后续 AI。

2026-10-06 实测的起因：

1. `.workbuddy/memory/MEMORY.md` 顶部写着「⛔ 本目录已废弃」，
   **但正文表格里仍写着** `semgrep | Python 3.14 无 wheel`
   ⇒ 我今天差点据此判定"SAST 装不了、不用修"，
   而实测 `pip install semgrep` **成功**（venv 是 Python 3.14.6，
   semgrep 1.179.0 现在有 wheel）。
2. 系统提示又在要求往 `.workbuddy/memory/` 写
   ⇒ **两个 AI 会各写各的**，正是canonical MEMORY 记录的
   "让不同 AI、不同会话之间的上下文不再互相打架"问题。

⇒ **过期/片面的信息不报错，只让人做错决定。**
   所以需要一道**可自动发现**的门，而不是靠人记得去核对。

本守卫覆盖四类问题：
  ①废弃目录里仍存在**未标注的事实性断言**（最高危：会被当现状读）
  ②canonical MEMORY.md 规模失控（只增不减 ⇒ 无人敢信）
  ③canonical MEMORY.md 里的**已知过期项**被重新写回
  ④事故档案未在 `docs/records/incidents/INDEX.md` 登记 / 索引死链
    （2026-11-01 新增：实证 7 篇 nuclei/FP 事故档案长期未登记 ⇒ 没人读到 ⇒ 坑重犯）
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANONICAL = ROOT / ".codebuddy" / "memory" / "MEMORY.md"
#: 2026-10-16 目录已按用户要求删除；本守卫保留，用于防止它被重建后内容又被当事实读。
DEPRECATED = ROOT / ".workbuddy" / "memory"

#: 事故档案目录与索引（2026-11-01 新增登记守卫，见文件末尾 ④）。
INCIDENTS_DIR = ROOT / "docs" / "records" / "incidents"
INCIDENTS_INDEX = INCIDENTS_DIR / "INDEX.md"

#: canonical MEMORY.md 的规模上限。
#: 实测 2026-10-06 已达 65 KB / 993 行 —— 设计上它只该存"结论 + 判据"，
#: 当日推理过程应下沉到 `YYYY-MM-DD.md`。
#:
#: 🔑 定这个上限的依据不是审美，而是**可用性**：
#: 一份没人读完、没人敢信的记忆，等于没有记忆；
#: 而"只增不减"是它失控的机制（与代码库腐化同型）。
MEMORY_MAX_BYTES = 96 * 1024
MEMORY_MAX_LINES = 1400

#: 已被实测证伪、**禁止重新写回** canonical 的断言。
#: key = 稳定标识；value = 为什么它错（必须含实测证据）。
KNOWN_STALE_CLAIMS: dict[str, str] = {
    "semgrep_python314_no_wheel": (
        "实测 2026-10-06：venv 是 Python 3.14.6，`pip install semgrep>=1.175.0` "
        "**成功**（装出 1.179.0，venv\\Scripts\\semgrep.exe 可执行）。"
        "旧断言「semgrep 在 Python 3.14 无 wheel」会导致"
        "「装不了 ⇒ 不必修 SAST 接线」的错误决策。"
    ),
    "ai_call_interval_is_hardcoded": (
        "实测 2026-10-06：`AI_CALL_MIN_INTERVAL_S=2.0` 是 settings.py:527 的"
        "**代码默认值**（带注释「要提速请在 .env 下调」），不是硬编码、"
        "也不是 .env 残留。更重要：真实报告（report_...20261006_161502.json）"
        "`rate_limiter.success_requests=70` ⇒ 70×2s=140s，占扫描耗时 1708s 的"
        "**8.2%** ⇒ **AI 节流不是耗时主要矛盾**，调它最多省 2 分钟。"
    ),
    "fixture_covers_tool_layer": (
        "实测 2026-10-06：fixture 通过替换模块 async_get/async_post 注入 mock，"
        "**只覆盖引擎判定逻辑层**，抓不到配置层/工具层/路径层/流水线层"
        "（工具型引擎一个 yaml fixture 都没有）。"
        "误以为「fixture 全绿 = 能力全活」会漏掉整整一层。"
    ),
    "engine_count_45_capabilities": (
        "实测 2026-10-06：`tool_directory.yaml` 的 `capabilities` 段是 **15 项**，"
        "不是 45（45 是把嵌套键也算进去的grep 误计）。"
        "权威口径：引擎 87 / 治理工具 30 / capabilities 15。"
    ),
    "58_engines_without_fixture": (
        "实测 2026-10-06：**85/87 个引擎有 fixture**，无 fixture 的只有 2 个"
        "（exposure_fingerprint / fastjson_deserialization）。"
        "按 58 排优先级会把 83 个已覆盖引擎重复审计一遍。"
    ),
}


def _canonical_text() -> str:
    assert CANONICAL.is_file(), (
        f"canonical 记忆文件不存在：{CANONICAL}\n"
        "  ⇒ `.codebuddy/memory/MEMORY.md` 是本项目**唯一**长期记忆位置"
        "（AGENTS.md 第一节约定）。"
    )
    return CANONICAL.read_text(encoding="utf-8")


# ============================================================
# ① 废弃目录里的事实性断言
# ============================================================
def test_deprecated_memory_dir_has_no_unchecked_facts():
    """⛔ 废弃目录里的表格必须带「⛔ 事实已废弃」警示块。

    事故（2026-10-06 实测）：`.workbuddy/memory/MEMORY.md`
    顶部已写「⛔ 本目录已废弃，请不要再往这里写」，
    **但正文表格里仍写着** `semgrep | Python 3.14 无 wheel`
    ⇒ 我据此差点判定"SAST 装不了、不用修"，
    而实测 `pip install semgrep` **成功**。

    ⇒ 🔑 **"声明废弃"不等于"内容不会被读"。**
    AI 读文件时正文表格比顶部的废弃声明更"像事实"。
    ⇒ 必须在表格**正上方**插入显式警示块。
    """
    if not DEPRECATED.is_dir():
        return  # 目录已清理，无需守

    offenders: list[str] = []
    for md in sorted(DEPRECATED.glob("*.md")):
        text = md.read_text(encoding="utf-8")
        # 找出所有 markdown 表格的首行位置
        lines = text.split("\n")
        table_at = [
            i
            for i, ln in enumerate(lines)
            if ln.strip().startswith("|") and i + 1 < len(lines)
            and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1])
        ]
        if not table_at:
            continue
        # ⚠️ 必须对**每一张**表检查，不能只看第一张
        #（2026-10-06 实测踩坑：文件里有 2 张表，我只在第一张前插了警示块，
        #  守卫只查第一张 ⇒ 第二张「成本结构」表未被覆盖，守卫报了它）。
        for tbl in table_at:
            window = "\n".join(lines[max(0, tbl - 22):tbl])
            if "⛔⛔ 下方表格内的事实" not in window:
                offenders.append(f"{md.name}:{tbl + 1}")
    assert not offenders, (
        f"废弃记忆目录里有表格**没被废弃警示覆盖**：{offenders}\n"
        "  ⇒ 正文表格会被后续 AI 当成**现状事实**读"
        "（实测就栽过：semgrep「无 wheel」的过期断言藏在表格里）。\n"
        "  修法：在该表格正上方插入 "
        "`> ## ⛔⛔ 下方表格内的事实**全部已废弃**…` 警示块。"
    )


# ============================================================
# ② canonical 规模失控
# ============================================================
def test_canonical_memory_size_is_bounded():
    """⛔ `MEMORY.md` 不得无限膨胀（只增不减 ⇒ 无人敢信）。

    实测 2026-10-06：已 65 KB / 993 行。
    它设计上只该存**结论 + 判据**，当日推理过程应下沉到 `YYYY-MM-DD.md`。

    🔑 定上限的依据是**可用性**，不是审美：
    一份没人读完、没人敢信的记忆等于没有记忆；
    「只增不减」与代码库腐化是同一种机制。
    """
    size = CANONICAL.stat().st_size
    lines = len(CANONICAL.read_text(encoding="utf-8").splitlines())
    # 2026-10-24 新增余量预警：用到 85% 就发 warning（不判红），给的是提前量。
    # 为什么加：原本只有「超上限才红」一道闸，实测一天可写 22KB ⇒
    # 余量 14% 时毫无提示，下一次追加就爆。预警让人在爆之前就搬。
    _warn_at = int(MEMORY_MAX_BYTES * 0.85)
    if size > _warn_at:
        import warnings as _w
        _w.warn(
            f"MEMORY.md 已用 {size / 1024:.0f}KB / {MEMORY_MAX_BYTES / 1024:.0f}KB"
            f"（{size * 100.0 / MEMORY_MAX_BYTES:.1f}%），余量仅 "
            f"{(MEMORY_MAX_BYTES - size) / 1024:.1f}KB。请把过程性内容下沉到当日日志、"
            "历史深度复盘搬到 archive/，MEMORY 只留结论 + 判据。",
            UserWarning,
            stacklevel=2,
        )
    assert size <= MEMORY_MAX_BYTES, (
        f"canonical MEMORY.md 已达 {size / 1024:.0f} KB"
        f"（上限 {MEMORY_MAX_BYTES / 1024:.0f} KB），{lines} 行。\n"
        "  ⇒ 判据：超过这个量级，**没有人会读完它**，"
        "而未被读到的条目等同于不存在——\n"
        "     尤其是其中的「过期项」会继续误导人（今天已栽过一次）。\n"
        "  修法：把当日推理过程下沉到 `.codebuddy/memory/YYYY-MM-DD.md`，"
        "MEMORY.md 只留结论 + 判据 + 指向详情的链接。"
    )
    # 2026-11-03 修：`MEMORY_MAX_LINES` 此前是**死常量**——声明了 1400 却从未参与
    # 任何断言，唯一生效的闸只有字节数。死常量的坏处不是"少一道闸"，而是它让读代码
    # 的人以为行数受控（字节上限对"短行很多"的文件并不敏感）。
    assert lines <= MEMORY_MAX_LINES, (
        f"canonical MEMORY.md 已到 {lines} 行（上限 {MEMORY_MAX_LINES} 行，"
        f"{size / 1024:.0f}KB）。\n"
        "  ⇒ 行数上限管的是**条数**：字节没超但条数爆炸时，同样没人读得完。\n"
        "  修法：合并同型条目、把展开的复盘搬到 archive/。"
    )


# ============================================================
# ③ 已知过期项被写回
# ============================================================
def test_known_stale_claims_are_not_reintroduced():
    """⛔ 已被实测证伪的断言**不得**重新写进 canonical。

    这条是**前向**守卫：上面两条管"现在有什么"，
    这条管"别把已知错误再抄回来"。

    抄回过期断言的动机很朴素：写新文档时为了让上下文自洽，
    会顺手引用"以前也遇到过 X"——而那个 X 可能已经被推翻。
    """
    text = _canonical_text()

    forbidden = {
        "semgrep": ("semgrep 在 python 3.14 无 wheel",
                    "semgrep | python 3.14 无 wheel"),
        "ai_interval": ("ai_call_min_interval_s=2 硬编码",
                        "ai_call_min_interval_s 是硬编码"),
        "fixture": ("fixture 全绿 = 所有能力都活着",
                    "fixture 覆盖全部能力"),
        "counts": ("45 项能力", "58 个引擎没有 fixture"),
    }
    hits: list[str] = []
    for key, phrases in forbidden.items():
        for p in phrases:
            for ln in text.split("\n"):
                if p in ln.lower():
                    # 允许出现，但必须带「已过期/已订正/实测」等标注
                    mark = ("过期", "订正", "错误", "实测", "误计", "不成立",
                            "已不是", "非 45", "只有 2 个", "覆盖不到", "抓不到",
                            # ⚠️ 2026-10-06 实测：原词表太窄，把
                            # 「⚠️「45 项能力」这个数字没有对应口径」这类
                            # **明确纠错语气**的行判成了"未标注" ⇒ 守卫假红。
                            "⚠️", "没有对应口径", "禁止", "撤销", "不要", "别",
                            "误报", "假绿", "已改", "而非",
                            # ⚠️ 2026-10-06 实测误判（变异跑完后仍红）：
                            #   「**正文表格里仍写着** `semgrep | Python 3.14 无 wheel`」
                            #   这行是在**描述那个过期断言**（正确做法），
                            #   但守卫只看到字符串本身 ⇒ 判成"重新写回"。
                            # ⇒ 描述性语气也要算标注：「仍写着」「已过期」
                            #   「不再」「曾经」「曾」。
                            "仍写着", "已过期", "不再", "曾经", "曾", "旧条目",
                            "旧断言", "推翻", "纠错")
                    if not any(m in ln for m in mark):
                        hits.append(f"{key}: {ln.strip()[:70]}")
    assert not hits, (
        "以下**已被实测证伪**的断言被重新写进了 canonical MEMORY.md：\n"
        + "\n".join(f"  - {h}" for h in hits)
        + "\n\n⇒ 对面给的每条已知错误：\n"
        + "\n".join(f"  · {k}: {v}" for k, v in KNOWN_STALE_CLAIMS.items())
        + "\n\n🔑 抄回过期断言的动机很朴素：写新文档时让上下文自洽。"
        "若确认某条已被推翻，请在 MEMORY.md 里标注「已过期」而不是直接沿用。"
    )


def test_stale_claim_registry_is_non_empty():
    """本文件里的过期清单必须非空且每条带实测证据。

    防止有人把这个清单清空 —— 它是"已知错误"的唯一记录，
    清空后同样的错误会被反复重新发现。
    """
    assert len(KNOWN_STALE_CLAIMS) >= 4, (
        f"KNOWN_STALE_CLAIMS 只有 {len(KNOWN_STALE_CLAIMS)} 条，"
        "本轮实测出5 条（semgrep wheel / AI 间隔 / fixture 边界 / "
        "45 项能力 / 58 引擎）"
    )
    for key, why in KNOWN_STALE_CLAIMS.items():
        assert re.search(r"实测|实跑|已核对", why), (
            f"KNOWN_STALE_CLAIMS[{key!r}] 的理由缺少实测证据：{why!r}\n"
            "  ⇒ 无证据的「已过期」与无证据的「已废弃」同样不可信"
        )
        assert len(why) >= 30, (
            f"KNOWN_STALE_CLAIMS[{key!r}] 的理由过短（{len(why)} 字符），"
            "应写清「实测什么 ⇒ 结论是什么 ⇒ 照旧结论会做错什么决定」"
        )


def test_incident_records_are_registered_in_index():
    """⛔ 每篇事故档案都必须在 `docs/records/incidents/INDEX.md` 登记。

    为什么需要这条（2026-11-01 实测）：
    `INDEX.md` 自己在正文里写着「新增事故记录请沿用 `YYYY-MM-DD-<slug>.md`
    命名，**并在下表登记**」，但截至本轮，仓内 **2026-10-31 与 2026-11-01 的 7 篇
    事故档案全部未登记**（`Select-String "2026-11-01|2026-10-31"` 零命中），
    要靠人翻目录才发现 —— 而"翻目录"从来不会自动发生。

    ⇒ 与 `MEMORY.md` 的 stale-claim 守卫同型：**没被登记的事故等于没发生过**。
      后续 AI/人不会读到它，同类坑照原样再踩一次（本轮 nuclei 五连坑、
      HostHeaderEngine 的 CDN 错误页 FP 都是这个模式）。
    """
    assert INCIDENTS_DIR.is_dir(), (
        f"事故档案目录不存在：{INCIDENTS_DIR}\n"
        "  ⇒ AGENTS.md 第一节：正式过程记录放 `docs/records/`。"
    )
    files = sorted(p.name for p in INCIDENTS_DIR.glob("*.md") if p.name != "INDEX.md")
    # 反向对照：目录扫空了会让下面的「全部已登记」空过（守卫失明）。
    assert len(files) >= 50, (
        f"只扫到 {len(files)} 篇事故档案 —— 目录结构变动或 glob 失效，"
        "本守卫会**空过**（比没有守卫更坏）。"
    )
    index_text = INCIDENTS_INDEX.read_text(encoding="utf-8")
    unregistered = [n for n in files if n not in index_text]
    assert not unregistered, (
        f"有 {len(unregistered)} 篇事故档案未在 INDEX.md 登记：\n"
        + "\n".join(f"  - docs/records/incidents/{n}" for n in unregistered)
        + "\n\n⇒ INDEX.md 开头明文要求「新增事故记录…并在下表登记」。"
        "\n   🔑 未登记 = 后续 AI 读不到 = 同类事故照原样重犯"
        "（实证：7 篇 nuclei/FP 事故档案长期躺在目录里没人知道）。"
        "\n   修法：在 INDEX.md「一、已归档事故」表末补一行"
        "（日期 / 标题 / 原始位置 / 一句话结论 / 文件链接）。"
    )


def test_incident_index_has_no_dead_links():
    """⛔ `INDEX.md` 的链接不得指向不存在的文件（改名后必须同步）。

    反向失效：档案被改名/删除后，INDEX 里的行会变成"看起来有据可查、
    实际点不开"的空指针 —— 比漏登记更难发现（读者以为存在）。
    """
    index_text = INCIDENTS_INDEX.read_text(encoding="utf-8")
    dead: list[str] = []
    for target in re.findall(r"\]\(([^)]+)\)", index_text):
        if target.startswith("http") or target.startswith(".."):
            continue  # 目录外引用（如 ../AD_ATTACK_PATH_DELIVERY_*.md）单独维护
        path = (INCIDENTS_DIR / target.lstrip("./")).resolve()
        if not path.is_file():
            dead.append(target)
    assert not dead, (
        "INDEX.md 里存在死链（文件已改名或删除）：\n"
        + "\n".join(f"  - {d}" for d in sorted(set(dead)))
        + "\n\n⇒ 死链让「有据可查」变成空指针：读者以为档案在，实际点不开。"
        "\n   修法：档案改名时同步改 INDEX 行；删除档案时同步删行。"
    )


def _index_table_faults(text: str) -> list[str]:
    """找出 markdown 表格的结构性故障（粘连行 / 列数不一致）。

    为什么要单独抽成函数：守卫本体必须能被打红。下面
    `test_incident_index_has_no_merged_rows` 会拿合成文本喂它，
    证明「真的有故障时它确实报」，而不是只看真实文件碰巧没故障。

    判据必须是「数据行比表头宽」而不是「一行里出现两个日期」——
    表格正文完全可能写出日期（`2026-11-02` 那行就写着
    "2026-11-01 真实 FP 修完后用户质疑…"，结构正常但 dates==2）。
    """
    lines = text.splitlines()
    faults: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if not line.startswith("|"):
            i += 1
            continue
        header_no = i + 1
        expected = line.count("|")
        j = i + 1
        while j < n and lines[j].startswith("|"):
            pipes = lines[j].count("|")
            if pipes != expected:
                faults.append(
                    f"  :{header_no} 表头 {expected} 个竖线，:{j + 1} 数据行 {pipes} 个"
                    + ("（比表头宽 ⇒ 两行被粘成一行）" if pipes > expected else "（比表头窄 ⇒ 单元格缺失）")
                )
            j += 1
        i = j
    return faults


def test_incident_index_has_no_merged_rows():
    """⛔ `INDEX.md` 的表格不得有粘连行 / 缺格行（2026-11-04 实测）。

    实测故障：「一、已归档事故」表里 `2026-11-02 response-origin-shared-fact-layer`
    那行的行尾 ` |` 与下一行行首 `| ` 之间少了换行，两行被写成一行
    （`pipes=12`、`dates=3`）。肉眼几乎看不出——因为前一行末尾与后一行开头
    都是 `|`，读起来像多了一格，渲染出来的表格却把后一条事故整段塞进
    「文件」列。

    🔑 为什么这条要和「登记/死链」分开写：那两个守卫只看**链接字符串在不在**，
    而粘连行里的链接**照样在**（被吞进合并的那一行）⇒ 两个守卫全绿，
    但人读到的表格已经错位。
    """
    text = INCIDENTS_INDEX.read_text(encoding="utf-8")
    tables = text.count("\n|")
    # 反向对照：解析退化成 0 张表时，下面的「无故障」是**空过**，比没有守卫更坏。
    assert tables >= 50, (
        f"只解析到 {tables} 行表格 —— INDEX.md 结构变动或判据失效，"
        "本守卫会空过。"
    )
    faults = _index_table_faults(text)
    assert not faults, (
        f"INDEX.md 表格结构故障 {len(faults)} 处：\n"
        + "\n".join(faults)
        + "\n\n⇒ 粘连行里的链接**照样存在**，所以「登记」「死链」两个守卫都不会报；"
        "\n   但渲染出来的表格把两条事故挤进同一行，人读到的是错位的。"
        "\n   修法：在行尾 ` |` 与下一行 `| ` 之间补一个换行（不要动任何字符内容）。"
    )


def test_merged_row_detector_has_teeth():
    """负向对照：合成一段粘连表格，`_index_table_faults` 必须报出来。

    没有这条，上面那个守卫只是「当前文件碰巧没故障」的陈述，
    而不是「有故障时它会红」的证明——两者的差别就是装饰与守卫的差别。
    """
    merged = "| a | b |\n|---|---|\n| 1 | 2 || 3 | 4 |\n"
    faults = _index_table_faults(merged)
    assert faults, "粘连行（数据行 6 个竖线 vs 表头 4 个）没有被识别 ⇒ 守卫失明"

    narrow = "| a | b | c |\n|---|---|---|\n| 1 | 2 |\n"
    assert _index_table_faults(narrow), "缺格行没有被识别 ⇒ 守卫失明"

    healthy = "| a | b |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |\n"
    assert _index_table_faults(healthy) == [], (
        "健康的表格被误报 ⇒ 守卫会把人逼成「改了源码让它闭嘴」，比没有守卫更坏"
    )


def test_canonical_memory_points_to_daily_logs():
    """⛔ canonical MEMORY.md 必须有「当日日志」的去向指引。

    若没有指引，后续 AI 只会往 MEMORY.md 追加 ⇒ 单文件无限膨胀。
    """
    text = _canonical_text()
    assert ("YYYY-MM-DD" in text or "每日日志" in text or "当日日志" in text), (
        "canonical MEMORY.md 里没有说明「当日推理过程应写去 YYYY-MM-DD.md」\n"
        "  ⇒ 后续 AI 只会持续追加本文件 ⇒ 规模失控（当前已 65 KB / 993 行）。\n"
        "  修法：加一句明确指引。"
    )