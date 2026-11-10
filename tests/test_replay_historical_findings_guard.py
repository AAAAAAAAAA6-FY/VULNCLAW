# -*- coding: utf-8 -*-
"""回放判据守卫：三类历史 UNMAPPED 判据（值/行为）+ 变异阳性对照。

新建理由（AGENTS.md「不新建文件除非确需且先说明理由」）：
窄搜 tests/ 已确认没有针对 ``scripts/replay_historical_findings.py`` 四值判据的守卫
（test_replay_record.py / test_http_dedup_replay.py / test_handoff_replay.py 是别的回放功能），
用户「完成 5」授权在 tests/ 追加/新建 replay 守卫。故新建本文件。

背景：上一轮全量回放 12 条 UNMAPPED =
  5 条「发现目录:*」(ffuf 链路, payload 空) + 6 条「XSS跨站脚本」(type 已废弃, payload 空)
  + 1 条「文件上传端点发现」(payload 空, engine=file_upload)。
本守卫不复算历史 evidence、不跑真实扫描、不发网络请求：用 mock 的 fetch_cached 喂本次
「实测响应值」驱动 Replayer.judge()，断言三类各自落到可离线复算的 verdict，并把判据里的
生产函数（XSSEngine._is_param_reflected / directory_ffuf._parse_ffuf_stdout_rows）做行为
落点校验。变异阳性对照：把判据改坏 / 把生产解析器架空 → 守卫必须变红（防恒绿）。
"""
import asyncio
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
SCRIPT = ROOT / "scripts" / "replay_historical_findings.py"
ROOT_URL = "http://testaspnet.vulnweb.com"

STILL = "STILL_REPORTS"
NOT = "NOT_REPORTED"
UNMAPPED = "UNMAPPED"
ERROR = "ERROR"

# 三类 12 条历史 UNMAPPED 的逐条 fixture（idx / type / url / parameter / payload / engine）
DIRECTORY = [
    (44, "发现目录: /login.aspx", ROOT_URL + "/login.aspx"),
    (45, "发现目录: /robots.txt", ROOT_URL + "/robots.txt"),
    (46, "发现目录: /temp", ROOT_URL + "/temp"),
    (47, "发现目录: /images", ROOT_URL + "/images"),
    (48, "发现目录: /cgi-bin", ROOT_URL + "/cgi-bin"),
]
XSS = [
    (49, "XSS跨站脚本", ROOT_URL, "tbUsername"),
    (53, "XSS跨站脚本", ROOT_URL, "id"),
    (54, "XSS跨站脚本", ROOT_URL + "/login.aspx", "__VIEWSTATE"),
    (58, "XSS跨站脚本", ROOT_URL, "__VIEWSTATE"),
    (60, "XSS跨站脚本", ROOT_URL + "/ReadNews.aspx", "__VIEWSTATE"),
    (63, "XSS跨站脚本", ROOT_URL + "/Signup.aspx", "btnSignup"),
]
UPLOAD = [
    (69, "文件上传端点发现", ROOT_URL, "file"),
]
NEG_DIR = (900, "发现目录: /THIS_PATH_DOES_NOT_EXIST_zzz998",
           ROOT_URL + "/THIS_PATH_DOES_NOT_EXIST_zzz998")

DIRECTORY_IDXS = {x[0] for x in DIRECTORY}
XSS_IDXS = {x[0] for x in XSS}
UPLOAD_IDXS = {x[0] for x in UPLOAD}
THREE_CLASS_IDXS = DIRECTORY_IDXS | XSS_IDXS | UPLOAD_IDXS

ROOT_BODY = ("<html><head><title>acublog news</title></head>"
             "<body><form action='x'><input type=file name=file></form></body></html>")
# 本次「实测响应值」——来自同一白名单靶场的端点存活采样（200 / 403 / 404），
# 判据由这些值决定 verdict，守卫不写死 verdict。
RESPONSES = {
    ROOT_URL + "/login.aspx": (200, "<html><title>login</title>login form</html>", {}),
    ROOT_URL + "/robots.txt": (200, "User-agent: *\nDisallow: /", {}),
    ROOT_URL + "/temp": (403, "<html>403 Forbidden</html>", {}),
    ROOT_URL + "/images": (403, "<html>403 Forbidden</html>", {}),
    ROOT_URL + "/cgi-bin": (403, "<html>403 Forbidden</html>", {}),
    ROOT_URL: (200, ROOT_BODY, {}),
    ROOT_URL + "/ReadNews.aspx": (200, ROOT_BODY, {}),
    ROOT_URL + "/Signup.aspx": (200, ROOT_BODY, {}),
    NEG_DIR[2]: (404, "<html>404 Not Found</html>", {}),
}


def _finding(idx, ftype, url, param=None, engine=None):
    return idx, {
        "type": ftype, "url": url, "parameter": param,
        "payload": None, "engine": engine,
    }


def _all_findings():
    out = [_finding(i, t, u) for (i, t, u) in DIRECTORY]
    out += [_finding(i, t, u, p) for (i, t, u, p) in XSS]
    out += [_finding(i, t, u, p, "file_upload") for (i, t, u, p) in UPLOAD]
    return out


def _neg_finding():
    return _finding(NEG_DIR[0], NEG_DIR[1], NEG_DIR[2])


@pytest.fixture(scope="module")
def rmod():
    spec = importlib.util.spec_from_file_location(
        "replay_historical_findings_guard_target", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _drive(mod, findings, monkeypatch, responses=None, probe_calls=None, probe_result=False):
    """用 mock 的 fetch_cached（喂实测响应值）驱动 Replayer.judge，全程不发网络请求。"""
    resp_map = RESPONSES if responses is None else responses

    async def fake_probe(self, url, param, normal_resp, parsed_query, session):
        if probe_calls is not None:
            probe_calls.append((url, param))
        return probe_result

    monkeypatch.setattr(mod.XSSEngine, "_is_param_reflected", fake_probe)

    async def _main():
        sem = asyncio.Semaphore(4)
        budget = mod.Budget(800)
        rp = mod.Replayer(session=object(), budget=budget, sem=sem)

        async def _cached(url):
            return resp_map.get(url, (200, ROOT_BODY, {}))

        rp.fetch_cached = _cached
        out = []
        for idx, f in findings:
            out.append(await rp.judge(idx, f, ROOT_URL))
        return out

    return asyncio.run(_main())


def _assert_three_classes_mapped(records):
    """核心守卫断言：凡属三类历史 UNMAPPED 的记录，不得退回 UNMAPPED/ERROR。

    变异阳性对照把判据改坏后重跑，本函数必须抛 AssertionError（守卫变红），
    否则就是恒绿假守卫。
    """
    seen = set()
    for r in records:
        if r["idx"] in THREE_CLASS_IDXS:
            assert r["verdict"] not in (UNMAPPED, ERROR), (
                f"idx={r['idx']} type={r.get('type')!r} 退回 {r['verdict']}："
                f"note={r.get('note')!r}")
            seen.add(r["idx"])
    return seen


def test_three_classes_no_longer_unmapped(rmod, monkeypatch):
    records = _drive(rmod, _all_findings(), monkeypatch)
    seen = _assert_three_classes_mapped(records)
    assert seen == THREE_CLASS_IDXS, f"三类未全覆盖: 缺 {THREE_CLASS_IDXS - seen}"

    by = {r["idx"]: r for r in records}
    # 目录 5 条：端点存活判据离线复算 ⇒ 仍可发现（200/403 命中可达表 + 内容判据）
    for idx in DIRECTORY_IDXS:
        r = by[idx]
        assert r["verdict"] == STILL, f"idx={idx} {r['verdict']} note={r['note']}"
        assert "_parse_ffuf_stdout_rows" in r["criterion"]
        assert "WELLKNOWN_REACHABLE_STATUS" in r["criterion"]
        assert "HTTP " in r["note"] and "复算" in r["note"]
    # 废弃 XSS 6 条：type 已废弃 + 无 payload ⇒ 显式 NOT（不伪造 STILL）
    for idx in XSS_IDXS:
        r = by[idx]
        assert r["verdict"] == NOT, f"idx={idx} {r['verdict']}"
        assert "_is_param_reflected" in r["criterion"]
        assert "已废弃" in r["note"] and "payload 为空" in r["note"]
        assert "NOT_REPORTED" in r["note"]
    # 文件上传端点 1 条：复用 _judge_upload（端点存活 + 上传参数语义） ⇒ STILL
    r = by[69]
    assert r["verdict"] == STILL, f"idx=69 {r['verdict']} note={r['note']}"
    assert "FileUploadEngine" in r["criterion"]

    # 回归哨兵：旧的「直接判 UNMAPPED」硬编码文案必须已从源码消失
    src = SCRIPT.read_text(encoding="utf-8")
    assert "不是可离线复算的 Python 判据" not in src
    assert "已不再产出" not in src


def test_directory_404_negative_control_is_not_discoverable(rmod, monkeypatch):
    """负向对照：404 端点不在可达表 ⇒ NOT，证明目录判据不是恒 STILL。"""
    records = _drive(rmod, [_neg_finding()], monkeypatch)
    r = records[0]
    assert r["verdict"] == NOT, f"404 端点被误判 {r['verdict']}: {r['note']}"
    assert "404" in r["note"]


def test_legacy_xss_uses_production_reflection_probe(rmod, monkeypatch):
    """行为落点：6 条 legacy XSS 各调一次生产 _is_param_reflected（url/param 正确）。"""
    calls = []
    records = _drive(rmod, [_finding(i, t, u, p) for (i, t, u, p) in XSS],
                     monkeypatch, probe_calls=calls)
    assert len(calls) == 6, f"反射探针调用次数异常: {calls}"
    assert [c[1] for c in calls] == ["tbUsername", "id", "__VIEWSTATE",
                                     "__VIEWSTATE", "__VIEWSTATE", "btnSignup"]
    assert all(c[0].startswith(ROOT_URL) for c in calls)
    assert all(r["verdict"] == NOT for r in records)
    assert all("实测=False" in r["note"] for r in records)


def _mutant_unmapped(mod):
    async def broken_dir(self, idx, f, ftype, url, root):
        return mod._jsonl_record(idx, f, UNMAPPED, None, None, "无对应判据", "mutant: 目录判据被删")

    async def broken_xss(self, idx, f, url, param):
        return mod._jsonl_record(idx, f, UNMAPPED, None, None, "无对应判据", "mutant: legacy XSS 判据被删")

    def broken_upload(self, idx, f, url, param, base_text):
        return mod._jsonl_record(idx, f, UNMAPPED, None, None, "无对应判据", "mutant: 上传判据被删")

    return broken_dir, broken_xss, broken_upload


def test_mutation_directory_judge_removed_turns_guard_red(rmod, monkeypatch):
    """变异阳性对照 ①：把目录判据改回 UNMAPPED ⇒ 守卫变红。"""
    broken_dir, _, _ = _mutant_unmapped(rmod)
    monkeypatch.setattr(rmod.Replayer, "_judge_directory", broken_dir)
    records = _drive(rmod, [_finding(i, t, u) for (i, t, u) in DIRECTORY], monkeypatch)
    assert all(r["verdict"] == UNMAPPED for r in records)
    with pytest.raises(AssertionError):
        _assert_three_classes_mapped(records)


def test_mutation_legacy_xss_judge_removed_turns_guard_red(rmod, monkeypatch):
    """变异阳性对照 ②：把 legacy XSS 判据改回 UNMAPPED ⇒ 守卫变红。"""
    _, broken_xss, _ = _mutant_unmapped(rmod)
    monkeypatch.setattr(rmod.Replayer, "_judge_legacy_xss", broken_xss)
    records = _drive(rmod, [_finding(i, t, u, p) for (i, t, u, p) in XSS], monkeypatch)
    assert all(r["verdict"] == UNMAPPED for r in records)
    with pytest.raises(AssertionError):
        _assert_three_classes_mapped(records)


def test_mutation_upload_judge_removed_turns_guard_red(rmod, monkeypatch):
    """变异阳性对照 ③：把 _judge_upload 改回 UNMAPPED ⇒ 守卫变红。"""
    _, _, broken_upload = _mutant_unmapped(rmod)
    monkeypatch.setattr(rmod.Replayer, "_judge_upload", broken_upload)
    records = _drive(rmod, [_finding(i, t, u, p, "file_upload")
                            for (i, t, u, p) in UPLOAD], monkeypatch)
    assert all(r["verdict"] == UNMAPPED for r in records)
    with pytest.raises(AssertionError):
        _assert_three_classes_mapped(records)


def test_mutation_ffuf_parser_disabled_yields_error_not_still(rmod, monkeypatch):
    """变异阳性对照 ④：架空生产 ffuf 解析器 ⇒ 目录判据落 ERROR（不是恒 STILL），
    证明判据真的经过 directory_ffuf._parse_ffuf_stdout_rows 这一行为落点。"""
    import vulnclaw.modules.vuln_scanner.directory_ffuf as dff

    monkeypatch.setattr(dff, "_parse_ffuf_stdout_rows", lambda stdout: [])
    records = _drive(rmod, [_finding(i, t, u) for (i, t, u) in DIRECTORY], monkeypatch)
    assert all(r["verdict"] == ERROR for r in records), (
        f"解析器被架空却没落 ERROR: {[r['verdict'] for r in records]}")
    with pytest.raises(AssertionError):
        _assert_three_classes_mapped(records)


def test_legacy_xss_reflection_true_still_not_reported(rmod, monkeypatch):
    """真实靶场里 _is_param_reflected 实测=True（本轮全量回放 6 条即如此）也必须恒 NOT：
    反射态只是旁证，不构成 XSS 复核结论；无 payload + type 已废弃 ⇒ 不伪造 STILL。
    这一用例把「别静默、别伪造 STILL」钉在行为上，而不是只覆盖 mock=False 的分支。"""
    records = _drive(rmod, [_finding(i, t, u, p) for (i, t, u, p) in XSS],
                     monkeypatch, probe_result=True)
    assert len(records) == 6
    assert all(r["verdict"] == NOT for r in records), "反射探针为 True 时伪造了 STILL_REPORTS"
    assert all("实测=True" in r["note"] for r in records)
    assert all("NOT_REPORTED" in r["note"] and "不伪造 STILL" in r["note"]
               for r in records)
