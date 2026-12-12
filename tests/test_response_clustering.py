# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""响应模板聚类：`template_id` 骨架指纹 + 有界线程安全缓存。

本文件测的是 `docs/design/RESPONSE_PROVENANCE_CONTRACT.md` 里 `template_id` 那一格。
判据不是「代码能跑」，而是**两个方向同时成立**：

- 同模板不同实例 ⇒ **同簇**（否则 30 个 vhost 每次都要各付一次 LLM 钱）；
- 不同模板 ⇒ **不同簇**（否则把「这份响应是谁生成的」结论错误复用 ⇒ 直接误报）。

⚠️ 权重刻意不对称：漏聚只多花钱，错聚会造误报。所以反例（不同簇）写得比正例更狠，
包括 2026-11-01 实测里最容易踩的那个坑：Cloudflare 的 409 与自建反代的 409 状态码相同。
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading

import pytest

from vulnclaw.core.response_clustering import (
    TemplateCluster,
    normalize_body,
    template_id,
)


# ---------------------------------------------------------------------------
# fixtures：直接来自 2026-11-01 真实站点实测的响应形态
# ---------------------------------------------------------------------------
CF_409 = (
    "<html><head><title>Error | reflection-test-123456.com | Cloudflare</title></head>"
    "<body><h1>Bad request syntax</h1>"
    "<p>Cloudflare Ray ID: 8a1b2c3d4e5f</p>"
    "<p>Performance &amp; security by Cloudflare</p></body></html>"
)

APP_HOME = (
    "<html><head><title>ACME Portal</title></head><body>"
    "<h1>Welcome to the ACME customer portal</h1>"
    "<p>Sign in to manage your subscriptions, invoices and API keys.</p>"
    "<nav><a href='/login'>Sign in</a> <a href='/pricing'>Pricing</a></nav>"
    "</body></html>"
)

APP_404 = (
    "<html><head><title>ACME Portal</title></head><body>"
    "<h1>Page not found</h1>"
    "<p>The page you requested could not be found. Check the URL and try again.</p>"
    "<nav><a href='/'>Back to home</a></nav></body></html>"
)

NGINX_404 = (
    "<html><head><title>404 Not Found</title></head><body>"
    "<center><h1>404 Not Found</h1></center>"
    "<hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>"
)

# 自建反代（Envoy 风格）的 409：状态码与 CF 相同，但正文语义完全不同 ——
# 这是「不能把所有 409 归成一类」的反例。
SELF_HOSTED_409 = (
    "<html><head><title>409 Conflict</title></head><body>"
    "<h1>Conflict</h1><p>Request violates upstream route constraint: body too large.</p>"
    "<p>request_id: 3f2a9c1d77b04e6a</p></body></html>"
)


# ---------------------------------------------------------------------------
# 一、应当同簇（同模板不同实例）
# ---------------------------------------------------------------------------
class TestSameTemplateStaysTogether:
    def test_cloudflare_409_ray_id_only_differs(self):
        """只改 Ray ID ⇒ 同簇（这是 30-vhost 场景能省 29 次 LLM 的直接前提）。"""
        a = template_id(409, CF_409)
        b = template_id(409, CF_409.replace("8a1b2c3d4e5f", "9f2e1d0c8b7a"))
        assert a == b, f"Ray ID 不同却拆成两簇：{a} vs {b}"

    def test_cloudflare_409_echoed_host_differs(self):
        """只改回显的 host（含回显端口/URL）⇒ 同簇。

        2026-11-01 的 30 条误报就是这个形态：边缘错误页把请求的 Host 原样写进标题。
        """
        a = template_id(409, CF_409)
        b = template_id(
            409,
            CF_409.replace("reflection-test-123456.com", "reflection-test-abcdef.com"),
        )
        c = template_id(
            409,
            CF_409.replace(
                "reflection-test-123456.com",
                "reflection-test-abcdef.com:8443",
            ),
        )
        assert a == b == c, f"回显 host 不同却拆簇：{a} / {b} / {c}"

    def test_nginx_404_same_template(self):
        """同一份 Nginx 404 页 ⇒ 同簇。"""
        assert template_id(404, NGINX_404) == template_id(404, NGINX_404)

    def test_nginx_404_ignores_volatile_numbers(self):
        """同一份 404 页的**纯实例变量**（计数/耗时/时间戳/后端 IP）变了 ⇒ 同簇。

        ⚠️ 这条一度是我自己写错的用例：原版往页尾追加了一句
        `served in 0.0123s, 48213 bytes` —— 数字确实被抹了，但**新增了单词**，
        骨架因此真的不同。数字抹除的契约是"只抹值、不抹句子"，用例要按契约写。
        """
        tmpl = (
            "<html><body><h1>404 Not Found</h1>"
            "<p>request {rid} handled in {ms}s from backend {ip} at {ts}</p>"
            "<p>nginx/1.18.0</p></body></html>"
        )
        a = template_id(404, tmpl.format(
            rid="48213", ms="0.0123", ip="10.1.2.3", ts="2026-11-01T02:24:07Z"))
        b = template_id(404, tmpl.format(
            rid="771902", ms="0.0041", ip="10.9.8.7", ts="2026-11-02T02:24:07Z"))
        assert a == b, f"纯实例变量变化却拆簇：{a} vs {b}"

    def test_new_sentence_in_body_is_a_different_template(self):
        """反过来钉住"抹值不抹句子"：真的多了内容 ⇒ 必须拆簇。"""
        assert template_id(404, NGINX_404) != template_id(
            404, NGINX_404.replace("</body>", "<p>served in 0.0123s</p></body>")
        )

    def test_content_type_boundary_is_not_an_instance_variable(self):
        """multipart 的 boundary 每请求都换：不能因它拆簇（真实踩过的坑）。"""
        a = template_id(200, "hello", {"Content-Type": "multipart/form-data; boundary=----9f2a"})
        b = template_id(200, "hello", {"Content-Type": "multipart/form-data; boundary=----7c1b"})
        assert a == b

    def test_header_case_and_order_insensitive(self):
        a = template_id(200, "ok", {"Server": "nginx", "Content-Type": "text/html"})
        b = template_id(200, "ok", {"content-type": "TEXT/HTML", "server": "NGINX"})
        assert a == b

    def test_accepts_bytes_and_none(self):
        """引擎侧返回形态不统一（bytes / str / None）⇒ 一律可用，绝不抛异常。"""
        assert template_id(200, "<html>ok</html>") == template_id(200, b"<html>ok</html>")
        assert isinstance(template_id(0, None), str)
        assert template_id(0, None) != template_id(200, None)


# ---------------------------------------------------------------------------
# 二、不应同簇（不同模板 —— 权重更高的一组）
# ---------------------------------------------------------------------------
class TestDifferentTemplatesStayApart:
    def test_app_home_vs_app_404(self):
        """应用首页 vs 应用错误页：内容语义不同 ⇒ 不同簇。"""
        assert template_id(200, APP_HOME) != template_id(404, APP_404)

    def test_status_bucket_has_priority(self):
        """200 正常页 vs 500 错误页：**同一份正文**也必须分簇（档位优先）。"""
        body = "<html><body><h1>Service status</h1><p>All systems operational</p></body></html>"
        assert template_id(200, body) != template_id(500, body)
        assert template_id(404, body) != template_id(503, body)

    def test_same_bucket_different_code_is_split(self):
        """档位相同、精确码不同 ⇒ 也拆（宁可多判一次，不可错并）。"""
        body = "<html><body><h1>Request rejected</h1></body></html>"
        assert template_id(404, body) != template_id(409, body)

    def test_cloudflare_409_vs_self_hosted_409(self):
        """⚠️ 头号坑：状态码都是 409，但模板骨架不同 ⇒ **必须**不同簇。

        若把「所有 409」归一成一类，边缘错误页的结论会被复用到应用层 409 上，
        等于用一个错误事实覆盖另一个 —— 这正是本模块要防的错聚。
        """
        assert template_id(409, CF_409) != template_id(409, SELF_HOSTED_409)

    def test_filename_is_skeleton_not_instance_variable(self):
        """`index.php` 与 `admin.php` 是**文件名词**，不是主机名：不能抹成同一簇。"""
        a = "<html><body><h1>Not Found</h1><p>The file /index.php does not exist.</p></body></html>"
        b = "<html><body><h1>Not Found</h1><p>The file /admin.php does not exist.</p></body></html>"
        assert template_id(404, a) != template_id(404, b)

    def test_semantically_different_error_text_stays_apart(self):
        a = "<html><body><h1>Forbidden</h1><p>You do not have permission.</p></body></html>"
        b = "<html><body><h1>Forbidden</h1><p>Blocked by security policy.</p></body></html>"
        assert template_id(403, a) != template_id(403, b)

    def test_json_error_payloads_stay_apart(self):
        a = '{"error": "invalid_token", "message": "Token expired"}'
        b = '{"error": "rate_limited", "message": "Too many requests"}'
        assert template_id(401, a) != template_id(401, b)

    def test_server_header_change_is_treated_as_different_template(self):
        """`server` / `x-powered-by` 是稳定头：不同实现 ⇒ 拆（拆错只多判一次）。"""
        assert template_id(404, NGINX_404, {"Server": "nginx/1.18.0"}) != template_id(
            404, NGINX_404, {"Server": "Apache/2.4.41"}
        )


# ---------------------------------------------------------------------------
# 三、确定性（跨进程可回归）
# ---------------------------------------------------------------------------
class TestDeterminism:
    def test_same_input_same_output_twice(self):
        assert template_id(409, CF_409) == template_id(409, CF_409)
        assert template_id(409, CF_409, {"Server": "cloudflare"}) == template_id(
            409, CF_409, {"Server": "cloudflare"}
        )

    def test_stable_across_processes_and_hash_seeds(self):
        """跨进程 + 不同 PYTHONHASHSEED 都必须同值。

        为什么单测这一条：内置 `hash()` 受 `PYTHONHASHSEED` 影响 ⇒ 换进程就换指纹 ⇒
        缓存跨进程失效、`benchmark.py` 的 368 TP / 25 FN / 0 FP 基线不可复现。
        这里真起两个解释器（seed=0 / seed=1）比对输出，不靠"我看代码里没用 hash"。
        """
        code = (
            "import sys;"
            "sys.path.insert(0, r'%s');"
            "from vulnclaw.core.response_clustering import template_id;"
            "print(template_id(409, sys.argv[1]))"
        ) % os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
        outs = []
        for seed in ("0", "1"):
            env = dict(os.environ)
            env["PYTHONHASHSEED"] = seed
            proc = subprocess.run(
                [sys.executable, "-X", "utf8", "-c", code, CF_409],
                capture_output=True, text=True, encoding="utf-8", env=env, timeout=60,
                stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
            )
            assert proc.returncode == 0, f"子进程失败(seed={seed}): {proc.stderr[-500:]}"
            outs.append(proc.stdout.strip())
        assert outs[0] == outs[1] == template_id(409, CF_409), (
            f"跨进程指纹不一致：PYTHONHASHSEED=0 ⇒ {outs[0]}，"
            f"=1 ⇒ {outs[1]}，本进程 ⇒ {template_id(409, CF_409)}"
        )

    def test_fingerprint_shape(self):
        """形态 `<档位>-<16 位十六进制>`：日志里能一眼看出档位，排障才可能。"""
        tid = template_id(404, NGINX_404)
        bucket, _, digest = tid.partition("-")
        assert bucket == "4xx"
        assert len(digest) == 16
        assert all(c in "0123456789abcdef" for c in digest)


# ---------------------------------------------------------------------------
# 四、有界性与线程安全
# ---------------------------------------------------------------------------
class TestBoundedCache:
    def test_1000_distinct_templates_do_not_grow_without_bound(self):
        """塞 1000 条互不相同的模板 ⇒ 驻留簇数 ≤ capacity（不无限增长）。"""
        cluster = TemplateCluster(capacity=64)
        for i in range(1000):
            cluster.add(500, f"<html><body><h1>failure mode {i:04d} on node X</h2>{i}</body></html>")
        stats = cluster.stats()
        assert stats["seen"] == 1000
        assert stats["clusters"] <= 64, f"缓存越界：clusters={stats['clusters']}"
        assert len(cluster) <= 64
        assert stats["capacity"] == 64
        assert stats["evicted"] >= 1000 - 64

    def test_capacity_one_is_degenerate_but_safe(self):
        cluster = TemplateCluster(capacity=1)
        for i in range(10):
            cluster.add(200, f"page {i}")
        assert len(cluster) <= 1

    def test_invalid_capacity_rejected(self):
        with pytest.raises(ValueError):
            TemplateCluster(capacity=0)

    def test_survives_concurrent_adds(self):
        """8 线程 × 200 次同一模板 ⇒ 1 簇 / seen=1600（并发扫描下计数不丢）。"""
        cluster = TemplateCluster(capacity=32)
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                for _ in range(200):
                    cluster.add(409, CF_409)
            except BaseException as exc:  # noqa: BLE001 - 线程里的异常必须显式带回主线程
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        # 2026-11-03 修：`join()` 无超时 —— 8 个线程同时写同一 cluster，
        # 一旦 add() 的锁有环（正是这条用例要验证的地方），pytest 会永久挂住，
        # 而且挂住时连进度都不刷新，只能靠外部 timeout 强杀。
        for t in threads:
            t.join(timeout=30)
        hung = [t for t in threads if t.is_alive()]
        assert not hung, (
            f"{len(hung)}/{len(threads)} 个线程 30s 内没有结束 ⇒ cluster.add() 死锁了。"
            f" 已写入 {cluster.stats().get('seen')} 条，期望 1600。"
        )
        assert not errors, f"并发写入抛异常：{errors[:3]}"
        stats = cluster.stats()
        assert stats["seen"] == 1600
        assert stats["clusters"] == 1
        assert stats["dedup_ratio"] == 1600.0


# ---------------------------------------------------------------------------
# 五、dedup_ratio 语义（直接对应"省掉多少 LLM 调用"）
# ---------------------------------------------------------------------------
class TestDedupRatio:
    def test_30_same_template_ratio_is_about_30(self):
        """30 条同一模板 ⇒ 1 簇 / seen=30 / ratio≈30（= 省掉 29 次判断）。"""
        cluster = TemplateCluster()
        for _ in range(30):
            cluster.add(409, CF_409)
        stats = cluster.stats()
        assert stats == {
            "clusters": 1,
            "seen": 30,
            "dedup_ratio": 30.0,
            "capacity": 512,
            "evicted": 0,
        }
        assert stats["dedup_ratio"] == pytest.approx(30.0, rel=1e-6)

    def test_30_ray_ids_only_ratio_about_30(self):
        """30 条只改 Ray ID 的 CF 页 ⇒ 仍然 ratio≈30（不是 30 簇）。"""
        cluster = TemplateCluster()
        for i in range(30):
            cluster.add(409, CF_409.replace("8a1b2c3d4e5f", "%012x" % (i * 7919)))
        stats = cluster.stats()
        assert stats["clusters"] == 1
        assert stats["dedup_ratio"] == pytest.approx(30.0, rel=1e-6)

    def test_mixed_batch_ratio_math(self):
        """2 簇 / 30 次 ⇒ ratio = 15.0（分母是**驻留簇数**，不是"不同模板数"）。"""
        cluster = TemplateCluster()
        for _ in range(15):
            cluster.add(409, CF_409)
        for _ in range(15):
            cluster.add(409, SELF_HOSTED_409)
        stats = cluster.stats()
        assert stats["clusters"] == 2
        assert stats["seen"] == 30
        assert stats["dedup_ratio"] == pytest.approx(15.0, rel=1e-6)

    def test_empty_stats_ratio_is_zero(self):
        stats = TemplateCluster().stats()
        assert stats["clusters"] == 0 and stats["seen"] == 0 and stats["dedup_ratio"] == 0.0

    def test_ratio_counts_evicted_capacity_honestly(self):
        """淘汰会让 ratio 偏大 —— 但 `capacity`/`evicted` 必须如实暴露，不能藏。"""
        cluster = TemplateCluster(capacity=4)
        for i in range(40):
            cluster.add(200, f"unique page {i}")
        stats = cluster.stats()
        assert stats["clusters"] == 4
        assert stats["seen"] == 40
        assert stats["dedup_ratio"] == pytest.approx(10.0, rel=1e-6)
        assert stats["evicted"] == 36


# ---------------------------------------------------------------------------
# 六、same_as / add 的簇语义
# ---------------------------------------------------------------------------
class TestClusterIdentity:
    def test_same_template_same_id_from_add(self):
        cluster = TemplateCluster()
        a = cluster.add(409, CF_409)
        b = cluster.add(409, CF_409.replace("8a1b2c3d4e5f", "9f2e1d0c8b7a"))
        assert a == b
        assert cluster.same_as(a, b) is True

    def test_different_template_different_id_from_add(self):
        cluster = TemplateCluster()
        a = cluster.add(409, CF_409)
        b = cluster.add(409, SELF_HOSTED_409)
        assert cluster.same_as(a, b) is False
        assert cluster.stats()["clusters"] == 2

    def test_first_sight_returns_new_id(self):
        cluster = TemplateCluster()
        first = cluster.add(404, NGINX_404)
        second = cluster.add(404, APP_404)
        assert first != second

    def test_same_as_rejects_empty_and_non_string(self):
        """`template_id=""` 的契约语义是"未聚类"（见 provenance 契约）⇒ 不与任何簇同簇。"""
        assert TemplateCluster().same_as("", "") is False
        assert TemplateCluster().same_as("", "4xx-abc") is False
        assert TemplateCluster().same_as(None, None) is False  # type: ignore[arg-type]
        assert TemplateCluster().same_as(" 4xx-abc ", " 4xx-abc ") is True

    def test_clear_resets_everything(self):
        cluster = TemplateCluster(capacity=8)
        cluster.add(200, "x")
        cluster.clear()
        assert cluster.stats() == {
            "clusters": 0, "seen": 0, "dedup_ratio": 0.0, "capacity": 8, "evicted": 0,
        }


# ---------------------------------------------------------------------------
# 七、归一化规则的边界（直接钉住"抹什么/不抹什么"）
# ---------------------------------------------------------------------------
class TestNormalizeRules:
    def test_masks_volatile_instances(self):
        skeleton = normalize_body(
            "<p>id=550e8400-e29b-41d4-a716-446655440000 at 2026-11-01T02:24:07Z "
            "from 10.1.2.3 via https://evil.example/path?q=1 size 48213</p>"
        )
        assert "<uuid>" in skeleton
        assert "<ts>" in skeleton
        assert "<ip>" in skeleton
        assert "<url>" in skeleton
        assert "<num>" in skeleton
        assert "550e8400" not in skeleton and "10.1.2.3" not in skeleton

    def test_keeps_template_skeleton_words(self):
        skeleton = normalize_body(CF_409)
        for word in ("bad", "request", "syntax", "cloudflare"):
            assert word in skeleton, f"骨架词 {word!r} 被误抹：{skeleton}"
        assert "8a1b2c3d4e5f" not in skeleton

    def test_keeps_three_digit_status_words(self):
        """`404` / `500` 常驻正文，不能被长度阈值抹掉（否则 404 页之间再无区分）。"""
        assert "404" in normalize_body(NGINX_404)

    def test_keeps_file_extensions(self):
        skeleton = normalize_body("Not Found: /index.php")
        assert "index.php" in skeleton

    def test_never_raises_on_hostile_input(self):
        for bad in (None, b"", 12345, {"a": 1}, [1, 2], object()):
            assert isinstance(normalize_body(bad), str)
