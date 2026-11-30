# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SchemaFuzzEngine 状态化序列（R-#12 深度差口）测试。

合成 OpenAPI + 本地线程 HTTP 资源服务（标准库 ThreadingHTTPServer，零外部依赖）。
断言面：
  1) 依赖链按序：POST 建 → GET 条目 → GET 子资源 → PUT → DELETE 清理
  2) id 跨步携带：条目/子资源 URL 全部使用 create 响应捕获的同一 id
  3) 链深上限：回放步 > MAX_CHAIN_DEPTH 被截断（后续只读步/PUT 不发）
  4) id 提取失败 ⇒ 回放与清理全部跳过，不崩、零伪造 finding
  5) 链步骤 500 ⇒ finding 结构完整（10 键）+ evidence 带 [stateful_chain]
  6) 无文档 ⇒ 旧路径：仅 3 次文档探测，零业务请求，返回 []
  7) GraphQL：内省 → mutation → 捕 id → 后续 query 携带同一 id（只读优先）
  8) GraphQL id 提取失败 ⇒ 跳过 follow-up，不崩
  9) 纯函数：链规划器/内省规划器/id 提取器离线可测（含失败路径）
"""
import asyncio
import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vulnclaw.engines.api_security_engines import SchemaFuzzEngine

# ---------------- 合成 OpenAPI ----------------

CREATE_SCHEMA = {
    "type": "object", "required": ["name"],
    "properties": {"name": {"type": "string"}},
}
PUT_SCHEMA = {
    "type": "object", "required": ["name"],
    "properties": {"name": {"type": "string"}},
}


def _rest_doc(sub_names):
    paths = {
        "/users": {"post": {"requestBody": {"content": {
            "application/json": {"schema": CREATE_SCHEMA}}}}},
        "/users/{id}": {"get": {}, "put": {"requestBody": {"content": {
            "application/json": {"schema": PUT_SCHEMA}}}}, "delete": {}},
    }
    for sub in sub_names:
        paths["/users/{id}/" + sub] = {"get": {}}
    return {"openapi": "3.0.1", "paths": paths}


GQL_DOC = {"openapi": "3.0.1", "paths": {"/ping": {"post": {}}}}
GQL_INTRO = {"data": {"__schema": {
    "mutationType": {"fields": [{
        "name": "createUser",
        "args": [{"name": "name", "defaultValue": None,
                  "type": {"kind": "NON_NULL", "name": None,
                           "ofType": {"kind": "SCALAR", "name": "String"}}}],
        "type": {"kind": "NON_NULL", "name": None,
                 "ofType": {"kind": "OBJECT", "name": "User"}}}]},
    "queryType": {"fields": [{
        "name": "user",
        "args": [{"name": "id", "defaultValue": None,
                  "type": {"kind": "NON_NULL", "name": None,
                           "ofType": {"kind": "SCALAR", "name": "ID"}}}],
        "type": {"kind": "OBJECT", "name": "User"}}]}}}}


def rest_scenario(sub_names, put_status=200, create_body=None):
    return {
        "doc": _rest_doc(sub_names),
        "create_body": ({"id": 1042, "name": "sf"} if create_body is None
                        else create_body),
        "put_status": put_status,
        # gql_* 缺省 ⇒ /graphql 探测 404（探测失败静默跳过的护栏路径）
    }


def gql_scenario():
    return {
        "doc": GQL_DOC,
        "gql_intro": GQL_INTRO,
        "gql_mutation": (200, {"data": {"createUser": {"id": "gq-77"}}}),
        "gql_query": (200, {"data": {"user": {"id": "gq-77"}}}),
    }


# ---------------- 本地线程 HTTP 资源服务 ----------------


def _make_handler():
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # 静默
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _text(self, code, body):
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self.server.rec.append(("GET", self.path, ""))
            if self.path == "/openapi.json":
                doc = self.server.scenario.get("doc")
                if doc is None:
                    self._json(404, {"error": "no doc"})
                else:
                    self._json(200, doc)
            elif self.path.startswith("/users/"):
                last = self.path.rstrip("/").rsplit("/", 1)[-1]
                self._json(200, {"id": last, "name": "replayed"})
            else:
                self._json(404, {"error": "nf"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            self.server.rec.append(("POST", self.path, raw))
            if self.path == "/graphql":
                self._handle_graphql(raw)
            elif self.path == "/users":
                self._json(200, self.server.scenario["create_body"])
            else:
                self._json(404, {"error": "nf"})

        def _handle_graphql(self, raw):
            try:
                q = str((json.loads(raw) or {}).get("query") or "")
            except Exception:
                q = ""
            if "__schema" in q:
                self._gql_serve("gql_intro")
            elif q.lstrip().startswith("mutation"):
                self._gql_serve("gql_mutation")
            elif q.lstrip().startswith("{") or q.lstrip().startswith("query"):
                self._gql_serve("gql_query")
            else:
                self._json(400, {"errors": [{"message": "bad"}]})

        def _gql_serve(self, key):
            body = self.server.scenario.get(key)
            if body is None:
                self._json(404, {"error": "nf"})
            elif isinstance(body, tuple):  # (status, payload)
                self._json(body[0], body[1])
            else:
                self._json(200, body)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.server.rec.append(("PUT", self.path, ""))
            status = self.server.scenario.get("put_status", 200)
            if status == 500:
                self._text(500, "Traceback (most recent call last):\n"
                                "TypeError: stateful chain probe")
            else:
                self._json(status, {"ok": True})

        def do_DELETE(self):
            self.server.rec.append(("DELETE", self.path, ""))
            self._json(200, {"ok": True})
    return _Handler


@contextlib.contextmanager
def stateful_server(scenario):
    handler = _make_handler()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.scenario = scenario
    srv.rec = []
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def run_scan(srv):
    target = "http://127.0.0.1:%d/" % srv.server_address[1]
    return asyncio.run(SchemaFuzzEngine().scan(target, None))


@pytest.fixture(autouse=True)
def _no_proxy_env(monkeypatch):
    """trust_env 已接线 ⇒ 测试进程内清掉代理变量，保证回环直连语义稳定。"""
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


REQUIRED_FINDING_KEYS = {"url", "parameter", "payload", "type", "severity",
                         "confidence", "engine_confidence", "evidence",
                         "status_code", "recommendation"}


# ---------------- 纯函数（离线） ----------------


def test_chain_planner_and_id_extractor_pure():
    doc = _rest_doc(["orders", "posts", "comments"])
    chains = SchemaFuzzEngine._collect_resource_chains(doc)
    assert len(chains) == 1, "只有 /users + /users/{id} 构成一条链"
    c = chains[0]
    assert c["collection"] == "/users" and c["item_path"] == "/users/{id}"
    assert c["item_param"] == "id"
    assert c["has_get"] and c["has_delete"]
    assert c["put_body"] == {"name": "schema_fuzz_baseline"}
    assert [p for p, _param in c["subresources"]] == [
        "/users/{id}/orders", "/users/{id}/posts", "/users/{id}/comments"]
    # 无条目路径 ⇒ 不构成链（孤儿集合不进状态链阶段）
    orphan = {"openapi": "3.0.1", "paths": {
        "/orders": {"post": {"requestBody": {"content": {
            "application/json": {"schema": CREATE_SCHEMA}}}}}}}
    assert SchemaFuzzEngine._collect_resource_chains(orphan) == []
    # id 提取：直接 / GraphQL 嵌套 / 列表 / 失败 / 布尔排除 / 深度上限
    ex = SchemaFuzzEngine._extract_resource_id
    assert ex('{"id": 42}') == "42"
    assert ex('{"data": {"createUser": {"id": "gq-9"}}}') == "gq-9"
    assert ex('{"result": [{"name": "x"}, {"uuid": "u-1"}]}') == "u-1"
    assert ex("not json") is None
    assert ex('{"name": "no-id"}') is None
    assert ex('{"id": true}') is None, "布尔不是资源 id"
    assert ex('{"a": {"b": {"c": {"id": 7}}}}') == "7", "3 层内可提取"
    assert ex('{"a": {"b": {"c": {"d": {"e": {"id": 7}}}}}}') is None, \
        "深度 >3 ⇒ 提取失败（护栏）"
    # GraphQL 规划器：mutation → follow_up（只读优先）
    plan = SchemaFuzzEngine._plan_graphql_chain(GQL_INTRO)
    assert plan and plan["mutation_name"] == "createUser"
    assert "createUser(" in plan["mutation"] and "{ id }" in plan["mutation"]
    assert plan["follow_up"] and "user(" in plan["follow_up"]
    assert "__SF_ID__" in plan["follow_up"]
    assert SchemaFuzzEngine._plan_graphql_chain({}) is None
    assert SchemaFuzzEngine._plan_graphql_chain(None) is None
    no_create = {"data": {"__schema": {
        "mutationType": {"fields": [
            {"name": "ping", "args": [],
             "type": {"kind": "OBJECT", "name": "P"}}]},
        "queryType": {"fields": []}}}}
    assert SchemaFuzzEngine._plan_graphql_chain(no_create) is None


# ---------------- REST 状态链（线程 HTTP 服务） ----------------


def test_rest_chain_order_and_id_carry():
    with stateful_server(rest_scenario(["orders", "posts", "comments"])) as srv:
        findings = run_scan(srv)
        rec = list(srv.rec)
    assert findings == [], "全链 2xx ⇒ 零 finding（低误报铁律）"
    seq = [(m, p) for m, p, _raw in rec if m != "POST"]
    assert seq == [
        ("GET", "/openapi.json"),
        ("GET", "/users/1042"),
        ("GET", "/users/1042/orders"),
        ("GET", "/users/1042/posts"),
        ("GET", "/users/1042/comments"),
        ("PUT", "/users/1042"),
        ("DELETE", "/users/1042"),
    ], seq
    # id 跨步携带：条目与全部子资源 URL 都落在 create 捕获的同一 id 下
    users_paths = [p for _m, p in seq if p.startswith("/users/")]
    assert users_paths and all(p.startswith("/users/1042") for p in users_paths)
    assert all("{" not in p for _m, p in seq), "占位符必须被捕获 id 替换"
    # 链 create 在所有回放步之前（最后一个 POST /users 早于首个 /users/ 回放）
    post_users = [i for i, (m, p, _r) in enumerate(rec)
                  if m == "POST" and p == "/users"]
    first_replay = next(i for i, (m, p, _r) in enumerate(rec)
                        if m != "POST" and p.startswith("/users/"))
    assert post_users and max(post_users) < first_replay


def test_rest_chain_depth_cap():
    with stateful_server(rest_scenario(
            ["orders", "posts", "comments", "audit", "archive"])) as srv:
        findings = run_scan(srv)
        rec = list(srv.rec)
    assert findings == []
    replayed = [(m, p) for m, p, _r in rec if m != "POST"]
    n_get = len([x for x in replayed
                 if x[0] == "GET" and x[1].startswith("/users/")])
    assert n_get == SchemaFuzzEngine.MAX_CHAIN_DEPTH, \
        "回放步数封顶 MAX_CHAIN_DEPTH，实得 %d" % n_get
    assert ("PUT", "/users/1042") not in replayed, \
        "超出链深上限的变更步被截断"
    assert ("DELETE", "/users/1042") in replayed, \
        "清理步骤不受链深上限影响"
    assert not any("/archive" in p for _m, p in replayed), \
        "第 6 个只读步被截断"
    assert not any("{" in p for _m, p in replayed)


def test_rest_chain_finding_structure():
    with stateful_server(rest_scenario(["orders"], put_status=500)) as srv:
        findings = run_scan(srv)
        rec = list(srv.rec)
    assert len(findings) == 1, "PUT 500 实锤一条，实得 %d" % len(findings)
    f = findings[0]
    assert REQUIRED_FINDING_KEYS <= set(f.keys()), sorted(f.keys())
    assert f["severity"] == "High" and f["confidence"] == "高"
    assert "SchemaFuzz" in f["type"]
    assert f["parameter"] == "stateful_chain"
    assert "[stateful_chain]" in f["evidence"]
    assert "PUT /users/1042" in f["evidence"]
    assert "GET /users/1042" in f["evidence"], "链路证据含前置只读步（按序回放）"
    assert f["status_code"] == 500
    assert f["url"].endswith("/users/1042")
    assert "traceback" in f["evidence"].lower()
    # 实锤后停止回放（无 PUT 后续步）+ 清理仍执行
    assert ("DELETE", "/users/1042") in [(m, p) for m, p, _r in rec]


def test_id_missing_skips_replay_without_crash():
    with stateful_server(rest_scenario(
            ["orders"], create_body={"name": "no-id"})) as srv:
        findings = run_scan(srv)  # 不得抛异常
        rec = list(srv.rec)
    assert findings == [], "id 缺失 ⇒ 零伪造 finding"
    leaked = [x for x in rec
              if x[0] in ("GET", "PUT", "DELETE") and x[1].startswith("/users/")]
    assert not leaked, "id 提取失败 ⇒ 回放与清理全部跳过"
    assert any(m == "POST" and p == "/users" for m, p, _r in rec), \
        "建资源 POST 已真实发出"


def test_no_doc_falls_back_to_old_path():
    scenario = rest_scenario(["orders"])
    scenario["doc"] = None
    with stateful_server(scenario) as srv:
        findings = run_scan(srv)
        rec = list(srv.rec)
    assert findings == []
    assert [(m, p) for m, p, _r in rec] == [
        ("GET", "/openapi.json"),
        ("GET", "/v3/api-docs"),
        ("GET", "/swagger.json"),
    ], "无文档 ⇒ 仅 3 次文档探测，零业务/链请求（旧路径保持）"


# ---------------- GraphQL 状态链 ----------------


def test_graphql_chain_mutation_then_query():
    with stateful_server(gql_scenario()) as srv:
        findings = run_scan(srv)
        rec = list(srv.rec)
    assert findings == [], "全 2xx ⇒ 零 finding"
    gql_posts = [raw for m, p, raw in rec if m == "POST" and p == "/graphql"]
    assert len(gql_posts) == 3, \
        "内省+mutation+follow-up 三步，实得 %d" % len(gql_posts)
    assert "__schema" in gql_posts[0], "第一步是内省探测"
    assert "mutation" in gql_posts[1] and "createUser" in gql_posts[1]
    assert "gq-77" in gql_posts[2], "后续 query 携带 mutation 捕获的 id"
    assert "user(" in gql_posts[2], "follow-up 命中同类型查询字段"
    assert "mutation" not in gql_posts[2], "只读优先：follow-up 是 query"
    assert not [x for x in rec if x[1].startswith("/users/")], \
        "无 REST 资源层级 ⇒ 零 REST 链请求"


def test_graphql_id_missing_skips_followup():
    sc = gql_scenario()
    sc["gql_mutation"] = (200, {"data": {"createUser": {"name": "noid"}}})
    with stateful_server(sc) as srv:
        findings = run_scan(srv)  # 不得抛异常
        rec = list(srv.rec)
    assert findings == []
    gql_posts = [raw for m, p, raw in rec if m == "POST" and p == "/graphql"]
    assert len(gql_posts) == 2, \
        "内省+mutation 后跳过 follow-up，实得 %d" % len(gql_posts)
    assert "__schema" in gql_posts[0] and "createUser" in gql_posts[1]
