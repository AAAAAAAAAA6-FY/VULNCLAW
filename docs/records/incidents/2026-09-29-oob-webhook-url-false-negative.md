# 2026-09-29 OOB 假阴性根因：webhook 通道域名是 URL 形态，却按 DNS 型模板拼

- **原始位置**：`src/vulnclaw/engines/net_ssrf_engines.py:495`
- **结论（半句"为什么"）**：webhook 通道的 `interactsh_domain` 是 **URL 形态**（`webhook.site/<uuid>`），而 `OOB_PAYLOADS` 全是 DNS 型模板 `{scan_id}.{domain}` ⇒ 拼出 `http://sr123456.webhook.site/<uuid>/`：该子域虽能解析（泛解析），但请求**投递不到该 token 的收件箱** ⇒ 目标即便真的发起外带也永远「无回调」，把**可达 SSRF 一律误判成待人工复核**。

## 现象（实测）

同一 token：

- 标准形式 `<host>/<uuid>/<marker>` ⇒ **能收到**；
- 子域形式 `<scan_id>.<host>/<uuid>/` ⇒ **收不到**。

⇒ 所有走 webhook 通道的 OOB 探测恒为"无回调"。

## 根因

两类 OOB 通道的**载荷拼法**被统一成一种：

| 通道类型 | domain 形态 | 正确拼法 |
|---|---|---|
| DNS 型（interactsh 等） | `xxx.oast.fun` | `{scan_id}.{domain}` |
| URL 型（webhook.site 等） | `webhook.site/<uuid>` | `<host>/<uuid>/<scan_id>` |

URL 型的 `<uuid>` 是**收件箱标识（路径段）**，不是主机名的一部分；
把它当主机、再在前头加子域 ⇒ 请求落到泛解析的野子域，永远进不了收件箱。

## 反例 / 不这么做会怎样

- 只改拼法、不改取值口径：若 `_poll_webhook` 仍按别的规则解析 token，
  拼对了也读不出来 ⇒ **两侧口径必须一致**（当前约定：uuid 之后第一段 = token）。
- 直接禁用 URL 型通道：本环境 interactsh 不可达（见 `2026-09-29-nuclei-interactsh-hang.md`），
  webhook 是**唯一可用的 OOB 通道** ⇒ 禁用等于放弃盲漏洞证实能力。

## 修法

按 domain 是否含 `/` 分流：

```python
_dom = str(interactsh_domain or "").strip()
if "/" in _dom:
    _host, _uid = _dom.split("/", 1)
    _probe_targets = [
        (f"http://{_host}/{_uid}/{scan_id}/", "OOB-HTTP外带"),
        (f"https://{_host}/{_uid}/{scan_id}/", "OOB-HTTPS外带"),
        (f"http://{_host}/{_uid}/{scan_id}/ssrf-probe", "OOB-HTTP路径探测"),
    ]
else:
    _probe_targets = [(tpl.format(scan_id=scan_id, domain=_dom), d)
                      for tpl, d in self.OOB_PAYLOADS]
```

## 为什么这样修

- 判据用 `"/" in _dom` 而不是维护一张"哪些是 URL 型通道"的白名单：
  通道配置是用户填的，白名单会随新增通道持续过期；**形态判断**是唯一稳定的信号。
- 拼法与 `_poll_webhook` 的取值口径**显式对齐**（uuid 之后第一段 = token），
  避免"拼对了但读不出来"这类第二次踩坑。
- 假阴性比假阳性更隐蔽：它不产生噪音，只是让"可达 SSRF"安静地降级成"待人工复核"，
  所以必须靠实测同一 token 两种形态来定位。

## 原文摘录（迁移前逐字）

`src/vulnclaw/engines/net_ssrf_engines.py:495`：

```python
        # 2026-09-29 修复（OOB 假阴性根因，已实测确认）：webhook 通道的 interactsh_domain
        # 是 **URL 形态**（「webhook.site/<uuid>」），而 OOB_PAYLOADS 全是 DNS 型模板
        # `{scan_id}.{domain}` ⇒ 会拼出 `http://sr123456.webhook.site/<uuid>/`：
        # 该子域虽可解析（泛解析），但请求**投递不到该 token 的收件箱**（实测：同一 token
        # 用标准形式 <host>/<uuid>/<marker> 能收到，子域形式收不到）⇒ 目标即便真的发起
        # 外带也永远「无回调」，把可达 SSRF 一律误判成待人工复核。
        # 故 URL 型通道必须拼成「<host>/<uuid>/<scan_id>」（与 _poll_webhook 的
        # 「uuid 之后第一段 = token」取值口径一致）；DNS 型通道沿用原模板。
```
