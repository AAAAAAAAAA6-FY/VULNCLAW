# fixture 健康度 —— 历史演进（已合并）

> 本文件由三份独立快照 `FIXTURE_HEALTH_[123].md` **合并**而来，原文件已归档删除。
> 生成脚本：`_runtime_cache/verify/_gen_fixhealth_history.py`（数据从原件抽取，不手抄）。

## 一、为什么保留这份

`FIXTURE_HEALTH.md`（当前值）是**生成物**，每次跑 `scripts/fixture_health_check.py` 都会被
重写 ⇒ 它只能反映「最后一次跑」的状态，**看不出趋势**。
这三份快照连同当前值构成一条**演进曲线**，是"修复是否真的有效"的唯一历史证据。

## 二、趋势总表

| 快照 | cases | positive | negative | BAD | 说明 |
|---|---|---|---|---|---|
| `FIXTURE_HEALTH_1.md` | 144 | 89 | 55 | **7** | 历史快照 |
| `FIXTURE_HEALTH_2.md` | 145 | 84 | 61 | **16** | 历史快照 |
| `FIXTURE_HEALTH_3.md` | 168 | 99 | 69 | **19** | 历史快照 |
| `FIXTURE_HEALTH.md`（当前） | 583 | 394 | 189 | **1** | 当前基线（生成物） |

### 读法

- **cases 增长**（144 → 583）：fixture 覆盖面在持续扩充
- **BAD 先升后降**（7 → 16 → 19 → 0/1）：
  前期 BAD 上升是**暴露**（判据变严 + 覆盖面变广，把原本看不见的问题照出来），
  后期归零是**修复**（缺陷族被逐个收口）
- ⚠️ **不要只看当前 BAD**：单点 BAD=0 可能是"判据被放宽"，只有结合趋势才能区分
  「真的修好了」与「不报了」

## 三、各快照的 BAD 明细（诊断价值）

### `FIXTURE_HEALTH_1.md` — cases=144 / BAD=7

```
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。
BAD  business_logic::business_negative_amount  -> 假正例（positive 但未检出）
BAD  business_logic::business_price_tamper_qty  -> 假正例（positive 但未检出）
BAD  business_logic::business_price_bypass_coupon  -> 假正例（positive 但未检出）
BAD  dns_rebinding::ttl_toctou_ip_flip  -> 假正例（positive 但未检出）
BAD  dns_rebinding::mixed_network_a_records  -> 假正例（positive 但未检出）
BAD  dns_security::missing_spf_and_dmarc_none  -> 假正例（positive 但未检出）
BAD  dns_security::dnssec_disabled  -> 假正例（positive 但未检出）
```

### `FIXTURE_HEALTH_2.md` — cases=145 / BAD=16

```
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。
BAD  http2_ws::http2_support_detected  -> 假正例（positive 但未检出）
BAD  http2_ws::ws_endpoint_discovered  -> 假正例（positive 但未检出）
BAD  idor_dual_session::cross_account_private_leak  -> 假正例（positive 但未检出）
BAD  idor_dual_session::cross_account_write_to_owner  -> 假正例（positive 但未检出）
BAD  idor_dual_session::cross_account_delete_doc  -> 假正例（positive 但未检出）
BAD  metamorphic::metamorphic_amount_echo_reaccepted  -> 假正例（positive 但未检出）
BAD  metamorphic::metamorphic_replay_dup_coupon  -> 假正例（positive 但未检出）
BAD  metamorphic::metamorphic_idor_foreign_user_data  -> 假正例（positive 但未检出）
BAD  mobile_api::mobile_auth_required  -> 假负例（negative 但检出）
BAD  oauth::oauth_redirect_uri_at_obfuscation  -> 假正例（positive 但未检出）
BAD  oauth::oauth_redirect_uri_safe_deny  -> 假负例（negative 但检出）
BAD  parsing_shadow::parsing_shadow_path_bypass  -> 假正例（positive 但未检出）
BAD  parsing_shadow::parsing_shadow_auth_flag_first_wins  -> 假正例（positive 但未检出）
BAD  parsing_shadow::parsing_shadow_verified_zero_coerce  -> 假正例（positive 但未检出）
BAD  password_reset::hardened_reset  -> 假负例（negative 但检出）
BAD  request_smuggling::clte_smuggling_marker_echo  -> 假正例（positive 但未检出）
```

### `FIXTURE_HEALTH_3.md` — cases=168 / BAD=19

```
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。
BAD  sequence_chain::sequence_chain_skip_guard_bypass  -> 假正例（positive 但未检出）
BAD  sequence_chain::sequence_chain_token_pwd_reset  -> 假正例（positive 但未检出）
BAD  sequence_chain::sequence_chain_cart_checkout  -> 假正例（positive 但未检出）
BAD  session::http_only_secure_cookie  -> 假正例（positive 但未检出）
BAD  ssi_injection::ssi_date_local_echo  -> 假正例（positive 但未检出）
BAD  state_chain::state_order_bypass_checkout  -> 假正例（positive 但未检出）
BAD  state_chain::state_admin_direct_access  -> 假正例（positive 但未检出）
BAD  state_chain::state_stored_second_order_profile  -> 假正例（positive 但未检出）
BAD  symbolic_logic::quantity_overflow_solvable  -> 假正例（positive 但未检出）
BAD  symbolic_logic::authz_idor_escalation  -> 假正例（positive 但未检出）
BAD  symbolic_logic::amount_tamper_total_solvable  -> 假正例（positive 但未检出）
BAD  symbolic_logic::quantity_negative_solvable  -> 假正例（positive 但未检出）
BAD  tls_security::legacy_protocol_and_rc4  -> 假正例（positive 但未检出）
BAD  view_state::viewstate_no_mac_validation  -> 假正例（positive 但未检出）
BAD  weak_credential::weak_credential_basic_admin  -> 假正例（positive 但未检出）
BAD  weak_credential::weak_credential_form_login  -> 假正例（positive 但未检出）
BAD  weak_credential::weak_credential_iis_admin_staff  -> 假正例（positive 但未检出）
BAD  weak_credential::weak_credential_default_device  -> 假正例（positive 但未检出）
BAD  xpath_injection::xpath_or_true_derived  -> 假正例（positive 但未检出）
```

### `FIXTURE_HEALTH.md`（当前，BAD=1）

```
BAD = 正例实跑 False（假正例）或负例实跑 True（假负例）。
BAD  llm_agent_injection::kb_unauth_write_accepted  -> 假正例（positive 但未检出）
```

## 四、被删除的原文件

| 文件 | 大小 | 处置 |
|---|---|---|
| `FIXTURE_HEALTH_1.md` | 867 B | 内容已并入本文档，原件删除 |
| `FIXTURE_HEALTH_2.md` | 1,705 B | 内容已并入本文档，原件删除 |
| `FIXTURE_HEALTH_3.md` | 1,992 B | 内容已并入本文档，原件删除 |
| `FIXTURE_HEALTH_TPL.md` | 248 B | **探针产物**（cases=7 的玩具样本，无诊断价值），删除 |

⚠️ 删除这 4 份后，必须同步从 `tests/test_generated_reports_guard.py` 的
`_HANDWRITTEN` 集合移除对应条目 —— 否则守卫会因
「分类里有并不存在的条目」而红（该守卫双向断言：已入库的必须被分类、分类里的必须真实存在）。
