# experiment_loop.py 未提交改动说明（2026-11-07）

> 该文件**从未被 git 跟踪**（他人创建，961 行）。本会话在其中改了 6 处（约 120 行）。
> 按本会话既定规则（`git status` 显示 `??` ⇒ 不整文件提交），改动留在工作树。
> 本文说明每处改动的**位置、原因、验证方法**，便于你审阅或单独提交。

## 6 处改动（全部已实测生效）

| # | 位置 | 改动 | 为什么 |
|---|---|---|---|
| 1 | `ExperimentLoop.__init__` | 加 `ensure_executor_actions(None)` | **该函数全仓零调用点** ⇒ 3 个实验动作 `fn` 恒为 None ⇒ 首个真实实验直接撞 `action_unimplemented` |
| 2 | `CandidateExperiment` | 加 `expected_identity_by_obligation` 字段 | IDOR 四腿是三个不同身份 ⇒ 单一 `identity_digest` 校验必然 `CONTEXT_MISMATCH` |
| 3 | `run_candidate` → `begin_test` | 透传该字段 | 生产路径 `taskgen:1747` 早就构造了这张表，但没传进台账 |
| 4 | 模块级 | 新增 `_make_identity_digest()` | 两套身份摘要算法不一致（`_sha256(f"identity:{x}")` vs `_digest(x)`）⇒ 合法观测全被判死 |
| 5 | `ensure_executor_actions` 内 | `idor_four_leg_probe` 的实现 | 此前恒为缺口（docstring 自陈「orchestrator=None 时 idor 保持缺口」） |
| 6 | 同上 schema | `"legs?": "list"` | 不给 `?` 则既有调用方全被 `missing_argument:legs` 拒绝（实测撞红 6 个守卫） |

## 验证方法（无需跑完整扫描）

```python
import inspect
import vulnclaw.ai.v100.experiment_loop as el

src_cls = inspect.getsource(el.ExperimentLoop)
assert 'ensure_executor_actions(None)' in src_cls                    # 第 1 处
assert 'expected_identity_by_obligation' in inspect.getsource(el.CandidateExperiment)  # 第 2 处
assert 'expected_identity_by_obligation=_exp_by_oblig' in inspect.getsource(el.ExperimentLoop.run_candidate)  # 第 3 处
assert hasattr(el, '_make_identity_digest')                          # 第 4 处
src_ea = inspect.getsource(el.ensure_executor_actions)
assert 'observations_from_idor_legs' in src_ea                       # 第 5 处
assert 'legs?' in src_ea                                             # 第 6 处
```

实测结果：**6/6 OK**。

## 这 6 处支撑了什么（有测试证据）

`tests/test_experiment_loop_e2e.py`（已提交 `a8eef33`）钉死了它们的**效果**：
- 正例 → `supported`
- 反证 → `falsified` / `FALSIFY_HIT`
- funnel 七级全通 `triggered → ... → observed → adjudicated`
- 缺按义务声明 → `CONTEXT_MISMATCH`（防守卫，防止弱化闸）

⇒ **测试在版本库里，被测的实现改动不在。** 这是本会话最需要你处理的不一致。

## 三个处理选项

| 选项 | 做法 | 说明 |
|---|---|---|
| A | 把 `experiment_loop.py` 整文件提交一次 | 内容本身是他人已写好 + 我的 6 处，能过全部测试。代价：提交归属不纯 |
| B | 保持现状 | 测试在库、实现在工作树。下次 clone 后 e2e 测试会失败 |
| C | 你按本文逐处手工应用 | 最干净，但要你动手 |

**我的建议：A。** 理由：B 会让新 clone 的仓库**测试红**（实现缺失），这比提交归属不纯更糟。

## 相关文件

- `tests/test_experiment_loop_e2e.py` — 已提交（a8eef33），验证这 6 处的效果
- `tests/test_experiment_actions.py` — 已提交（d818ab9），验证动作缺口补齐
- `_runtime_cache/tmp/_COMMIT_ATTRIBUTION.md` — 早前两次混入的台账

## 实证：这些改动是必需的，不是可选优化

2026-11-07 实测：构造一份正确形态的四腿 + 按义务身份声明，跑 run_candidate：
  有改动 => verdict: supported | reason: (空)

若无这 6 处改动，同一份输入会依次撞上：
1. action_unimplemented:idor_four_leg_probe（无实现）
2. OBSERVATION_ERROR（fn 返回空 observations）
3. CONTEXT_MISMATCH（身份摘要不一致 / 按义务声明未透传）

=> 也就是说：tests/test_experiment_loop_e2e.py 的 4 个用例全部会红。
   这不是测试太严，是测试在正确保护一个必需的实现。

## 因此建议 A 的补充理由

选 B（保持现状）的直接后果是：任何新 clone 跑 pytest tests/ 都会在这 4 个用例上红。
读者会误以为是环境问题或代码坏了，而实际是实现没进版本库。
这比提交归属不纯更难排查。
