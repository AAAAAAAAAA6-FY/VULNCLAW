# HOLDOUT_EVAL

- 生成时间：2026-11-07 05:00
- 输入：_runtime_cache\holdout_result.json
- 集合：tests\fixtures\engines\holdout_tasks.yaml
- 统计：confirmed=0 false_positive=0 missed=4 precondition_insufficient=0 correct_no_finding=4 / 8

| task_id | verdict | reason_codes | note |
| --- | --- | --- | --- |
| astra-holdout-01 | missed | param_not_covered | 正例任务无可确认结论 |
| astra-holdout-02 | missed | param_not_covered | 正例任务无可确认结论 |
| astra-holdout-03 | missed | identity_missing | 正例任务无可确认结论 |
| astra-holdout-04 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-05 | missed | identity_missing | 正例任务无可确认结论 |
| astra-holdout-06 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-07 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-08 | correct_no_finding | - | 负例且无报告 |

## reason_codes histogram

- param_not_covered: 2
- identity_missing: 2

> 本文件由 scripts/eval_holdout.py 生成（脚本领地，勿手改）。
