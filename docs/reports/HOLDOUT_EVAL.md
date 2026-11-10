# HOLDOUT_EVAL

- 生成时间：2026-11-07 15:34
- 输入：_runtime_cache\holdout_result.json
- 集合：tests\fixtures\engines\holdout_tasks.yaml
- 统计：confirmed=1 false_positive=1 missed=2 precondition_insufficient=0 correct_no_finding=4 / 8

| task_id | verdict | reason_codes | note |
| --- | --- | --- | --- |
| astra-holdout-01 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-02 | missed | param_not_covered | 正例任务无可确认结论 |
| astra-holdout-03 | missed | no_differential_evidence | 正例任务无可确认结论 |
| astra-holdout-04 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-05 | confirmed | - | - |
| astra-holdout-06 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-07 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-08 | correct_no_finding | - | 负例且无报告 |

## reason_codes histogram

- no_differential_evidence: 2
- param_not_covered: 1

> 本文件由 scripts/eval_holdout.py 生成（脚本领地，勿手改）。
