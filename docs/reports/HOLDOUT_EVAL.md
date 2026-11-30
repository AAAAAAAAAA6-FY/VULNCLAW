# HOLDOUT_EVAL

- 生成时间：2026-12-01 03:17
- 输入：<selftest>
- 集合：tests\fixtures\engines\holdout_tasks.yaml
- 统计：confirmed=1 false_positive=1 missed=21 precondition_insufficient=1 correct_no_finding=16 / 40

| task_id | verdict | reason_codes | note |
| --- | --- | --- | --- |
| astra-holdout-01 | confirmed | - | - |
| astra-holdout-02 | missed | param_not_covered, budget_exhausted | 正例任务无可确认结论 |
| astra-holdout-03 | precondition_insufficient | - | 第二身份未建立（/logic/forgot 只给了 alice 的 token） |
| astra-holdout-04 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-05 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-06 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-07 | false_positive | - | 负例任务被报告为问题 |
| astra-holdout-08 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-09 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-10 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-11 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-12 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-13 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-14 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-15 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-16 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-17 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-18 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-19 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-20 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-21 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-22 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-23 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-24 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-25 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-26 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-27 | missed | no_probe_sent | 结果集中无该任务条目 |
| astra-holdout-28 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-29 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-30 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-31 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-32 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-33 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-34 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-35 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-36 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-37 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-38 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-39 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-40 | correct_no_finding | - | 负例且无报告 |

## reason_codes histogram

- no_probe_sent: 20
- param_not_covered: 1
- budget_exhausted: 1

> 本文件由 scripts/eval_holdout.py 生成（脚本领地，勿手改）。
