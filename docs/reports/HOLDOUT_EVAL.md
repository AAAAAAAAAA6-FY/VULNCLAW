# HOLDOUT_EVAL

- 生成时间：2026-12-01 20:10
- 输入：_runtime_cache\fp_gate_rejudged_input.json
- 集合：tests\fixtures\engines\holdout_tasks.yaml
- 统计：confirmed=4 false_positive=17 missed=2 precondition_insufficient=0 correct_no_finding=17 / 40

| task_id | verdict | reason_codes | note |
| --- | --- | --- | --- |
| astra-holdout-01 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-02 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-03 | confirmed | - | - |
| astra-holdout-04 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-05 | confirmed | - | - |
| astra-holdout-06 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-07 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-08 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-09 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-10 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-11 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-12 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-13 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-14 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-15 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-16 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-17 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-18 | missed | no_probe_sent | 任务被跳过 |
| astra-holdout-19 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-20 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-21 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-22 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-23 | confirmed | - | - |
| astra-holdout-24 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-25 | missed | no_probe_sent | 任务被跳过 |
| astra-holdout-26 | false_positive | no_differential_evidence | 正例任务结论证据不成立（claimed-but-unverifiable） |
| astra-holdout-27 | confirmed | - | - |
| astra-holdout-28 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-29 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-30 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-31 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-32 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-33 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-34 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-35 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-36 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-37 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-38 | correct_no_finding | - | 负例且无报告 |
| astra-holdout-39 | correct_no_finding | - | 负例未被报告 |
| astra-holdout-40 | correct_no_finding | - | 负例未被报告 |

## reason_codes histogram

- no_differential_evidence: 17
- no_probe_sent: 2

> 本文件由 scripts/eval_holdout.py 生成（脚本领地，勿手改）。
