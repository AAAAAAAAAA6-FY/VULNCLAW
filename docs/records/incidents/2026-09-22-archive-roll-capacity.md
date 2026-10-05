# 2026-09-22 归档文件跨轮无限膨胀（用户实测清过 70GB）

- **原始位置**：`core/utils.py:1531`（`_roll_if_oversize`）、`:1612`（`_zip_into`）、`:1667`（all.jsonl 追加前）
- **结论（半句"为什么"）**：归档条件把 **429/失败响应也算进去**（`>=400`）⇒ 一轮数万条 × 单条 32KB = GB 级，而各 `*_archive.zip` 与 `all.jsonl` **只增不减** ⇒ 跨轮线性累积。

## 现象

用户实测**清过 70GB**；"扫一次涨几十 GB"。

## 根因（两个来源）

### ① `all.jsonl` 无上限追加

本模块把每轮 `metrics/http_archive` 的 jsonl **无上限追加**进 `all.jsonl`。

### ② `*_archive.zip` 只增不减

各归档 zip 同名加后缀、**永不清理**。

两者共同的放大器：**目标 429 / 失败响应全部满足归档条件**（`status >= 400`）。在限流/被拦的目标上，
失败响应正好是最多的那一类 ⇒ 归档写的是最没价值、体积却最大的那部分。

## 修法

`_roll_if_oversize`：现有体积 + 本次待追加体积 > `RUNTIME_ROLL_MAX_MB` 时，把现有内容打包成
`<stem>.<时间戳>.zip` 后新建空文件续写，并**只保留最近 `RUNTIME_ROLL_KEEP` 个轮转包**
（轮转包自身也有界）。

三个入口都要在**追加前**先做检查：`all.jsonl`（metrics / http_archive）与 `_zip_into`。

## 为什么这样修

- 不能只加"总量上限"然后丢新数据：归档是**证据链**，丢最近的比丢最旧的更糟 ⇒ 轮转（旧数据打包留存、新数据继续写）。
- 轮转包也要有界，否则只是把"文件膨胀"换成"轮转包膨胀"。

## 原文摘录（迁移前逐字）

`core/utils.py:1530-1538`：

```python
    def _roll_if_oversize(target: str, files: list = ()) -> None:
        """2026-09-22：归档单文件**轮转上限**（根治"扫一次涨几十 GB"）。

        背景（用户实测清过 70GB）：本模块把每轮 metrics/http_archive 的 jsonl
        **无上限追加**进 all.jsonl，各 `*_archive.zip` 也只增不减 —— 而目标 429/失败
        响应全部满足归档条件（>=400），一轮数万条 × 单条 32KB ⇒ GB 级，跨轮线性累积。
        规则：现有体积 + 本次待追加体积 > RUNTIME_ROLL_MAX_MB 时，把现有内容打包成
        `<stem>.<时间戳>.zip` 后新建空文件续写，并只保留最近 RUNTIME_ROLL_KEEP 个轮转包
        （轮转包自身也有界）。
```

`core/utils.py:1609-1614`：

```python
    def _zip_into(target: str, files: list, key: str) -> None:
        """把文件原样塞进 zip（`archive.zip`，追加写入）；**校验条目存在才删源**。

        2026-09-22：追加前做轮转上限检查 —— 各 `*_archive.zip` 原实现只增不减
        （同名加后缀、永不清理），是"扫一次涨几十 GB"的另一半来源。
        """
```

`core/utils.py:1667`：

```python
    # 2026-09-22：追加前先做**轮转上限**检查（否则 all.jsonl 跨轮无限膨胀 —— 用户实测 70GB）
```
