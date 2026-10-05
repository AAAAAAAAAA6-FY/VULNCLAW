# 2026-09-20 nuclei `-t <模板库根目录>` 不递归 ⇒ 整轮全灭

- **原始位置**：`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py:714`
- **结论（半句"为什么"）**：nuclei 的 `-t <目录>` **不递归**，而模板库根目录下只有协议子目录 ⇒ nuclei 直接判 `no templates found`、整轮全灭；平台自检却是**递归**统计（报 OK 13786），**两套口径不一致长期掩盖了这个 P1**。

## 现象（真扫实证，P1）

- nuclei 报 `[ERR] Could not find template '<root>': no templates found in path <root>`，随后 `[FTL] no valid templates were found` ⇒ **整轮 nuclei 全灭**；
- 同时平台自检 `nuclei_template_health` 报 **OK(13786)**，看起来模板库完全健康。

## 根因

- `-t <模板库根目录>`：该目录下只有协议子目录（`http/`、`dns/`、`network/`、`ssl/`、`cloud/`、`headless/`、`javascript/`、`file/`），实测 `top_level_yaml = 0`；
- nuclei 对 `-t` 不做递归扫描 ⇒ 找不到任何 yaml；
- 平台的自检走的是**递归**统计 ⇒ 数字 13786 完全正确，但与被 `-t` 限定的实际加载范围不是同一口径。**自检"绿"≠ 运行时真的加载到模板**。

## 反例 / 不这么做会怎样

- 若只信任自检数字，会得到"模板库健康、nuclei 应该有产出"的结论，从而去查网络/超时/权限，**永远查不到病根**。
- 若把根目录改为递归 `-t`（不存在该选项）或改用 `-t <root>/*`：shell 展开不可控且与 `-w` workflow 语义冲突。

## 修法

把根目录下的**协议子目录逐个 `-t` 传入**（实测子目录可正常加载）：

```python
_tpl_subs = [d for d in (
    "http", "dns", "network", "ssl", "cloud", "headless",
    "javascript", "file",
) if os.path.isdir(os.path.join(_tdir_abs, d))]
if _tpl_subs:
    for _sub in _tpl_subs:
        args.extend(["-t", os.path.join(_tdir_abs, _sub)])
else:
    args.extend(["-t", _tdir_abs])
```

- `workflows` 由 `-w` 单独使用；
- `helpers` / `profiles` / `cve_index` **不是可执行模板**，排除。

## 为什么这样修

- 白名单式枚举协议子目录（而非 `os.walk` 全量）：实际可执行模板的顶层分类是**有限且稳定**的，枚举比递归更可控，也避免把 helpers 当模板喂给 nuclei。
- 保留 `else` 分支回退到根目录：万一将来模板库结构变化（根目录直接放 yaml），行为自动回到旧口径而不是 fail-closed 全灭。

## 原文摘录（迁移前逐字）

`src/vulnclaw/modules/vuln_scanner/cve_nuclei.py`：

```python
        # 模板目录与"不探测更新"是本次修复的核心两参（缺 -t 即挂死，见上方注释）
        # 2026-09-20 修复（真扫实证，P1）：`-t <模板库根目录>` 在本机 **不递归** ——
        #   根目录下只有协议子目录（实测 top_level_yaml=0），nuclei 直接报
        #   `[ERR] Could not find template '<root>': no templates found in path <root>`
        #   ⇒ 整轮 nuclei 全灭（`[FTL] no valid templates were found`），
        #   而平台自检 `nuclei_template_health` 却报 OK(13786)（它是**递归**统计，
        #   两套口径不一致 ⇒ 长期掩盖了这个 P1）。
        #   修法：把根目录下的**协议子目录**逐个 `-t` 传入（实测子目录可正常加载）。
        #   workflows 由 `-w` 单独使用；helpers/profiles/cve_index 不是可执行模板，排除。
```
