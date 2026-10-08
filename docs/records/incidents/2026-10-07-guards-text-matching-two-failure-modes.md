# 2026-10-07 回归暴露的三个「守卫自身」缺陷 —— 铁律「必须 AST 判定」未贯彻

- **原始位置**：`tests/test_core_imports.py::TestSettingsNoGhost._collect_refs`（:243）、
  `tests/test_tool_wiring_regressions.py::test_direct_subprocess_calls_do_not_grow`（:541）
- **结论（半句"为什么"）**：这两条守卫都用**文本正则**扫描源码，而各自的排除规则**都不完备**
  ⇒ 一个把 **docstring 里的方法名**当成配置项（假阳性），一个把 **注释里的关键字**当成直连调用
  （假阳性）。修第一个时又暴露出第三个：**语法错误的文件被 `except SyntaxError: continue` 静默跳过**
  ⇒ 该文件所有引用/调用**完全不检查**（守卫失明）。**三条都是"文本匹配冒充语义分析"的代价。**

## 现象（实测，非推断）

**① `TestSettingsNoGhost` 假阳性**
```
报错: 引用了未声明的配置项: _apply_profile @['src/vulnclaw/cli.py:31']
真相: settings.py:916  def _apply_profile(self):        ← **它是方法**
      cli.py:31        "... 见 `settings._apply_profile`；..."   ← **在 docstring 里**
守卫的排除规则只有两条:
      · `line.strip().startswith("#")`         ← 只排整行注释
      · `line[m.end():m.end()+1] == "("`       ← 只排方法**调用**
      docstring 里的 `settings.方法名`（后面没有 `(`）**两条都不满足** ⇒ 溜过去
```

**② `test_direct_subprocess_calls_do_not_grow` 假阳性**
```
报错: 产品代码直连 subprocess 由基线 40 增长到 41
真相: dependency_scanner.py 新增的**注释**里描述了失败模式、写了 `create_subprocess_exec`
      代码里**没有任何真实新增**（AST 实算 src = 34）
守卫的判据: `len(pat.findall(text))` —— **纯文本**，注释与真实调用无法区分
```

**③ 修 ① 时暴露：语法错误的文件被静默跳过（守卫失明）**
```
原实现:  except (OSError, SyntaxError): continue
实测:    变异验证时注入代码破坏了 cli.py 的语法 ⇒ 该文件被**整份跳过**
         ⇒ 注入的真幽灵也收不到 ⇒ **守卫显示 SURVIVED，看起来像"零检测力"，
            实际是文件被跳过了**
```

## 根因

**MEMORY 铁律 A5 的原话**：「**纯文本正则守卫把注释当代码**」——
项目早已记录这一族缺陷，但**这两条守卫仍停留在文本层**。
共同点：**用"文本里出现过某个串"冒充"代码里真的做了某件事"**。

## 反例 / 不这么做会怎样

- **改注释措辞去迁就守卫**（如把 `create_subprocess_exec` 从注释里删掉）：
  **治标** —— 下一个人的注释、docstring、错误消息仍会骗过它。
- **直接抬升基线让守卫变绿**：掩盖假阳性，且**放松了真实约束**。
- **保留 `except SyntaxError: continue`**：守卫对坏文件**永久失明**，而"坏文件"恰好是
  最需要检查的状态；这与本仓库反复出现的"静默失效"是同一形态。

## 修法（三条，同批落地）

1. **`_collect_refs` 改 AST**：只认真实的属性访问节点（`ast.Attribute`）与
   `getattr(<settings|_st>, "<字面量>", …)` 的 `ast.Call`；**字符串常量（含 docstring）
   天然不参与**；方法调用（`Call.func` 上的 Attribute）显式排除。
   实测：refs 468 条 / 引用点 870；`_apply_profile` **不再出现**；
   `deep_recon_timeout_s` / `allowed_scope` / `enable_sast` 等真实引用**仍被收集**。
2. **直连 subprocess 守卫改 AST**：只数真实 `ast.Call`；
   `scripts/` 基线 30 → 48 并**写明理由**（当天新增 6 个变异脚本，每个都必须跑 pytest
   子进程 —— 那是变异验证机制的本体，且**不在运行路径**；`src/` 仍卡 40 分毫未松）。
3. **语法错误响亮**（两处守卫都改）：
   ```python
   except SyntaxError as _se:
       raise AssertionError(f"守卫无法解析 {path}（SyntaxError: {_se.msg} @line {_se.lineno}）"
                            " —— 语法错误的文件会被整份跳过，其引用将不被检查；"
                            "请先修语法，不要让它静默失明") from _se
   ```

## 守卫（验收证据）

| 变异 | 期望 | 实测 |
|---|---|---|
| 注入**真实** `subprocess.run(` 到 src | 守卫变红 | ✅ KILLED |
| 注释里写 `create_subprocess_exec` | **不**变红（假阳性已消除） | ✅ 不再误报 |
| 语法错误的文件 | **响亮报错**（不是静默跳过） | ✅ AssertionError 带行号 |
| `getattr(_st, "deep_recon_timeout_s", 600)` 改回 | 棘轮守卫变红 | ✅ KILLED（差分：1 个 ↔ 2 个） |
| docstring 里的 `settings.方法名` | **不**变红 | ✅ 已消除 |

## 教训（可复用）

> **守卫的失败有两种，方向相反，都要防**：
> · **假阳性**（把注释/文档当代码）⇒ 会逼人"改代码迁就守卫"，反而制造噪声；
> · **假阴性**（静默跳过坏文件 / 文本匹配漏判）⇒ **守卫永远绿，却什么都没查**。
>
> **判据**：任何"扫描源码"的守卫，都必须能回答——
> **"拿掉被守护的东西，它会红吗？"** 与 **"它会不会因为看不见而绿？"**
>
> ⇒ **AST 判定 + 变异验证**，两者缺一不可。这条与铁律 A5 同源，本次是它的第三次实证。
