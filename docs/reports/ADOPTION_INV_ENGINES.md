# 采纳审计分册一：引擎检测面（inv-engines · 2026-11-24）

> 口径实测：engines/ 55 模块、BaseEngine 子类 98 处（去重 ~97）、调度池 60 引擎名。
> 引擎层第三方依赖实测：仅 dnspython 已接线（软依赖）；pyjwt/websockets/lxml 已装未接线。
> 通道实测：api.github/codeload 200；github.com 网页 000（重置）；raw 本轮 000（波动）；gitee mirror 405；pypi.org 直连可用。

## 逐族状态总表（全表）

### 认证/Token 族
| 组件 | 现状 | 专业替代 | 状态 | 通道证据 | 优先级 |
|---|---|---|---|---|---|
| jwt | 手搓 eyj 正则+70 硬编码弱密钥表 | pyjwt 2.15.1（已装）+ jwt_tool v2.3.0 | **可立即抄 P0** | pip index INSTALLED: 2.15.1；jwt_tool codeload 200 | P0 |
| oauth | 手搓路径表+payload 字典 | 无成熟 OSS CLI | 无替代 | — | P2 |
| session | 手搓 | 无直接等价 | 无替代 | — | P2 |
| race_condition | 手搓 asyncio 差分 | turbo-intruder 1.0.19 / race-the-web | 需改造 P2 | api 200；缺 HTTP/2 single-packet | P2 |
| hpp | 手搓 marker 差分 | 无独立 OSS | 无替代 | — | P2 |

### 注入族
| 组件 | 现状 | 专业替代 | 状态 | 优先级 |
|---|---|---|---|---|
| sqli | 手搓 + sqlmap 已接 | sqlmap | 已采用 | — |
| xss | 手搓 + dalfox AI 候选 | dalfox | 已采用 | P2 |
| cmdi/ssti/lfi/rfi/nosql | 手搓（cmdi 有 OOB 自证） | commix 不可得 | 已采用(OOB)/无替代 | P2 |
| xpath_injection | 手搓 12 payload 表 | lxml 6.1.3（已装） | **可立即抄 P1** | P1 |
| el/ldap/ssi | 手搓 payload 表 | 无等价 CLI | 无替代 | P2 |
| graphql | 手搓 + nuclei 6 模板背书已接 | clairvoyance 2.5.5 + graphw00f 1.2.1 | **可立即抄 P1**（introspection 关闭时 schema 恢复） | P1 |
| graphql_introspection | 手搓 __schema 探测 | clairvoyance 互补 | 需改造 P1 | P1 |

### 协议/传输族
| 组件 | 现状 | 专业替代 | 状态 | 优先级 |
|---|---|---|---|---|
| websocket_security | 手搓 RFC6455 握手/帧层 | websockets 15.0.1（已装）/ websocket-client 1.9.2 | **可立即抄 P0** | P0 |
| tls_security | 手搓 ssl + 弱套件关键词分类 + nuclei 背书 | sslyze 6.3.1（nassl cp314 wheel 实测） | **可立即抄 P1** | P1 |
| dns_security | dnspython 已接线（唯一） | dnspython | 已采用 | — |
| dns_rebinding | dnspython 上层逻辑 | （同库） | 已采用 | P2 |

### 信息泄露/反序列化族
| 组件 | 现状 | 专业替代 | 状态 | 优先级 |
|---|---|---|---|---|
| deserialization | 手搓五语言正则+CC gadget；ysoserial(Java) 已接 | 缺 phpggc(PHP)+marshalsec(JNDI) | **可立即抄 P1** | P1 |
| dotnet_deserialization | 手搓 BinaryFormatter 特征 | ysoserial.net v1.36（资产 zip 实测） | **可立即抄 P1** | P1 |
| subdomain_takeover | 手搓 73 指纹 + nuclei 背书 | can-i-take-over-xyz 语料（codeload 200） | 可立即抄（语料）P2 | P2 |
| phishing_domain | 手搓同形字/typosquat 纯静态 | dnstwist 20250130 | **可立即抄 P0/P1** | P0 |
| info_leak/backup/actuator 等 | 手搓路径字典 | nuclei 模板库 | 已采用/需改造 | P2 |

### 前端/逻辑族
| 组件 | 现状 | 专业替代 | 状态 |
|---|---|---|---|
| dom_clobbering | 手搓正则 | 无 OSS CLI（DOM Invader 闭源） | 无替代 |
| prototype_pollution | 手搓 payload 表 | ppmap 仓库已不存在（api 404） | 无替代 |
| css_exfiltration | 手搓 CSS 上下文+活性判定 | 无 OSS 等价 | 无替代 |
| cors/crlf/csrf/headers/cache/jsonp | 手搓（nuclei 生态部分已接） | nuclei 模板 | 已采用/需改造 |

### 其余
| 组件 | 状态 | 备注 |
|---|---|---|
| llm_security×2 | 需改造 P2 | garak 0.17.1（wheel 未验，Astral 3.12 兜底更稳） |
| iac_misconfig | 已采用 | trivy 0.74.0 + CM compose 通道 |
| js_library_cve | 需改造 P2 | retire.js 6.1.1（需 node） |
| mobile/ad_enum/smuggling/ot_probe/container | 需改造 P2 | androguard/NetExec/smuggler 通道未实测，不冒领 |
| symbolic/protocol_fuzz/metamorphic/state_chain/deep_chimera/parsing_shadow/biz_oracle/stored_tracker | 无替代（自研差异化资产） | 按采纳铁律 4 附对照实验 |

## Top5 立即可抄清单（价值/工作量排序）

1. **pyjwt 接线 JWTEngine（P0）**——venv 已装 2.15.1，接线签名/alg confusion/exp/kid 判定，半天工作量
2. **websockets 接线 WebSocketSecurityEngine（P0）**——已装 15.0.1，替换手搓协议栈，探测语义不动
3. **dnstwist 接线 PhishingDomainEngine（P0/P1）**——Would install 20250130 universal wheel，补 DNS 注册态/MX 维度
4. **sslyze 接线 TlsSecurityEngine（P1）**——cp314 sdist+nassl wheel 双证据，cipher 精确枚举替换关键词猜
5. **phpggc + marshalsec + ysoserial.net 进 thirdparty+治目（P1）**——codeload 200×2 + api v1.36 资产，闭合 PHP/JNDI/.NET gadget 缺口

> 版本兜底结论：Top5 全部 3.14 已通，3.12 兜底本轮无必要。遗留风险：raw 波动 000、gitee mirror 405、基线 JSON 缺失（已由 lead 触发全量重生成）。
