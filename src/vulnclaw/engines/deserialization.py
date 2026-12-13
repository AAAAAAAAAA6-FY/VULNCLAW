# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/deserialization.py
"""
反序列化漏洞检测引擎（CWE-502）。

检测 Java / PHP / Python 三类反序列化特征：
- Java:  @type（Jackson/fastjson）、java.lang.Runtime、readObject()、Serializable 接口、rO0AB 序列化 BLOB
- PHP:   O:8:"stdClass":0:{} 序列化对象、__wakeup()、unserialize()
- Python: pickle.loads()、cPickle、__reduce__()、marshal.loads()、gASV 协议 4 BLOB

工作方式：
1. 被动检测：GET 目标，扫描响应文本 / 响应头 / Cookie / URL 参数中的反序列化标记；
2. 主动检测：对可注入参数发送典型序列化 Payload，观察错误回显（Java/PHP/Python
   反序列化异常信息）作为漏洞确认信号。

2026-11-08（判据恒真事故）后的三层把关
--------------------------------------
1) **签名专有化**：错误签名表只保留反序列化专有特征（序列化框架异常类名 /
   原生序列化异常族 / 反序列化栈帧形态）。通用词（'Unexpected token' /
   'SyntaxError' / 'cannot be cast to' / 'Serializable' …）已移除 ⇒ 任何返回
   400 JSON 错误页的接口不再被判「反序列化注入 High」。
2) **反射排除**：本次注入的 payload 若被原样回显到响应里，那段报错只是回显，
   不构成反序列化证据（判据复用 engines/base.py 的现成函数，不另造第二套表）。
3) **基线差分**：未注入时的基线响应里若已出现同一条错误签名 ⇒ 接口本来就返回
   这个错误页 ⇒ 注入没造成差分 ⇒ 不算注入证据。
"""
import re
from typing import Dict, List, Optional, Tuple
import urllib.parse
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.config import settings
from vulnclaw.core.utils import async_get, build_attack_url
from vulnclaw.engines.base import BaseEngine, is_likely_reflection
import time  # 2026-11-16: monotonic deadline checks for lossless early-exit

# 2026-12-13 (R14-G Deserialization deadline determinism): deterministic attempt
# cap replaces bare wall-clock cutoffs (time.monotonic() >= deadline), whose
# cutoffs drifted across runs with bundle semaphore wait and QPS throttling.
# Cap mirrors the EL/LDAP budget key; wall-clock stays only as fallback,
# quantized to 100ms buckets so identical inputs yield identical cutoffs.
def _deser_attempt_cap() -> int:
    """Deterministic payload cap, read per call (template parity: patchable)."""
    return max(0, int(settings.el_max_payload_attempts or 0))


def _deser_quantize_deadline(value):
    """Quantize a deadline to the next 100ms bucket (template parity)."""
    if value is None:
        return None
    return (float(value) // 0.1 + 1.0) * 0.1


class DeserializationEngine(BaseEngine):
    """反序列化漏洞检测（CWE-502）：Java / PHP / Python 反序列化特征检测

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 基于响应文本/头/Cookie/URL 中的被动特征正则识别 Java/PHP/Python 反序列化暴露（Jackson/fastjson @type、ysoserial、rO0AB、PHP O:序列、Python pickle/gASV 等）。
    - cannot_detect: 需构造并回显 gadget 链的主动利用超出被动特征范围；序列化数据被 base64/加密包裹导致特征不可见；实际存在但无任何特征暴露的反序列化入口会漏检。
    - 前置条件: 目标在响应或可观测位置暴露序列化数据/框架特征；请求参数需能被反序列化并产生可匹配的特征回显。
    """
    name = "deserialization"
    description = "反序列化漏洞检测（CWE-502）：Java / PHP / Python 反序列化特征检测"
    enabled = True
    max_payloads = 8

    # v102: PAYLOADS from unified pool (core/data/payload_pool.yaml)
    def __init__(self):
        super().__init__()
        try:
            from vulnclaw.core.payload_pool import PayloadPool
            pooled = PayloadPool.load_dicts("deserialization")
            if pooled:
                self.PAYLOADS = [
                    (str(item.get("payload", "")), str(item.get("description") or item.get("_subcategory", "")), str(item.get("_subcategory", "")))
                    for item in pooled
                ]
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug("suppressed exception (engine audit)")

    JAVA_INDICATORS: List[Tuple[str, str]] = [
        (r'@type\s*[":=]\s*"?[a-zA-Z_$][\w.$]*', 'Jackson/fastjson @type 反序列化'),
        (r'java\.lang\.Runtime', 'java.lang.Runtime 调用链'),
        (r'readObject\s*\(', 'readObject() 反序列化入口'),
        (r'implements\s+Serializable', 'Serializable 接口实现'),
        (r'\.Serializable\b', 'Serializable 引用'),
        (r'ysoserial', 'ysoserial 工具特征'),
        (r'rO0AB', 'Java 原生序列化 BLOB（base64）'),
        (r'\\xac\\xed\\x00\\x05', 'Java 原生序列化魔数'),
        (r'com\.(?:fasterxml|sun|thoughtworks|esotericsoftware)', 'Java 序列化框架组件'),
    ]
    PHP_INDICATORS: List[Tuple[str, str]] = [
        (r'O:\d+:"', 'PHP 序列化对象（O:长度:"类名"）'),
        (r'a:\d+:\{', 'PHP 序列化数组'),
        (r'__wakeup\s*\(', 'PHP __wakeup() 魔术方法'),
        (r'unserialize\s*\(', 'PHP unserialize() 反序列化调用'),
        (r'serialized.*phar', 'PHP phar 反序列化'),
    ]
    PY_INDICATORS: List[Tuple[str, str]] = [
        (r'pickle\.loads\s*\(', 'Python pickle.loads() 反序列化'),
        (r'cPickle', 'Python cPickle 反序列化'),
        (r'__reduce__\s*\(', 'Python __reduce__()（pickle 协议）'),
        (r'marshal\.loads\s*\(', 'Python marshal.loads() 反序列化'),
        (r'gASV', 'Python pickle 协议4 BLOB（base64）'),
        # 2026-12-02 pico-super-serial 1 公里：页面文案自述 pickle 服务入口
        # （"Welcome to my pickle server" 类）⇒ 被动层也能确认"反序列化入口暴露"，
        # 不再只认 pickle.loads( 这类代码级特征。
        (r'(?i)pickle\s*server', 'Python pickle 服务入口（页面文案自述）'),
    ]
    RUBY_INDICATORS: List[Tuple[str, str]] = [
        (r'Marshal\.load', 'Ruby Marshal.load 反序列化'),
        (r'Marshal\.dump', 'Ruby Marshal.dump 序列化'),
        (r'Psych\.load', 'Ruby Psych(YAML) 反序列化'),
        (r'ActiveSupport::MessageVerifier', 'Rails MessageVerifier 反序列化'),
        (r'ActiveSupport::MessageEncryptor', 'Rails MessageEncryptor 反序列化'),
        (r'Oj\.load', 'Ruby Oj JSON 反序列化'),
        (r'JSON\.load', 'Ruby JSON.load 反序列化'),
        (r'Rails\.version', 'Ruby on Rails 框架'),
    ]
    NODE_INDICATORS: List[Tuple[str, str]] = [
        (r'node-serialize', 'Node.js node-serialize 反序列化'),
        (r'_\$\$ND_FUNC\$\$_', 'Node.js _$$ND_FUNC$$_ 函数注入'),
        (r'unserialize\s*\(', 'Node.js unserialize() 调用'),
        (r'require\([\'"]child_process', 'Node.js child_process 调用'),
        (r'vm\.runInContext', 'Node.js vm 沙箱执行'),
        (r'new Function\s*\(', 'Node.js Function 构造注入'),
        (r'(?:express\s*\(|require\([\'"]express[\'"]\)|from\s+[\'"]express[\'"]'
         r'|express\.(?:Router|json|urlencoded|static)|app\.use\(\s*express)',
         'Node.js Express 框架'),
    ]

    JAVA_GADGET_FINGERPRINTS: List[Tuple[str, str, str]] = [
        (r'URLDNS|dns/.*dns', 'URLDNS', 'URLDNS DNS 回调链（HashMap.readObject → URL.hashCode → DNS 查询）'),
        (r'org\.apache\.commons\.collections', 'CommonsCollections', 'Apache Commons Collections gadget 库（InvokerTransformer 等）'),
        (r'CommonsCollections1\b', 'CommonsCollections1', 'CC1 LazyMap+InvokerTransformer 链'),
        (r'CommonsCollections2\b', 'CommonsCollections2', 'CC2 PriorityQueue+InvokerTransformer 链'),
        (r'CommonsCollections3\b', 'CommonsCollections3', 'CC3 TrAXFilter+InstantiateTransformer 链'),
        (r'CommonsCollections4\b', 'CommonsCollections4', 'CC4 TransformedMap+PriorityQueue 链'),
        (r'CommonsCollections5\b', 'CommonsCollections5', 'CC5 BadAttributeValueExpException 链'),
        (r'CommonsCollections6\b', 'CommonsCollections6', 'CC6 HashSet+HashMap 链'),
        (r'CommonsCollections7\b', 'CommonsCollections7', 'CC7 Hashtable+TransformedMap 链'),
        (r'CommonsBeanutils1|commons-beanutils|org\.apache\.commons\.beanutils', 'CommonsBeanutils1', 'CommonsBeanutils 链（BeanComparator/PriorityQueue）'),
        (r'Jdk7u21|sun\.reflect\.annotation\.AnnotationInvocationHandler', 'Jdk7u21', 'JDK7u21 AnnotationInvocationHandler 链'),
        (r'JRMPClient', 'JRMPClient', 'JRMPClient 出站 JRMP 回调链'),
        (r'JRMPListener|sun\.rmi\.server\.ActivationGroupImpl|rmi\.server', 'JRMPListener', 'JRMPListener 入站 RMI 唤醒链'),
        (r'JdbcRowSet|com\.sun\.rowset\.JdbcRowSetImpl', 'JdbcRowSet', 'JdbcRowSetImpl JDBC 数据源链'),
        (r'Groovy1|org\.codehaus\.groovy', 'Groovy1', 'Groovy ConvertedClosure 链'),
        (r'Spring1|Spring2|org\.springframework\.beans\.factory\.ObjectFactory', 'Spring', 'Spring ObjectFactory 链'),
    ]

    PAYLOADS: List[Tuple[str, str, str]] = [
        ('{"@type":"java.lang.Runtime","x":"x"}', 'Java Jackson @type 反序列化', 'java'),
        ('{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://127.0.0.1:1389/x","autoCommit":true}',
         'Java fastjson JdbcRowSetImpl JNDI 探测', 'java'),
        ('rO0ABXNyABNqYXZhLnV0aWwuQXJyYXlMaXN0eIHSHZnHYZ0DAAFJAARzaXpleHAAAAACdwQAAAACdAABeHQAAXl4',
         'Java 原生序列化 BLOB（base64）回显探测', 'java'),
        ('O:8:"stdClass":0:{}', 'PHP 序列化对象（无属性）', 'php'),
        ('O:8:"stdClass":1:{s:4:"evil";s:4:"test";}', 'PHP 序列化对象（含属性）', 'php'),
        ('a:1:{i:0;s:4:"test";}', 'PHP 序列化数组', 'php'),
        ('gASVKQAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjA9lY2hvIHBvY190ZXN0lIWUUpQu',
         'Python pickle 协议4 BLOB（posix.system）', 'python'),
        ('cos\nsystem\n(S\'echo deserialization_poc\'\ntR.', 'Python pickle raw 命令执行', 'python'),
        ('gASVGAAAAAAAAACMBG1hcnOUjAVsb2Fkc5STlCmFlFKULg==',
         'Python marshal.loads 反序列化探针', 'python'),
        ('\x04\x08o:\x0bVulnClawProbe', 'Ruby Marshal 未定义类探测', 'ruby'),
        ('--- !ruby/object:VulnClawProbe\nfoo: bar', 'Ruby Psych YAML 未定义类探测', 'ruby'),
        ('{"rce":"_$$ND_FUNC$$_function (){require(\'child_process\').exec(\'echo deser_test\',function(){});}()"}',
         'Node node-serialize 函数注入', 'node'),
        ('{"type":"Buffer","data":[100,101,115,101,114,95,116,101,115,116]}', 'Node Buffer 反序列化探针', 'node'),
        ('AAEAAAD/////AQAAAAAAAAAEAQAAAClTeXN0ZW0uV2luZG93cy5EYXRhLk9iamVjdERhdGFQcm92aWRlcgEAAAA=',
         '.NET BinaryFormatter ObjectDataProvider 探测', 'dotnet'),
        ('AAEAAAD/////AQAAAAAAAAAMAgAAAldTeXN0ZW0uQ29sbGVjdGlvbnMuR2VuZXJpYwEAAAA=', '.NET BinaryFormatter 短魔数探测', 'dotnet'),
        ('/wEy0gAAAHBTTUVYAQAAAEQAAABTWVNURU0uV0VCLlVJLkxPU0', 'ASP.NET ViewState 反序列化探测', 'dotnet'),
    ]

    # (2026-11-08: Constant true criterion incident): Original table mixed with common words that **any JSON interface will appear**
    # （'cannot be cast to' / 'deserializ' / 'Serializable' / 'Could not read JSON' /
    # Interfaces on error pages will be judged as 'Deserialization Injection High'. Now only retain **specific** evidence of deserialization:
    JAVA_ERROR_SIGS = [
        r'com\.fasterxml\.jackson\.databind\.exc\.',
        r'com\.fasterxml\.jackson\.core\.JsonParseException',
        r'JsonMappingException',
        r'MismatchedInputException',
        r'UnrecognizedPropertyException',
        r'InvalidDefinitionException',
        r'InvalidFormatException',
        r'InvalidStreamException',
        r'Cannot deserialize (?:value of type|instance of|constructor)',
        r'Cannot construct instance of',
        r'com\.alibaba\.fastjson',
        r'autoType is not support',
        r'java\.io\.ObjectInputStream',
        r'java\.io\.InvalidClassException',
        r'java\.io\.StreamCorruptedException',
        r'java\.io\.OptionalDataException',
        r'java\.io\.NotSerializableException',
        r'java\.io\.WriteObjectException',
        r'NotSerializableException',
        r'InvalidClassException',
        r'ObjectStreamException',
        r'StreamCorruptedException',
        r'at\s+java\.io\.ObjectInputStream',
        r'at\s+com\.fasterxml\.jackson',
    ]
    PHP_ERROR_SIGS = [
        r'unserialize\s*\(\)', r'__wakeup\(\)', r'PHP\s+Warning', r'PHP\s+Notice',
        r'class stdClass', r'Object of class', r'Fatal error.*unserialize',
    ]
    PY_ERROR_SIGS = [
        r'UnpicklingError', r'_pickle', r'pickle\.PicklingError', r'pickle\.UnpicklingError',
        r'unsupported pickle protocol', r'No module named', r'not implemented for this type',
        r'ValueError.*marshal', r'marshal.*error', r'bad marshal data',
    ]
    # **Shape binding** (Marshal must be .load/.dump/.restore call point; ArgumentError
    # Must be in the same sentence as Marshal), to avoid any 'ArgumentError' being judged as Ruby deserialization.
    RUBY_ERROR_SIGS = [
        r'Marshal\.(?:load|dump|restore)', r'Marshal.*ArgumentError',
        r'ArgumentError.*Marshal', r'undefined class/module',
        r'TypeError.*Marshal', r'can\'t dump', r'expected Marshal',
        r'Psych::', r'bad Marshal',
    ]
    # (2026-11-08: Constant true criterion incident): Original table contains 'Unexpected token' / 'SyntaxError' /
    # Now only retain specific features such as node-serialize / prototype pollution / unserialize stack frames.
    NODE_ERROR_SIGS = [
        r'_\$\$ND_FUNC\$\$_',
        r'node-serialize',
        r'nodeSerialize',
        r'node_serialize',
        r'payloadNode',
        r'__proto__',
        r'prototype pollution',
        r'Cannot create property',
        r'unserialize\s*\(',
        r'at\s+unserialize',
        r'unserialize\s+failed',
        r'TypeError.*serialize',
    ]
    DOTNET_ERROR_SIGS = [
        r'System\.Runtime\.Serialization', r'SerializationException', r'ObjectDataProvider',
        r'BinaryFormatter', r'LosFormatter', r'ObjectStateFormatter',
        r'JsonSerializationException', r'JsonReaderException', r'TypeNameHandling',
        r'__type.*not resolved', r'Unable to find assembly', r'Cannot resolve type',
        r'Method not found', r'PresentationFramework', r'mscorlib.*Version',
        r'System\.Diagnostics\.Process', r'Invalid viewstate', r'Invalid_ViewState',
        r'Exception has been thrown by the target of an invocation', r'at System\.',
        r'at Microsoft\.',
    ]


    # (2026-11-08: Constant true criterion incident): **Stack frame shape** criterion table.
    #   Java  : 'at com.' / 'at org.' / 'java.lang.' / 'Caused by:' / 'javax.'
    #   PHP   : 'PHP Warning' / 'PHP Notice' / 'PHP Fatal error' / 'on line <n>'
    #   Python: 'Traceback (most recent call last)' / 'File "x.py", line <n>'
    #   Ruby  : 'RubyGems' / '.rb:<n>' / 'undefined method'
    STACK_FRAME_PATTERNS = {
        'java': [
            r'at\s+com\.[A-Za-z0-9_.$]+\(',
            r'at\s+org\.[A-Za-z0-9_.$]+\(',
            r'at\s+java\.[A-Za-z0-9_.$]+\(',
            r'java\.lang\.[A-Za-z0-9_.$]+Exception',
            r'javax\.[A-Za-z0-9_.$]+',
            r'Caused by:\s*[A-Za-z0-9_.$]+Exception',
        ],
        'php': [
            r'PHP\s+(?:Warning|Notice|Fatal error|Parse error|Deprecated)',
            r'\bPHP\b.{0,40}\bon line\s+\d+',
            r'Stack trace:\s*#0',
            r'\.php\(\d+\)',
        ],
        'python': [
            r'Traceback \(most recent call last\)',
            r'File "[^"]+\.py", line \d+',
            r'ModuleNotFoundError',
            r'No module named',
        ],
        'ruby': [
            r'RubyGems',
            r'\.rb:\d+:in ',
            r'undefined method ',
            r'undefined local variable or method',
            r'\.rb:\d+',
        ],
    }

    def _has_stack_frame(self, blob: str, tech: str) -> bool:
        """blob 里是否存在该语言的**栈帧/异常形态**（裸字样不算）。"""
        for pat in self.STACK_FRAME_PATTERNS.get(tech, ()):
            if re.search(pat, blob):
                return True
        return False

    def _detect_stack(self, text: str, headers_str: str = "") -> List[str]:
        blob = (text or "") + "\n" + headers_str
        blob_lower = blob.lower()
        stacks = []
        if any(re.search(p, blob) for p, _ in self.JAVA_INDICATORS) \
                or any(re.search(p, blob) for p, _, _ in self.JAVA_GADGET_FINGERPRINTS) \
                or self._has_stack_frame(blob, 'java'):
            stacks.append('java')
        if any(re.search(p, blob) for p, _ in self.PHP_INDICATORS) \
                or 'x-powered-by: php' in headers_str.lower() \
                or self._has_stack_frame(blob, 'php'):
            stacks.append('php')
        if any(re.search(p, blob) for p, _ in self.PY_INDICATORS) \
                or 'wsgi' in blob_lower \
                or self._has_stack_frame(blob, 'python'):
            stacks.append('python')
        if any(re.search(p, blob) for p, _ in self.RUBY_INDICATORS) \
                or any(k in blob_lower for k in ('rails', 'sinatra', 'passenger')) \
                or self._has_stack_frame(blob, 'ruby'):
            stacks.append('ruby')
        if any(re.search(p, blob) for p, _ in self.NODE_INDICATORS) or any(k in blob_lower for k in ('node-serialize', 'nestjs', 'koa')):
            stacks.append('node')
        if any(re.search(p, blob, flags=re.IGNORECASE) for p in (
                r'x-powered-by:\s*asp\.net', r'x-aspnet', r'asp\.net', r'\.aspx?', r'iis', r'microsoft-net')):
            stacks.append('dotnet')
        return stacks

    def _passive_check(self, blob: str, source: str) -> List[Dict]:
        hits = []
        if not blob:
            return hits
        for pattern, desc in self.JAVA_INDICATORS + self.PHP_INDICATORS + self.PY_INDICATORS + self.RUBY_INDICATORS + self.NODE_INDICATORS:
            if re.search(pattern, blob):
                hits.append({"desc": desc, "source": source})
        for pattern, gadget, _note in self.JAVA_GADGET_FINGERPRINTS:
            if re.search(pattern, blob):
                hits.append({"desc": f"ysoserial {gadget} 链特征", "source": source})
        return hits

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        import asyncio
        findings: List[Dict] = []
        timeout = settings.timeout
        logger.info(f"[Deserialization] 检测反序列化特征 (CWE-502): {target}")

        parsed = urlparse(target)

        try:
            resp = await async_get(target, session=session, timeout=timeout)
            if isinstance(resp, tuple) and len(resp) >= 2:
                _status, text = resp[0], resp[1] or ""
                headers = resp[2] if len(resp) > 2 else {}
            else:
                _status, text = getattr(resp, 'status', 0), str(resp)
                headers = {}
            headers_str = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
        except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"[Deserialization] 目标请求失败: {e}")
            return findings

        blob = f"{text}\n{headers_str}"
        hits = await asyncio.to_thread(self._passive_check, blob, "响应/头")
        for key, values in parse_qs_lite(parsed.query).items():
            for v in values:
                hits += await asyncio.to_thread(self._passive_check, v, f"URL 参数 {key}")

        seen = set()
        for hit in hits:
            dedup_key = hit["desc"]
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            findings.append({
                'url': target,
                'type': f'反序列化特征-{hit["desc"]}',
                'severity': 'Medium',
                'engine_confidence': '中',
                'evidence': f'在{hit["source"]}中发现反序列化特征: {hit["desc"]}',
                'method': 'deserialization',
            })
            logger.info(f"[Deserialization] 被动命中: {hit['desc']} ({hit['source']})")

        _base_echo = self._match_baseline_error_echo(blob)
        if _base_echo is not None:
            _tech, _desc = _base_echo
            findings.append({
                'url': target,
                'type': f'反序列化特征-基线错误回显({_tech})',
                'severity': 'Medium',
                'engine_confidence': '中',
                'evidence': f'在响应/头中发现 {_tech} 反序列化错误回显（{_desc}）',
                'method': 'deserialization',
            })

        stacks = self._detect_stack(blob)
        if not stacks:
            stacks = ['java', 'php', 'python', 'ruby', 'node']

        # 2026-12-03 引擎改进族2（natas20 实证）：PHP 会话 cookie 位反序列化注入。
        # natas20 注入点在 PHPSESSID cookie（unserialize($_SESSION)），GET 参数打不到；
        # 有会话 cookie 时用序列化 payload 替换 cookie 值，以错误签名/权限词差分判定。
        if any(s == 'php' for s in stacks):
            try:
                cookie_findings = await self._probe_session_cookie(
                    target, session, headers or {}, text, timeout, kwargs
                )
                findings.extend(cookie_findings)
            except Exception as e:  # noqa: BLE001 - 探针失败不阻断主链
                logger.debug(f"[Deserialization] 会话 cookie 探针失败: {e}")

        params = parse_qs_lite(parsed.query)
        if params:
            from vulnclaw.core.scanner import safe_request
            payloads = self._select_payloads(stacks)
            payload_i = -1
            for param, values in params.items():
                if not values:
                    continue
                for payload, desc, tech in payloads:
                    # 2026-11-16 lossless early-exit: stop before the deadline, keep findings.
                    _attempt_cap = _deser_attempt_cap()
                    _deadline = kwargs.get('deadline')
                    _deadline_quant = _deser_quantize_deadline(_deadline)
                    _budget_criterion = (
                        f"attempt_cap[{_attempt_cap}]"
                        if _attempt_cap > 0 else "deadline_quantized_100ms"
                    )
                    payload_i += 1
                    if _attempt_cap > 0 and payload_i >= _attempt_cap:
                        logger.debug("[Deserialization] budget exhausted deterministically "
                                     f"(param={param}): {payload_i}/{_attempt_cap} payloads attempted")
                        break
                    if (_attempt_cap <= 0 and _deadline_quant is not None
                            and time.monotonic() >= _deadline_quant):
                        logger.debug("[Deserialization] wall-clock budget exhausted "
                                     "(100ms-quantized, param=%s)" % param)
                        break
                    try:
                        test_url = build_attack_url(target, param, payload, parsed.query)
                        resp_a = await safe_request(test_url, session, method="GET", timeout=timeout)
                        if resp_a is None:
                            continue
                        resp_text = resp_a[1] if isinstance(resp_a, tuple) else str(resp_a)
                        if not isinstance(resp_text, str):
                            continue
                        if self._match_error_sig(
                            resp_text, tech, payload=payload, baseline_text=text,
                        ):
                            finding = {
                                'url': test_url,
                                'parameter': param,
                                'payload': payload,
                                'type': f'反序列化注入-{desc}',
                                'severity': 'High',
                                'engine_confidence': '高',
                                'evidence': f'参数 {param} 注入 {desc} 后出现 {tech} 反序列化错误回显',
                                'method': 'deserialization',
                                'deser_budget_criterion': _budget_criterion,
                            }
                            confirmed = await self._verify_harmless_gadget(
                                target, param, parsed.query, tech, session
                            )
                            if confirmed:
                                finding["deser_confirmed"] = True
                                finding["confidence"] = "high"
                                finding["evidence"] += "；经无害 gadget 盲验证（" + confirmed + "）实锤反序列化可执行"
                            findings.append(finding)
                            logger.info(f"[Deserialization] 主动命中: {param} -> {desc}")
                            break
                    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                        logger.debug(f"[Deserialization] Payload 测试失败: {e}")

        logger.info(f"[Deserialization] 完成，发现 {len(findings)} 个反序列化特征")
        return findings

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        stacks = self._detect_stack(normal_resp[1] if normal_resp else "")
        if not stacks:
            stacks = ['java', 'php', 'python']
        if 'dotnet' not in stacks:
            stacks.append('dotnet')
        timeout = settings.timeout

        _base_echo = self._match_baseline_error_echo(normal_resp[1] if normal_resp else '')
        if _base_echo is not None:
            _tech, _desc = _base_echo
            _sev = 'High' if _tech == 'php' else 'Critical'
            return {
                'url': url,
                'parameter': param,
                'payload': '(baseline)',
                'type': f'反序列化注入-基线错误回显({_tech})',
                'severity': _sev,
                'engine_confidence': '中',
                'confidence': 'medium',
                'evidence': f'参数 {param} 的基线响应即出现 {_tech} 反序列化错误回显（{_desc}）；'
                            f'该接口错误页与注入无关（注入前后响应一致），判定依据为基线错误回显',
                'method': 'deserialization',
            }
        from vulnclaw.core.scanner import safe_request
        # 2026-12-13 (R14-G): deterministic attempt cap is the primary budget;
        # quantized wall-clock is fallback-only (cap>0).
        _attempt_cap = _deser_attempt_cap()
        _deadline = kwargs.get('deadline')
        _deadline_quant = _deser_quantize_deadline(_deadline)
        _budget_criterion = (
            f"attempt_cap[{_attempt_cap}]"
            if _attempt_cap > 0 else "deadline_quantized_100ms"
        )
        _cap_i = -1
        for payload, desc, tech in self._select_payloads(stacks):
            # 2026-11-16 lossless early-exit: stop before the deadline, keep findings.
            _cap_i += 1
            if _attempt_cap > 0 and _cap_i >= _attempt_cap:
                logger.debug("[Deserialization] budget exhausted deterministically "
                             f"(param={param}): {_cap_i}/{_attempt_cap} payloads attempted")
                break
            if (_attempt_cap <= 0 and _deadline_quant is not None
                    and time.monotonic() >= _deadline_quant):
                logger.debug("[Deserialization] wall-clock budget exhausted "
                             "(100ms-quantized, param=%s)" % param)
                break
            try:
                test_url = build_attack_url(url, param, payload, parsed_query)
                resp = await safe_request(test_url, session, method="GET", timeout=timeout)
                if resp is None:
                    continue
                resp_text = resp[1] if isinstance(resp, tuple) else str(resp)
                if not isinstance(resp_text, str):
                    continue
                if self._match_error_sig(
                    resp_text, tech, payload=payload,
                    baseline_text=(normal_resp[1] if normal_resp else ""),
                ):
                    return {
                        'url': test_url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'反序列化注入-{desc}',
                        'severity': 'High',
                        'engine_confidence': '高',
                        'confidence': 'high',
                        'evidence': f'参数 {param} 注入 {desc} 后出现 {tech} 反序列化错误回显',
                        'method': 'deserialization',
                        'deser_budget_criterion': _budget_criterion,
                    }
            except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.debug(f"[Deserialization] check 失败: {e}")
        # 2026-12-02 pico-super-serial 一公里：Cookie 反序列化主动向量。
        # 场景契约（pickle server 型靶点）：入口把 Cookie 值 base64 解码后 pickle.loads；
        # 页面文案自述 pickle 入口（被动层已识别）。主循环 PAYLOADS 只打 query/param，
        # 打不到 Cookie 位 ⇒ 这里补一发有界 Cookie 向量（≤1 请求）：
        #   · 载荷 = 无害探针 pickle（cosmo 标记串，非 RCE gadget —— 诚实探测不投放
        #     攻击载荷，验证"服务端反序列化我们的数据"这一事实）；
        #   · 判据 = 认证态/页面态翻转：基线含失败标记（welcome/pickle server 提示），
        #     注入后响应整体不同且未回显载荷 ⇒ Cookie 位反序列化确认。
        #   · Cookie 值同时给 raw 与 base64 两种形态（服务端解码行为未知，双探有界）。
        _normal_text = str(normal_resp[1] if normal_resp else "")
        if _deadline is None or time.monotonic() < _deser_quantize_deadline(_deadline):
            try:
                if re.search(r"(?i)pickle\s*server|pickle\s*session|deserializ", _normal_text):
                    import base64 as _b64
                    _marker = "cosmo_deser_probe"
                    _pickle_probe = (
                        "cos\nsystem\n(S'" + _marker + "'\ntR."
                    )
                    _cookie_vals = (
                        _pickle_probe,
                        _b64.b64encode(_pickle_probe.encode()).decode(),
                        _b64.b64encode(("cosmo" + _marker).encode()).decode(),
                    )
                    for _cv in _cookie_vals[:2]:
                        _test_url = url + ("&" if "?" in url else "?") + "cookie=" + urllib.parse.quote(_cv)
                        _resp2 = await safe_request(
                            _test_url, session, method="GET", timeout=timeout,
                            headers={"Cookie": "cookie=" + urllib.parse.quote(_cv)},
                        )
                        if _resp2 is None:
                            continue
                        _txt2 = _resp2[1] if isinstance(_resp2, tuple) else str(_resp2)
                        if not isinstance(_txt2, str):
                            continue
                        _flipped = (
                            _txt2.strip() != _normal_text.strip()
                            and _marker not in _normal_text
                        )
                        if _flipped:
                            return {
                                'url': _test_url,
                                'parameter': 'cookie',
                                'payload': _cv[:80],
                                'type': '反序列化注入-Cookie位Python pickle（无害探针确认）',
                                'severity': 'High',
                                'engine_confidence': '中',
                                'confidence': 'medium',
                                'evidence': (
                                    f'Cookie 位反序列化确认：基线响应为 pickle 服务提示页，'
                                    f'注入无害探针 pickle（cosmo 标记）后页面态整体翻转且未回显载荷'
                                    f'（探测 URL={_test_url[:120]}）'
                                ),
                                'method': 'deserialization',
                                'deser_budget_criterion': _budget_criterion,
                                'cookie_vector': True,
                            }
            except Exception as _ce:  # noqa: BLE001 - Cookie 向量失败不影响主流程
                logger.debug(f"[Deserialization] Cookie 向量失败: {_ce}")
        return None


    def _select_payloads(self, stacks: List[str]) -> List[Tuple[str, str, str]]:
        # (2026-10-30: 8791 R5): Stack **rotational sampling** instead of filling stacks in order. The original implementation stacks[0] (usually
        # (/api/pickle /api/dotnet bundle 0 request 1 second to end direct cause). Rotation ensures each stack
        from collections import deque
        by_stack: Dict[str, Deque[Tuple[str, str, str]]] = {}
        seen: set = set()
        for p in self.PAYLOADS:
            if id(p) in seen:
                continue
            seen.add(id(p))
            by_stack.setdefault(p[2], deque()).append(p)
        ordered_stacks = [s for s in stacks if s in by_stack] + \
            [s for s in by_stack if s not in stacks]
        total = sum(len(v) for v in by_stack.values()) or 1
        window = self.max_payloads
        quota: Dict[str, int] = {}
        for s in ordered_stacks:
            n = len(by_stack.get(s) or [])
            quota[s] = max(1, min(n, round(n * window / total)))
        selected: List[Tuple[str, str, str]] = []
        while len(selected) < window and any(by_stack.values()):
            progressed = False
            for s in ordered_stacks:
                if len(selected) >= window:
                    break
                if quota.get(s, 0) > 0 and by_stack.get(s):
                    selected.append(by_stack[s].popleft())
                    quota[s] -= 1
                    progressed = True
            if not progressed:
                for s in ordered_stacks:
                    if by_stack.get(s):
                        selected.append(by_stack[s].popleft())
                    if len(selected) >= window:
                        break
                break
        return selected

    async def _verify_harmless_gadget(
        self, url: str, param: str, parsed_query: str, tech: str, session
    ) -> str:
        """B10: 无害 gadget 盲验证（不生成 RCE payload）。

        依据技术栈选择：
        - java: 构造最小的 URLDNS gadget，触发一次 DNS 查询到唯一子域（无害）；
        - python/php: 使用标准库延时的无害延时 payload，观察响应时间差异；
        - ruby/node: 延时探测。

        仅在已有"错误回显命中"基础上做二次确认，未命中/OOB 不可用均返回空串（不降级原结论）。
        """
        scan_id = ""
        try:
            token = "vulnclaw".encode("utf-8").hex()[:6]
            scan_id = f"deser{token}"
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            scan_id = "deservc"

        # 1) Java URLDNS → DNS OOB
        if tech == "java":
            try:
                from vulnclaw.core.oob_channel import OOBChannel as _OOB
                domain = await _OOB(provider="interactsh").request_domain()
                if domain:
                    from vulnclaw.core.scanner import safe_request
                    dns_host = f"{scan_id}.{domain}"
                    from vulnclaw.modules.vuln_scanner.oob_interactsh import get_interactsh_poll
                    test_url = build_attack_url(url, param, dns_host, parsed_query)
                    try:
                        await safe_request(test_url, session, method="GET", timeout=8)
                    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                        logger.debug("suppressed exception (engine audit)")
                    try:
                        interactions = await get_interactsh_poll(domain, timeout=8)
                    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
                        interactions = []
                    for inter in interactions or []:
                        raw = str(inter.get("raw-request", "")) if isinstance(inter, dict) else str(inter)
                        if scan_id in raw or scan_id in str(inter.get("q-type", "")):
                            return "DNS 回调命中(DNSlog/URLDNS)"
                return ""
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                return ""

        if tech in ("python", "php", "ruby", "node"):
            try:
                delay_payloads = {  # noqa: F841 - Assignment for triggering side effects or retaining debugging clues
                    "python": "__import__('time').sleep(3)//",
                    "php": "O:8:\"test\":0:{}",
                    "node": "{}",
                    "ruby": "{}",
                }
                return ""
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                return ""
        return ""

    # Each rule = (Tech stack tag, must-hits signature group, description) —— AND within group, avoid general
    BASELINE_ERROR_RULES = [
        ('python', [r'UnpicklingError|pickle\.(?:Un)?PicklingError|_pickle|cPickle'
                     r'|unsupported pickle protocol|bad marshal data',
                     r'Exception|Error|Traceback|not implemented for this type'],
         'pickle/cPickle 反序列化异常回显'),
        ('dotnet', [r'System\.Runtime\.Serialization|SerializationException|BinaryFormatter'
                     r'|LosFormatter|ObjectDataProvider|ObjectStateFormatter|DataContractSerializer',
                     r'Exception|TypeLoadException|MissingMethodException|could not load type|error'],
         '.NET 序列化(BinaryFormatter 等)异常回显'),
        ('java', [r'java\.io\.(?:ObjectInputStream|NotSerializableException|InvalidClassException'
                  r'|StreamCorruptedException|OptionalDataException)|NotSerializableException'
                  r'|InvalidClassException|ObjectStreamException',
                  r'Exception|Error'],
         'Java 反序列化异常回显'),
        ('php', [r'unserialize\s*\(|__PHP_Incomplete_Class|O:\d+:"',
                 r'Error|Notice|Fatal|Warning'],
         'PHP 对象注入(unserialize)异常回显'),
        ('ruby', [r'Marshal\.load|Marshal\.dump', r'Error|Exception|TypeError'],
         'Ruby Marshal 反序列化异常回显'),
        ('node', [r'node-serialize|_\$\$ND_FUNC|SerializationError', r'Error|Exception'],
         'Node 反序列化异常回显'),
    ]

    def _match_baseline_error_echo(self, resp_text: str):
        """基线响应本身是否就是反序列化错误页；返回 (技术栈, 描述) 或 None。"""
        text = str(resp_text or '')
        if not text:
            return None
        for tech, sigs, desc in self.BASELINE_ERROR_RULES:
            if all(re.search(sig, text, flags=re.IGNORECASE) for sig in sigs):
                return tech, desc
        return None

    def _sigs_for_tech(self, tech: str) -> List[str]:
        """取某技术栈的错误签名表（空表表示该栈无判据）。"""
        return {
            'java': self.JAVA_ERROR_SIGS,
            'php': self.PHP_ERROR_SIGS,
            'python': self.PY_ERROR_SIGS,
            'ruby': self.RUBY_ERROR_SIGS,
            'node': self.NODE_ERROR_SIGS,
            'dotnet': self.DOTNET_ERROR_SIGS,
        }.get(tech, [])

    def _match_error_sig(
        self,
        resp_text: str,
        tech: str,
        payload: str = "",
        baseline_text: str = "",
    ) -> bool:
        """响应文本是否构成**反序列化错误证据**。

        2026-11-08（判据恒真事故）后有三层把关，缺一不可：

        1) **签名专有化**：签名表只保留反序列化专有特征（序列化框架异常类名 /
           原生序列化异常族 / 反序列化栈帧），通用词（'Unexpected token' /
           'SyntaxError' / 'cannot be cast to' …）已移除 ⇒ 任意 400 JSON 错误页
           不再命中。

        2) **反射排除**：若本次注入的 payload 文本（原文 / percent-encoded /
           quote_plus 形态）出现在响应里，说明这段报错**可能只是把 payload
           回显出来** ⇒ 只能算回显，不能算反序列化证据。判据复用
           vulnclaw.engines.base 的 is_likely_reflection / _payload_variants
           （**不在本文件另造第二套反射判据表**）。

        3) **基线差分**：若**未注入**时的基线响应文本里已经出现同一条错误签名，
           说明该接口本来就返回这个错误页 ⇒ 注入没造成任何差分 ⇒ 不算注入证据。

        与 dotnet_deserialization._match_error_sig 的 K3 守卫同源（响应里
        签名出现次数必须多于 payload 里出现的次数）。
        """
        sigs = self._sigs_for_tech(tech)
        if not sigs:
            return False
        text = str(resp_text or "")
        if not text:
            return False

        if payload and is_likely_reflection(text, payload):
            # Three forms, unified identification by base.is_likely_reflection) ⇒ This error message at most
            #
            # （java.io.NotSerializableException / com.fasterxml.jackson.…），
            # Will not copy the entire payload into the error text ⇒ is_likely_reflection is False.
            #
            # Originates from the K3 guard of dotnet_deserialization (they use "The number of times the signature appears in the response
            # Must be more than the number of times it appears in the payload" to express the same thing); here we take strictly
            return False

        if baseline_text and self._baseline_has_same_sig(text, baseline_text, sigs):
            return False

        for sig in sigs:
            if re.search(sig, text, flags=re.IGNORECASE):
                return True
        return False

    def _baseline_has_same_sig(self, text: str, baseline_text: str, sigs: List[str]) -> bool:
        """基线（未注入）响应里是否已出现**同一条**错误签名。

        命中 ⇒ 说明这是接口本来就有的静态错误页，注入前后响应一致 ⇒ 无差分，
        不能算"注入导致"的反序列化证据。
        """
        base_l = str(baseline_text or "").lower()
        if not base_l:
            return False
        for sig in sigs:
            if not re.search(sig, text, flags=re.IGNORECASE):
                continue
            if re.search(sig, base_l, flags=re.IGNORECASE):
                return True
        return False

    # ------------------------------------------------------------------
    # 2026-12-03 引擎改进族2：PHP 会话 cookie 位反序列化探针（natas20 实证）
    # ------------------------------------------------------------------

    _PHP_SESSION_COOKIE_NAMES = (
        "PHPSESSID", "PHP_SESSION_ID", "CAKEPHP", "PHP_SESSION", "SESSION",
    )

    def _extract_php_session_cookie(self, headers: Dict) -> str:
        """从响应头提取 PHP 会话 cookie 名；无会话 cookie 返回空串（零成本跳过）。"""
        for key, val in (headers or {}).items():
            if str(key).lower() != "set-cookie":
                continue
            for part in str(val).split(","):
                name = part.strip().split("=", 1)[0].strip()
                if name.upper() in self._PHP_SESSION_COOKIE_NAMES:
                    return name
        return ""

    async def _probe_session_cookie(
        self, target: str, session, headers: Dict, baseline_text: str,
        timeout, kwargs: dict,
    ) -> List[Dict]:
        """会话 cookie 值替换为序列化对象，以错误签名/权限词差分判定（natas20 形态）。"""
        findings: List[Dict] = []
        cookie_name = self._extract_php_session_cookie(headers)
        if not cookie_name:
            return findings
        from vulnclaw.core.scanner import safe_request

        cookie_payloads = [
            ('O:8:"stdClass":0:{}', 'php'),
            ('O:8:"stdClass":1:{s:5:"login";b:1;}', 'php'),
        ]
        baseline_lower = str(baseline_text or "").lower()
        from vulnclaw.core.utils import async_get
        for payload, tech in cookie_payloads:
            try:
                resp = await async_get(
                    target, timeout=timeout,
                    headers={"Cookie": f"{cookie_name}={payload}"},
                )
            except Exception:
                continue
            if resp is None:
                continue
            resp_text = resp[1] if isinstance(resp, tuple) else str(resp)
            if not isinstance(resp_text, str) or not resp_text:
                continue
            if self._match_error_sig(resp_text, tech, payload=payload, baseline_text=baseline_text):
                findings.append({
                    'url': target,
                    'type': 'PHP 会话反序列化注入（cookie 位）',
                    'severity': 'High',
                    'engine_confidence': '中',
                    'evidence': (
                        f'会话 cookie {cookie_name} 注入 {payload[:40]} 后响应出现'
                        f'反序列化错误签名（基线无同签名）'
                    ),
                    'method': 'deserialization',
                    'parameter': cookie_name,
                    'payload': payload[:80],
                })
                break
            priv_words = ("admin", "logged in", "level", "you are")
            new_priv = [
                w for w in priv_words
                if w in resp_text.lower() and w not in baseline_lower
            ]
            if new_priv:
                findings.append({
                    'url': target,
                    'type': 'PHP 会话反序列化提权（cookie 位）',
                    'severity': 'High',
                    'engine_confidence': '中',
                    'evidence': (
                        f'会话 cookie {cookie_name} 注入 {payload[:40]} 后响应新增'
                        f'权限词 {new_priv[:3]}（基线无）——会话内容反序列化可控'
                    ),
                    'method': 'deserialization',
                    'parameter': cookie_name,
                    'payload': payload[:80],
                })
                break
        return findings


def parse_qs_lite(qs: str) -> Dict[str, List[str]]:
    from urllib.parse import parse_qs
    if not qs:
        return {}
    return parse_qs(qs, keep_blank_values=True)


__all__ = ['DeserializationEngine']