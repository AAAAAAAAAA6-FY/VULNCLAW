# -*- coding: utf-8 -*-
# BurpExtender.py - Cookie/Token 自动导出插件
import json
import os
import time
import traceback
from threading import Lock
from burp import IBurpExtender, IHttpListener

OUTPUT_FILE = os.path.expanduser("~/burp_cookies.json")
LOCK = Lock()

# ---- 登录态注入（让 Burp 扫描器/爬虫自发请求带上登录 Cookie）----
# 背景：Burp 扫描器自发请求不继承浏览器登录态（桥内 issue 证据请求只带 JDIALOG3 等 1~3 键），
# 导致自动审计全打在 SPA 兜底壳上。本扩展在发出请求前把本文件捕获的最新登录 Cookie 合并进 Cookie 头。
INJECT_ENABLED = True
INJECT_HOSTS = ("pornbox.com", "analvids.com", "ddfcash.com", "ddfcontent.com", "pornworld.com")
INJECT_COOKIE_SOURCE = OUTPUT_FILE  # 注入源＝本扩展捕获的最新 Cookie（含两个域的完整登录集）
TOOL_PROXY = 4  # 代理过路流量（浏览器/平台）绝不改写，避免干扰平台身份轮换

class BurpExtender(IBurpExtender, IHttpListener):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Cookie Exporter")
        callbacks.registerHttpListener(self)
        self._data = {}
        self._save_interval = 2
        self._inj_cache = {}
        self._inj_mtime = 0
        self._inj_count = 0
        print("[+] Cookie Exporter 已加载")
        print("[+] 输出文件: " + OUTPUT_FILE)
        if INJECT_ENABLED:
            print("[+] 会话注入已启用（扫描器/爬虫请求自动携带登录 Cookie）: " + ", ".join(INJECT_HOSTS))
        try:
            if os.path.exists(OUTPUT_FILE):
                with open(OUTPUT_FILE, "r", encoding="utf-8") as f:
                    _old = json.load(f)
                _domains = [k for k in _old if k != "_meta"]
                print("[+] 已继承历史 Cookie 域 " + str(len(_domains)) + " 个")
        except Exception as e:
            print("[!] 读取历史 Cookie 失败（将从头累积）: " + repr(e))

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if not messageIsRequest:
            return
        try:
            request = messageInfo.getRequest()
            if request is None: return
            analyzed = self._helpers.analyzeRequest(request)
            headers = analyzed.getHeaders()
            url = messageInfo.getUrl()
            if url is None: return
            host = url.getHost()
            if not host: return
            cookies = {}
            tokens = {}
            for header in headers:
                h = header.lower()
                if h.startswith("cookie:"):
                    for part in header[7:].strip().split(";"):
                        part = part.strip()
                        if "=" in part:
                            k, v = part.split("=", 1)
                            cookies[k] = v
                elif h.startswith("authorization:"):
                    tokens["Authorization"] = header[14:].strip()
                elif h.startswith("x-api-key:"):
                    tokens["X-API-Key"] = header[10:].strip()
            if cookies or tokens:
                with LOCK:
                    if host not in self._data:
                        self._data[host] = {}
                    self._data[host].update(cookies)
                    self._data[host].update(tokens)
                self._save_data()
            self._inject_session(toolFlag, host, messageInfo)
        except Exception:
            print("[!] Cookie Exporter 处理请求异常（插件仍运行）:")
            traceback.print_exc()

    def _brand_of(self, hl):
        """返回 hl 所属的 scope 品牌（INJECT_HOSTS 之一），不在 scope 则返回 None。"""
        for d in INJECT_HOSTS:
            if hl == d or hl.endswith("." + d):
                return d
        return None

    def _load_inject_cookies(self):
        """按 mtime 缓存读取 ~/burp_cookies.json，按品牌分别合并 scope 域登录 Cookie。"""
        try:
            mt = os.path.getmtime(INJECT_COOKIE_SOURCE)
        except OSError:
            return {}
        if mt != self._inj_mtime:
            by_brand = {}
            with LOCK:
                try:
                    with open(INJECT_COOKIE_SOURCE, "r", encoding="utf-8") as f:
                        data = json.load(f)
                except Exception:
                    return {}
            for host, items in data.items():
                if host == "_meta" or not isinstance(items, dict):
                    continue
                b = self._brand_of(host.lower())
                if b is None:
                    continue
                dst = by_brand.setdefault(b, {})
                for k, v in items.items():
                    # 过滤 Bearer 类带空格的 token 与超长值（它们不是 Cookie 语义）
                    if isinstance(v, basestring) and v and " " not in v and len(v) <= 512:
                        dst[k] = v
            self._inj_cache = by_brand
            self._inj_mtime = mt
        return self._inj_cache

    def _inject_session(self, toolFlag, host, messageInfo):
        """对扫描器/爬虫等非 Proxy 工具发出的、目标在 scope 内的请求，按品牌注入登录 Cookie。"""
        if not INJECT_ENABLED:
            return
        if toolFlag == TOOL_PROXY:
            return
        hl = (host or "").lower()
        brand = self._brand_of(hl)
        if brand is None:
            return
        inj = self._load_inject_cookies().get(brand, {})
        if not inj:
            return
        request = messageInfo.getRequest()
        analyzed = self._helpers.analyzeRequest(request)
        body_offset = analyzed.getBodyOffset()
        # 原字节级「头部手术」：绝不 buildHttpMessage 重建整条消息——
        # 那会丢掉 HTTP/2 的 :authority/Host 语义，导致源站 400 Bad Request
        head = self._helpers.bytesToString(request[:body_offset])
        body = self._helpers.bytesToString(request[body_offset:])
        if head.endswith("\r\n\r\n"):
            head = head[:-4]
        elif head.endswith("\r\n"):
            head = head[:-2]
        existing = {}
        kept = []
        for line in head.split("\r\n"):
            if line.lower().startswith("cookie:"):
                for part in line[7:].strip().split(";"):
                    part = part.strip()
                    if "=" in part:
                        k, v = part.split("=", 1)
                        existing[k.strip()] = v.strip()
                continue  # 丢弃旧 Cookie 行，稍后统一重写
            kept.append(line)
        merged = dict(existing)
        merged.update(inj)
        kept.append("Cookie: " + "; ".join(k + "=" + merged[k] for k in merged))
        messageInfo.setRequest(
            self._helpers.stringToBytes("\r\n".join(kept) + "\r\n\r\n" + body))
        self._inj_count += 1
        if self._inj_count == 1 or self._inj_count % 50 == 0:
            _msg = "[+] 已为 " + hl + " 注入登录 Cookie x" + str(len(inj)) \
                   + "（累计 " + str(self._inj_count) + "）"
            if len(inj) < 8:
                _msg += "  ⚠️键数偏少(需 12+): 先开 Burp 浏览器登录并逛几页/跑一次带登录流量的扫描，" \
                        "让本扩展把完整会话(boxsessid/boxaverified/agree18/pornboxcookie...)积累进文件"
            print(_msg)

    def _save_data(self):
        if not self._data:
            return
        with LOCK:
            existing = {}
            if os.path.exists(OUTPUT_FILE):
                try:
                    with open(OUTPUT_FILE, "r", encoding="utf-8") as f:
                        existing = json.load(f)
                except Exception:
                    print("[!] 读取历史 Cookie 文件失败，将重建该文件:")
                    traceback.print_exc()
            for domain, items in self._data.items():
                if domain not in existing:
                    existing[domain] = {}
                existing[domain].update(items)
            existing["_meta"] = {
                "last_update": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "domains": len([k for k in existing if k != "_meta"]),
            }
            try:
                with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
                    json.dump(existing, f, indent=2, ensure_ascii=False)
                print("[+] Cookie 已写盘: " + time.strftime("%H:%M:%S") + " 域数=" + str(existing["_meta"]["domains"]))
            except Exception:
                print("[!] 写 cookie 文件失败:")
                traceback.print_exc()
