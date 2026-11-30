# -*- coding: utf-8 -*-
"""子域接管（Subdomain Takeover）检测引擎。

原理：子域的 CNAME 指向**已释放的第三方服务**（GitHub Pages / Heroku / S3 / Azure …）。
攻击者在该服务上注册同名资源，即可"接管"这个子域 —— 用于钓鱼、窃取该域 cookie、
绕过 CSP / SameSite、甚至劫持邮件流。属 bug bounty 高频且纯被动可判的一类。

检测三件事（**缺一不可，否则全是误报**）：
  1. **泛解析识别**：随机子域也能解析 → 说明该域开了 wildcard DNS。此时任何子域
     都会返回同一张页面，直接按指纹判定会把整片域全报成接管（最典型的误报来源）；
  2. **服务指纹**：响应命中第三方服务的"资源不存在 / 未绑定"特征文案
     （每个服务的文案不同，逐条维护，见 TAKEOVER_FINGERPRINTS）；
  3. **差分排除**：若开泛解析，且目标响应与**随机子域响应**一致 → 判为泛解析产物，不报。

能力边界：
  - can_detect: 目标（或父域泛解析）响应中出现第三方服务的"未绑定"特征文案；
  - cannot_detect: 无响应差异且无指纹的静默接管（需 DNS CNAME 链分析 + 服务侧 API 查询）；
    CNAME 指向的服务需登录才能确认归属的场景。
  - 前置条件: 能拿到 HTTP 响应（DNS 解析成功）。
"""
import random
import re
import socket
import string
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine


class SubdomainTakeoverEngine(BaseEngine):
    """子域接管检测引擎（scan 型）。

    每个指纹 = (服务名, 响应特征正则, 处置建议)。正则**必须足够具体**：
    只写 "Not Found" 之类会把普通 404 页全部误报。
    """

    name = "subdomain_takeover"
    description = (
        "子域接管检测（第三方服务未绑定指纹 + 泛解析差分排除）"
    )

    # 模式C（只追加不替代）：http/takeovers/ 73 条模板与引擎指纹同事实面
    # （第三方服务「未绑定」文案 + Host 非泛解析）。72 服务 high 走 CVE 线、
    # godaddy(medium)/uptimerobot(low) 由 TLS/低档线放行。但模板无随机子域差分
    # => 泛解析排除仍由引擎兜底——模板命中只做背书（judged_by 透传）。
    #: 精确列全部 73 个 id（2026-11-22 实测目录数）；子串会撞别的事实 ⇒ 只能全列。
    NUCLEI_TEMPLATE_IDS = (
        "aftership-takeover", "agilecrm-takeover", "aha-takeover",
        "airee-takeover", "anima-takeover", "announcekit-takeover",
        "aws-bucket-takeover", "bigcartel-takeover", "bitbucket-takeover",
        "campaignmonitor-takeover", "canny-takeover", "cargo-takeover",
        "cargocollective-takeover", "clever-takeover", "flexbe-takeover",
        "framer-takeover", "frontify-takeover", "gemfury-takeover",
        "getresponse-takeover", "ghost-takeover", "gitbook-takeover",
        "github-takeover", "godaddy-parked-domain", "gohire-takeover",
        "greatpages-takeover", "hatenablog-takeover", "helpdocs-takeover",
        "helpjuice-takeover", "helprace-takeover", "helpscout-takeover",
        "hubspot-takeover", "intercom-takeover", "jazzhr-takeover",
        "jetbrains-takeover", "kinsta-takeover", "launchrock-takeover",
        "leadpages-takeover", "mashery-takeover", "meteor-takeover",
        "ngrok-takeover", "pagewiz-takeover", "pantheon-takeover",
        "pingdom-takeover", "proposify-takeover", "readme-takeover",
        "readthedocs-takeover", "redirect-pizza-takeover", "short-io-takeover",
        "simplebooklet-takeover", "smartjob-takeover", "smugmug-takeover",
        "softr-takeover", "sprintful-takeover", "squadcast-takeover",
        "strikingly-takeover", "surge-takeover", "surveygizmo-takeover",
        "surveysparrow-takeover", "tave-takeover", "teamwork-takeover",
        "tilda-takeover", "uberflip-takeover", "uptime-takeover",
        "uptimerobot-takeover", "uservoice-takeover", "vend-takeover",
        "wasabi-bucket-takeover", "wishpond-takeover", "wix-takeover",
        "wordpress-takeover", "worksites-takeover", "wufoo-takeover",
        "zendesk-takeover",
    )
    NUCLEI_REQUIRED_SLICES = ("http/takeovers",)


    # 每个指纹 = (服务名, 响应特征正则, 处置建议)。
    # 覆盖范围（2026-11-22 核对）：nuclei http/takeovers/ 73 个模板服务的**全部**服务
    # 都在下表里有独占判据文案（不接受 Not Found 之类通用词）；引擎=主判，模板=背书。
    TAKEOVER_FINGERPRINTS: List[Tuple[str, str, str]] = [
        ("GitHub Pages", r"There isn'?t a GitHub Pages site here",
         "在 GitHub Pages 重新绑定该子域，或移除指向它的 CNAME"),
        ("Heroku", r"No such app",
         "在 Heroku 重新创建同名 app，或移除 CNAME"),
        ("AWS S3", r"NoSuchBucket|The specified bucket does not exist",
         "重新创建同名 bucket，或移除 CNAME；注意：阿里云 OSS / 金山 KS3 / 华为 OBS / Wasabi 使用同款报错文案，已按 host 与响应头排除（见 TAKEOVER_EXCLUSION_RULES），避免误报"),
        ("Azure", r"404 Web Site not found",
         "在 Azure 重新绑定该自定义域"),
        ("Shopify", r"Sorry, this shop is currently unavailable",
         "在 Shopify 重新绑定域名，或移除 CNAME"),
        ("Fastly", r"Fastly error: unknown domain",
         "在 Fastly 重新配置该域名"),
        ("Netlify", r"Not Found - Request ID",
         "在 Netlify 重新绑定该站点，或移除 CNAME"),
        ("Vercel", r"The deployment could not be found",
         "在 Vercel 重新绑定该域名"),
        ("Surge.sh", r"project not found",
         "在 Surge 重新创建同名项目"),
        ("Bitbucket", r"Repository not found",
         "重新创建同名仓库，或移除 CNAME"),
        ("UserVoice", r"This UserVoice subdomain is currently available",
         "立即在该子域注册 UserVoice 或删除 CNAME"),
        ("Tumblr", r"Whatever you were looking for doesn'?t currently exist",
         "移除指向 Tumblr 的 CNAME"),
        ("Zendesk", r"(this help centre no longer exists|Help Cent(?:er|re) Closed)",
         "移除指向 Zendesk 的 CNAME"),
        ("Pantheon", r"The gods are wise, but do not know of the site which you seek",
         "在 Pantheon 重新绑定该站点"),
        ("Ghost", r"(The thing you were looking for is no longer here|error\.ghost\.org|offline\.ghost\.org)",
         "在 Ghost 重新绑定该站点"),
        ("Cargo", r"If you'?re moving your domain away from Cargo",
         "在 Cargo 重新绑定域名"),
        ("HubSpot", r"Domain not found.*does not exist in our system",
         "在 HubSpot 重新绑定该子域，或删除指向它的 CNAME"),
        ("Intercom", r"reserved for artistic dogs",
         "在 Intercom 重新绑定该子域，或删除 CNAME"),
        ("Framer", r"Site Not Found \| Framer",
         "在 Framer 重新绑定该子域"),
        ("GitBook", r"(?s)^(?=.*Domain not found)(?=.*here's the error)",
         "在 GitBook 重新绑定该子域"),
        ("Gemfury", r"Location: https://gemfury\.com/404",
         "在 Gemfury 删除指向 404 页的 CNAME"),
        ("HelpScout", r"No settings were found for this company",
         "在 HelpScout 重新绑定该自定义域"),
        ("YouTrack", r"is not a registered InCloud YouTrack",
         "在 JetBrains YouTrack 重新绑定该子域"),
        ("Kinsta", r"No Site For Domain",
         "在 Kinsta 重新绑定该自定义域"),
        ("Canny", r"There is no such company",
         "在 Canny 重新绑定该自定义域"),
        ("CampaignMonitor", r"css\.createsend1\.com",
         "在 Campaign Monitor 重新绑定该子域"),
        # ---- 2026-11-22 takeover-fp-rest：补齐模板库其余 54 个服务 ----
        ("Aftership", r"Oops\.</h2><p class=\"text-muted text-tight\">The page you'?re looking for doesn'?t exist",
         "在 Aftership 重新绑定该子域，或移除指向它的 CNAME"),
        ("AgileCRM", r"Sorry, this page is no longer available",
         "在 AgileCRM 重新绑定该子域，或移除 CNAME"),
        ("Aha", r"There is no portal here[\s\S]{0,60}?sending you back to Aha!",
         "在 Aha 重新绑定该子域，或移除 CNAME"),
        ("Airee", r"Ошибка 402\. Сервис Айри\.рф не оплачен",
         "在 Айри.рф 重新绑定该子域，或移除 CNAME"),
        ("Anima", r"If this is your website and you'?ve just created it, try refreshing in a minute",
         "在 Anima 重新绑定该子域，或移除 CNAME"),
        ("AnnounceKit", r"Error 404 - AnnounceKit",
         "在 AnnounceKit 重新绑定该子域，或移除 CNAME"),
        ("BigCartel", r"<h1>Oops! We couldn(?:&#8217;|')t find that page\.</h1>",
         "在 BigCartel 重新创建同名店铺，或移除 CNAME；host 命中 bigcartel.com 的已绑定店铺已排除（见规则表）"),
        ("Cargo Collective", r"<div class=\"notfound\">[\s\S]{0,800}?404 Not Found<br>",
         "在 Cargo Collective 重新绑定该子域，或移除 CNAME"),
        ("Clever Cloud", r"(?s)^(?=.*The application you'?re trying to access doesn'?t seem to exist)(?=.*clever-cloud\.com)",
         "在 Clever Cloud 重新绑定该应用域名，或移除 CNAME"),
        ("Flexbe", r"(?s)^(?=.*Domain not configured)(?=.*flexbe\.com)",
         "在 Flexbe 重新绑定该域名，或移除 CNAME"),
        ("Frontify", r"(?s)^(?=.*404 - Page Not Found)(?=.*Oops… looks like you got lost)",
         "在 Frontify 重新绑定该站点，或移除 CNAME"),
        ("GetResponse", r"With GetResponse Landing Pages, lead generation has never been easier",
         "在 GetResponse 重新绑定该落地页域名，或移除 CNAME"),
        ("GoDaddy Parking", r"(?s)^(?=.*parking-lander)(?=.*window\.LANDER_SYSTEM)",
         "在 GoDaddy 取消该域名的停放（parked）解析，或移除指向 GoDaddy 停放服务的 CNAME；host 命中 godaddy.com / afternic.com / wsimg.com 的已绑定域名已排除"),
        ("GoHire", r"You may have followed an invalid link or the job you are looking for has been archived",
         "在 GoHire 重新绑定该子域，或移除 CNAME"),
        ("GreatPages", r"Página não encontrada \(Erro 404\)",
         "在 GreatPages 重新绑定该站点，或移除 CNAME"),
        ("Hatena Blog", r"404 Blog is not found",
         "在 Hatena Blog 重新绑定该子域，或移除 CNAME"),
        ("Help Docs", r"You'?ve tried to access an account/page that does not exist",
         "在 Help Docs 重新绑定该子域，或移除 CNAME"),
        ("HelpJuice", r"We could not find what you'?re looking for\.",
         "在 HelpJuice 重新绑定该子域，或移除 CNAME"),
        ("Helprace", r"(Alias not configured!|Admin of this Helprace account needs to set up domain alias)",
         "在 Helprace 重新配置域名别名（domain alias），或移除 CNAME"),
        ("JazzHR", r"This account no longer active",
         "在 JazzHR 重新绑定该子域，或移除 CNAME"),
        ("LaunchRock", r"It looks like you may have taken a wrong turn somewhere\. Don'?t worry\.\.\.it happens to all of us",
         "在 LaunchRock 重新绑定该站点，或移除 CNAME"),
        ("Leadpages", r"<h2 class=\"lp-headline[^\">]*\">This page couldn'?t be found",
         "在 Leadpages 重新绑定该落地页域名，或移除 CNAME"),
        ("Mashery", r"Unrecognized domain <strong>",
         "在 Mashery 重新注册或绑定该子域，或移除 CNAME"),
        ("Meteor", r"404 Not Found: No applications registered for host",
         "在 Meteor 重新绑定该应用域名，或移除 CNAME"),
        ("ngrok", r"(ngrok\.io not found|Tunnel \*\.ngrok\.io not found)",
         "在 ngrok 重新创建同名隧道或保留该域名，或移除 CNAME"),
        ("PageWiz", r"(?s)^(?=.*404 - Page Not Found)(?=.*Start Your New Landing Page Now!)(?=.*pagewiz)",
         "在 PageWiz 重新绑定该落地页，或移除 CNAME"),
        ("Pingdom", r"Public Report Not Activated",
         "在 Pingdom 激活或重新绑定该公开报告子域，或移除 CNAME"),
        ("Proposify", r"If you need immediate assistance, please contact <a href=\"mailto:support@proposify\.biz",
         "在 Proposify 重新绑定该子域，或移除 CNAME"),
        ("Readme", r"Project doesnt exist\.\.\. yet!",
         "在 Readme 重新创建同名项目，或移除 CNAME"),
        ("Read the Docs", r"unknown to Read the Docs",
         "在 Read the Docs 重新绑定该子域，或移除 CNAME"),
        ("Redirect.pizza", r"(?s)^(?=.*Unable to redirect)(?=.*redirect\.pizza)",
         "在 Redirect.pizza 重新配置该重定向域名，或移除 CNAME"),
        ("Short.io", r"This domain is not configured on Short\.io",
         "在 Short.io 重新绑定该短链域名，或移除 CNAME"),
        ("Simplebooklet", r"We can'?t find this <a href=\"https://simplebooklet\.com",
         "在 Simplebooklet 重新绑定该子域，或移除 CNAME"),
        ("SmartJob", r"Job Board Is Unavailable",
         "在 SmartJob 续费并重新绑定该招聘站域名，或移除 CNAME"),
        ("SmugMug", r"\{\"text\":\"Page Not Found\"",
         "在 SmugMug 重新绑定该相册或站点，或移除 CNAME"),
        ("Softr", r"The application you were looking for was built on Softr",
         "在 Softr 重新绑定该应用域名，或移除 CNAME"),
        ("Sprintful", r"(?s)^(?=.*The user account associated with this calendar has been deactivated)(?=.*Sprintful)",
         "在 Sprintful 重新绑定该日历域名，或移除 CNAME"),
        ("Squadcast", r"(?s)^(?=.*There doesn’t seem to be an active status page associated with this URL)(?=.*Please check the URL and try again)",
         "在 Squadcast 重新绑定该状态页子域，或移除 CNAME"),
        ("Strikingly", r"(?s)^(?=.*But if you'?re looking to build your own website)(?=.*you'?ve come to the right place\.)",
         "在 Strikingly 重新绑定该站点，或移除 CNAME"),
        ("SurveyGizmo", r"data-html-name",
         "在 SurveyGizmo 重新绑定该子域，或移除 CNAME"),
        ("SurveySparrow", r"(?s)^(?=.*Account not found\.)(?=.*ouch!)(?=.*SurveySparrow)",
         "在 SurveySparrow 重新绑定该账号域名，或移除 CNAME"),
        ("Tave", r"<h1>Error 404: Page Not Found</h1>",
         "在 Tave 重新绑定该子域，或移除 CNAME"),
        ("Teamwork", r"Oops - We didn'?t find your site\.",
         "在 Teamwork 重新绑定该站点，或移除 CNAME"),
        ("Tilda", r"Please go to the site settings and put the domain name in the Domain tab\.",
         "在 Tilda 重新绑定该域名，或移除 CNAME；body 命中 Please renew your subscription（订阅续费提示页）已排除"),
        ("Uberflip", r"Non-hub domain, The URL you'?ve accessed does not provide a hub\.",
         "在 Uberflip 重新绑定该子域，或移除 CNAME"),
        ("Uptime (Better Stack)", r"You are being <a href=\"https://uptime\.betterstack\.com\">redirected</a>\.",
         "在 Better Stack Uptime 重新绑定该监控子域，或移除 CNAME"),
        ("UptimeRobot", r"^\s*page not found\s*$",
         "在 UptimeRobot 重新绑定该监控子域，或移除 CNAME"),
        ("Vend", r"Looks like you'?ve traveled too far into cyberspace\.",
         "在 Vend 重新绑定该子域，或移除 CNAME"),
        ("Wasabi", r"(?s)^(?=.*The specified bucket does not exist)(?=.*BucketName)",
         "在 Wasabi 重新创建同名 bucket，或移除 CNAME；响应头含 wasabis3 才命中，同款文案的其他厂商（阿里云 OSS / 金山 KS3 / 华为 OBS）已按 host 排除"),
        ("Wishpond", r"(Oops! There isn’t a Wishpond Campaign published to this page\.|https://www\.wishpond\.com/404\?campaign=true)",
         "在 Wishpond 重新绑定该营销活动域名，或移除 CNAME"),
        ("Wix", r"ConnectYourDomain Error \| Wix\.com",
         "在 Wix 重新绑定该自定义域，或移除 CNAME；host 命中 wix.com / wixdns.net 的已绑定域名已排除"),
        ("WordPress", r"(?s)^(?=.*Do you want to register)(?=.*\.wordpress\.com</em> doesn&#8217;t&nbsp;exist)",
         "在 WordPress.com 重新注册或绑定该子域，或移除 CNAME；body 命中 cannot be registered（域名已被注册）已排除"),
        ("Worksites", r"(?s)^(?=.*Company Not Found)(?=.*worksites\.net)",
         "在 Worksites 重新绑定该子域，或移除 CNAME"),
        ("Wufoo", r"(?s)^(?=.*Profile not found)(?=.*Hmmm\.\.\.\.something is not right\.)",
         "在 Wufoo 重新注册该用户页，或移除 CNAME"),
    ]

    #: 引擎侧等价实现的模板排除/限定规则（nuclei negative matcher → 引擎可执行条件）。
    #: 键 = 指纹表里的服务名；取值：
    #:   exclude_hosts   —— host 命中任一关键字即排除（模板 !contains(host, ...)）
    #:   require_headers —— 响应头必须同时含同组全部关键字（模板 contains(header, ...)）
    #:   exclude_headers —— 响应头含同组全部关键字即排除（模板 negative dsl）
    #:   exclude_bodies  —— body 命中任一关键字即排除（模板 negative word）
    #:   exclude_host_regexes —— host 命中任一正则即排除（模板 host regex negative）
    #:   require_status  —— HTTP 状态码必须落在给定集合（模板 status matcher）
    #:   match_parts     —— 指纹正则匹配的部位，默认 ("body",)；部分模板判据在响应头
    #:                     （gemfury 的 Location 头、ghost 的 error.ghost.org 头），
    #:                     这两条用 ("body", "header")
    #: 关键点：阿里云 OSS / 金山 KS3 / 华为 OBS / Wasabi 与 AWS S3 共用
    #: "The specified bucket does not exist" 报错文案，必须靠 host / 响应头排除，
    #: 否则会把国内云厂商的对象存储误报成 AWS S3 接管。
    TAKEOVER_EXCLUSION_RULES: Dict[str, Dict[str, Tuple]] = {
        "AWS S3": {
            # oss-*.aliyuncs.com（阿里云 OSS）/ *.ksyun.com（金山 KS3）/
            # obs.*.huaweicloud.com（华为 OBS）/ *.wasabis3.com（Wasabi）
            # amazonaws.com：模板同样排除（扫厂商自有域不算接管）
            "exclude_hosts": (
                "aliyuncs.com", "ksyun.com", "huaweicloud.com",
                "wasabis3.com", "amazonaws.com",
            ),
            # 模板的 host 正则排除：<name>-<12位数字>-<x>-an.s3.<region>.amazonaws.com
            "exclude_host_regexes": (
                r"^[a-z0-9][a-z0-9-]+-[0-9]{12}-[a-z0-9-]+-an\.s3\.[a-z0-9-]+\.amazonaws\.com",
            ),
            # 模板 negative dsl：x-guploader-uploadid 与 aliyunoss 同时出现即非 AWS
            "exclude_headers": (("x-guploader-uploadid", "aliyunoss"), ("wasabis3",)),
        },
        "Wasabi": {
            "require_headers": (("wasabis3",),),
        },
        "BigCartel": {
            "exclude_hosts": ("bigcartel.com",),
        },
        "GitHub Pages": {
            "exclude_hosts": ("githubapp.com", "github.com", "github.io"),
        },
        "Pantheon": {
            "exclude_hosts": ("apigee.io",),
        },
        "GoDaddy Parking": {
            "exclude_hosts": ("godaddy.com", "afternic.com", "wsimg.com"),
        },
        "Wix": {
            "exclude_hosts": ("wix.com", "wixdns.net"),
        },
        "UptimeRobot": {
            # 模板要求 body 为纯 "page not found" + 响应头 Server: Caddy + HTTP 404；
            # 缺任一条件不判（否则普通 404 页会误报）。
            "require_headers": (("server: caddy",),),
            "require_status": (404,),
        },
        "Gemfury": {
            # 模板判据在响应头：Location: https://gemfury.com/404
            "match_parts": ("body", "header"),
        },
        "Ghost": {
            # 模板判据在响应头：error.ghost.org / offline.ghost.org
            "match_parts": ("body", "header"),
        },
        "Tilda": {
            "exclude_bodies": ("Please renew your subscription",),
        },
        "WordPress": {
            "exclude_bodies": ("cannot be registered",),
        },
    }

    MAX_BODY = 200_000
    _TLS_HINT_TIMEOUT = 5

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None


    @staticmethod
    def _host_of(url_or_host: str) -> str:
        s = str(url_or_host or "").strip()
        if "://" in s:
            return (urlparse(s).netloc or "").split(":")[0].lower()
        return s.split("/")[0].split(":")[0].lower()

    @staticmethod
    def _resolve_ok(host: str) -> bool:
        """DNS 是否可解析（失败=不存在，属正常，不抛）。"""
        try:
            socket.getaddrinfo(host, None)
            return True
        except Exception:  # noqa: BLE001 - gaierror/timeout treated as unparseable
            return False

    @staticmethod
    def _random_label(n: int = 12) -> str:
        return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

    @staticmethod
    def _parent_domain(host: str) -> str:
        """取父域（用于泛解析探测）：a.b.example.com -> example.com。"""
        parts = [p for p in host.split(".") if p]
        return ".".join(parts[-2:]) if len(parts) >= 2 else host

    @staticmethod
    def _match_fingerprint(
        body: str,
        host: str = "",
        headers: Optional[Dict] = None,
        status: int = 0,
    ) -> Optional[Tuple[str, str, str]]:
        """按指纹表匹配响应正文，并套用服务级排除/限定规则。

        规则等价于 nuclei 模板里的 negative matcher（host / header / body 排除）：
        引擎只能直接匹配 body，host 与响应头来自请求上下文，因此把模板的排除项
        显式落到引擎侧，避免把阿里云 OSS / 金山 KS3 / 华为 OBS / Wasabi 的同款
        报错文案误记成 AWS S3 接管。
        """
        host_l = (host or "").lower()
        body_l = (body or "").lower()
        header_blob = "\n".join(
            "%s: %s" % (str(k).lower(), str(v).lower())
            for k, v in (headers or {}).items()
        )
        for svc, pattern, advice in SubdomainTakeoverEngine.TAKEOVER_FINGERPRINTS:
            rule = SubdomainTakeoverEngine.TAKEOVER_EXCLUSION_RULES.get(svc) or {}
            parts = rule.get("match_parts") or ("body",)
            haystack = "\n".join(
                body if p == "body" else header_blob for p in parts
            )
            if not re.search(pattern, haystack, re.IGNORECASE):
                continue
            ex_hosts = rule.get("exclude_hosts") or ()
            if host_l and any(str(h).lower() in host_l for h in ex_hosts):
                continue
            ex_host_re = rule.get("exclude_host_regexes") or ()
            if host_l and any(re.search(str(p), host_l) for p in ex_host_re):
                continue
            req_status = rule.get("require_status") or ()
            if req_status and status not in req_status:
                continue
            req_headers = rule.get("require_headers") or ()
            if req_headers and not all(
                all(str(g).lower() in header_blob for g in group) for group in req_headers
            ):
                continue
            ex_headers = rule.get("exclude_headers") or ()
            if ex_headers and any(
                all(str(g).lower() in header_blob for g in group) for group in ex_headers
            ):
                continue
            ex_bodies = rule.get("exclude_bodies") or ()
            if ex_bodies and any(str(b).lower() in body_l for b in ex_bodies):
                continue
            return (svc, pattern, advice)
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        findings: List[Dict] = []
        try:
            host = self._host_of(target)
            if not host or host.replace(".", "").isdigit():
                return findings
            url = target if "://" in str(target) else f"http://{host}"

            resp = await async_get(url, session=session, timeout=settings.timeout,
                                   no_retry=True)
            status, body = self._parse(resp)
            if not body:
                return findings
            body = body[: self.MAX_BODY]

            hit = self._match_fingerprint(body, host, self._headers_of(resp), status)
            if not hit:
                return findings
            svc, _pat, advice = hit

            wildcard_note = ""
            parent = self._parent_domain(host)
            probe_host = f"{self._random_label()}.{parent}"
            if self._resolve_ok(probe_host):
                probe_url = f"{urlparse(url).scheme or 'http'}://{probe_host}"
                probe_resp = await async_get(probe_url, session=session,
                                             timeout=self._TLS_HINT_TIMEOUT, no_retry=True)
                _p_status, p_body = self._parse(probe_resp)
                p_body = (p_body or "")[: self.MAX_BODY]
                if p_body and self._similar(p_body, body):
                    wildcard_note = (f"；父域 {parent} 存在泛解析（随机子域 {probe_host} "
                                     f"响应与目标一致）—— 本条已按泛解析产物排除")
                    logger.info(f"   ℹ️ [{self.name}] 泛解析命中，按产物排除: {host}")
                    return findings
                wildcard_note = f"；父域 {parent} 存在泛解析，但随机子域响应与目标不同（指纹可信）"

            findings.append({
                "url": url,
                "type": f"子域接管-{svc}未绑定",
                "severity": "High",
                "engine_confidence": "高",
                "confidence": "high",
                "evidence": (
                    f"子域接管-{svc}未绑定 — 主机 {host} 响应命中 {svc} 的"
                    f"「资源未绑定」特征文案（正则 {_pat[:60]}），"
                    f"该子域可被第三方服务侧注册同名资源后接管{wildcard_note}"
                ),
                "recommendation": advice,
                "host": host,
                "service": svc,
            })
        except Exception as e:  # noqa: BLE001 - single target exception does not affect full scan
            logger.debug(f"[{self.name}] 子域接管检测异常: {e}")
        return self._apply_tool_backing_takeover(findings, url)

    def _apply_tool_backing_takeover(self, findings: List[Dict], url: str) -> List[Dict]:
        """模式C 背书：工具同 host 命中（takeovers 目录任一模板）⇒ judged_by 透传。

        与 IDOR/SSRF 同形：不改档位、不新增条目；模板命中是"同事实的第二个证据源"，
        没命中不能否定引擎结论（模板 payload/指纹子集 ≠ 引擎全量指纹表）。
        """
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                url,
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix="Nuclei", source="nuclei",
            )
        except Exception as _tb:  # noqa: BLE001 - 背书失败不得影响引擎结论
            self.log_debug(f"takeover 工具背书查询失败（忽略）: {_tb}")
            return findings
        if not _hits:
            return findings
        _hit = _hits[0]
        for row in findings:
            row.setdefault("judged_by", str(_hit.get("judged_by") or "tool:nuclei"))
            row.setdefault("tool_severity", str(_hit.get("severity") or ""))
        return findings


    @staticmethod
    def _parse(resp) -> Tuple[int, str]:
        if isinstance(resp, tuple) and len(resp) >= 2:
            return int(resp[0] or 0), str(resp[1] or "")
        return 0, ""

    @staticmethod
    def _headers_of(resp) -> Dict:
        """取响应头（async_get 返回 (status, body, headers)）；缺失时返回空 dict。"""
        if isinstance(resp, tuple) and len(resp) >= 3 and isinstance(resp[2], dict):
            return {str(k): str(v) for k, v in resp[2].items()}
        return {}

    @staticmethod
    def _similar(a: str, b: str) -> bool:
        """粗粒度相似判定（避免引第三方依赖）：长度接近 + 公共前缀比例高。"""
        if not a or not b:
            return False
        la, lb = len(a), len(b)
        if la == 0 or lb == 0:
            return False
        if abs(la - lb) / max(la, lb) > 0.2:
            return False
        head = min(la, lb, 200)
        same = sum(1 for i in range(head) if a[i] == b[i])
        return (same / head) > 0.9
