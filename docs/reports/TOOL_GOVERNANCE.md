TOOL_DIRECTORY tools=30 verify_on_use=True
| danger | count |
|---|---|
| safe | 21 |
| guarded | 9 |
| capability | count |
|---|---|
| `endpoint_discovery` | 8 |
| `sast` | 3 |
| `port_scan` | 3 |
| `subdomain_enum` | 2 |
| `dir_brute` | 2 |
| `web_probe` | 2 |
| `fingerprint` | 2 |
| `template_scan` | 1 |
| `liveness` | 1 |
| `oob` | 1 |
| `cross_check` | 1 |
| `secret_scan` | 1 |
| `sqli_deep` | 1 |
| `param_discovery` | 1 |
| `xss_deep` | 1 |
UNPINNED_VERSION=16 HEALTH_MAX_FAIL=3 HEALTH_TTL=600s
GOVERNANCE={"managed": 30, "unpinned": 16, "pin_rate": 0.467, "verify_on_use": true, "score": 82}
评分说明：受管率100% + 版本钉定率47% + 校验开关1 -> 82/100
| tool | probe | 首行输出 |
|---|---|---|
| `EHole` | MISSING |  |
| `amass` | EXECUTABLE | .+++:.            :                             .+++. |
| `anew` | EXECUTABLE | Usage of C:\Users\39624\Desktop\pentest_platform\thirdparty\anew.exe: |
| `arjun` | EXECUTABLE | usage: python.exe C:\Users\39624\Desktop\pentest_platform\venv\Scripts\arjun.exe |
| `cdncheck` | EXECUTABLE | cdncheck is a tool for identifying the technology associated with dns / ip network address |
| `codeql` | MISSING |  |
| `commix` | MISSING |  |
| `curl` | EXECUTABLE | Usage: curl [options...] <url> |
| `dalfox` | EXECUTABLE | Dalfox is a fast and powerful parameter analysis and XSS scanning tool. |
| `fff` | MISSING |  |
| `ffuf` | EXECUTABLE | Fuzz Faster U Fool - v2.2.1 |
| `gau` | EXECUTABLE | Usage of C:\Users\39624\go\bin\gau.EXE: |
| `gitleaks` | EXECUTABLE | Gitleaks scans code, past or present, for secrets |
| `gospider` | MISSING |  |
| `httpx` | EXECUTABLE | httpx is a fast and multi-purpose HTTP toolkit that allows running multiple probes using t |
| `interactsh-client` | MISSING |  |
| `katana` | EXECUTABLE | Katana is a fast crawler focused on execution in automation pipelines offering both headle |
| `naabu` | EXECUTABLE | Naabu is a port scanning tool written in Go that allows you to enumerate open ports for ho |
| `nikto` | EXECUTABLE | Options: |
| `nmap` | EXECUTABLE | Nmap 7.99 ( https://nmap.org ) |
| `nuclei` | EXECUTABLE | Nuclei is a fast, template based vulnerability scanner focusing |
| `rad` | EXECUTABLE | ██████╗  █████╗ ██████╗  |
| `rustscan` | EXECUTABLE | rustscan 2.4.1 |
| `semgrep` | EXECUTABLE | [4mUsage[24m: [36msemgrep [OPTIONS] COMMAND [ARGS]...[39m |
| `sqlmap` | UNEXECUTABLE | C:\Users\39624\.workbuddy\binaries\python\versions\3.14.3\python.exe: No module named sqlm |
| `subfinder` | EXECUTABLE | Subfinder is a subdomain discovery tool that discovers subdomains for websites by using pa |
| `trivy` | EXECUTABLE | Scanner for vulnerabilities in container images, file systems, and Git repositories, as we |
| `unfurl` | EXECUTABLE | Format URLs provided on stdin |
| `waybackrobots` | MISSING |  |
| `waybackurls` | MISSING |  |
PROBE_UNEXECUTABLE=1 ['sqlmap']
