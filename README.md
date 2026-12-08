# Cloudflare 优选IP自动抓取与更新

## 项目简介
本项目每8小时自动抓取 Cloudflare 优选IP，生成 `ip.txt`，并通过 GitHub Actions 自动化更新。

## 主要功能
- 定时抓取优选网站页面的 Cloudflare IP：
- 自动去重，保证IP唯一
- 自动推送最新IP列表到仓库
- 支持只保留指定地区（如中国大陆、香港等）的IP，地区和API可自定义

## 项目结构
- `fetch_cloudflare_ips.py`：主抓取脚本，负责抓取、解析、去重、保存IP
- `ip.txt`：最新抓取的IP列表
- `.github/workflows/update-cloudflare-ip-list.yml`：GitHub Actions自动化配置
- `README.md`：项目说明文档
- `requirements.txt`：Python依赖包列表
- `config.yaml`：业务参数配置文件

## 依赖安装
本地运行需先安装依赖：
```bash
pip install -r requirements.txt
python -m playwright install
```
> 注意：Playwright 浏览器需单独安装，务必执行 `python -m playwright install`
> 
> 本项目异步抓取部分依赖 aiohttp，请确保 requirements.txt 中包含 aiohttp。

## 用法说明
直接运行脚本：
```bash
python fetch_cloudflare_ips.py
```

支持通过 config.yaml 配置数据源、输出、日志等级等，命令行参数可覆盖配置文件。

## 配置文件说明（config.yaml）
> 仅包含业务参数，依赖请见 requirements.txt
示例：
```yaml
sources:
  - https://monitor.gacjie.cn/page/cloudflare/ipv4.html
  - https://ip.164746.xyz
  - https://cf.090227.xyz
  - https://stock.hostmonit.com/CloudFlareYes
pattern: '\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
output: "ip.txt"
timeout: 10
log: "fetch_cloudflare_ips.log"
max_workers: 4
log_level: "INFO"
js_retry: 3              # JS动态抓取最大重试次数
js_retry_interval: 2.0   # JS动态抓取重试间隔（秒）
max_ips_per_url: 10      # 每个URL最多保留多少个IP（0表示不限制）
per_url_limit_mode: "top"  # 超出限制时的筛选模式: random-随机保留, top-保留页面上实际靠前的IP
exclude_ips:           # 排除IP列表，支持单个IP和CIDR格式网段
  - "127.0.0.1"        # 排除单个IP，精确匹配
  - "192.168.1.0/24"   # 排除整个网段，CIDR格式
allowed_regions:        # 只保留这些地区的IP，使用国家/地区代码（如CN、US、JP等），留空或缺省则不过滤
  - "CN"
  - "HK"
ip_geo_api: "http://ip-api.com/json/{ip}"   # IP归属地API模板，{ip}会被替换为实际IP
```

优先级：命令行参数 > 配置文件 > 默认值

## 自动化流程（GitHub Actions）
- 每3小时自动运行脚本，抓取并更新IP列表
- 自动安装 Playwright 及浏览器，支持 JS 动态页面抓取
- 仅当`ip.txt`有变更时自动提交
- 支持手动触发和push触发

## 常见问题与解决办法
- 网络请求失败：请检查目标网站可用性或本地网络
- 依赖缺失：请确保已正确安装 requirements.txt 中所有依赖，并已执行 `python -m playwright install`
- 编码问题：脚本已指定utf-8编码，若仍有问题请反馈

## 其他说明
- 如需扩展更多 JS 动态页面抓取，可参考 fetch_js_ips 函数实现

如有建议或问题欢迎反馈！

## 多库合并（ip_libs.txt / ip_libs_cf.txt / ip_libs_v6.txt）

`.github/workflows/merge-ip-libs.yml` 每小时把多个第三方优选 IP 库抓下来，归一化后提交回本仓库（IPv4 `IP:PORT#CC`，IPv6 `[IPv6]:PORT#CC`）：

- `ip_libs.txt`：全部候选（IPv4 + IPv6），包含非 Cloudflare 的反代/中转 IP；V6 行统一标 `#V6`
- `ip_libs_cf.txt`：只保留 Cloudflare 官方 IPv4 网段内的地址
- `ip_libs_v6.txt`：只保留 Cloudflare 官方 IPv6 网段内的地址，格式 `[v6]:PORT#CC`，保留真实国家码（方括号避免地址里的冒号和端口分隔符混淆）
- `ip_libs_stats.json`：本次运行的来源统计（每个源抓到多少条、多少条在 CF 网段；`total` 是 `ip_libs.txt` 的总行数，`v4_total` 是其中 IPv4 行数，v6 单独记在 `v6_sources` / `v6_total` / `v6_by_region`）
- `asn-prefixes.tsv`：ASN 库（`CIDR <tab> ASN <tab> CC`）。源里带地区的（CleanIP、WeTest、NiREvil、天诚、JieChaoCC）优先用源地区，其余先查这张表定上游；表里没有的再通过 Team Cymru `origin.asn.cymru.com`（IPv4）/ `origin6.asn.cymru.com`（IPv6）补查，学到的 BGP 前缀写回并随任务提交。

数据源见 `merge_ip_libs.py` 里的 `SOURCES`：CM(zip.cm.edu.kg)、LancelotRar、HandsomeMJZ（含镜像）、joname1/BestCFip、DustinWin/BestCF（移动/联通/电信）、svip-s、IPDB、HostMonit、VPS789，BestCF 导航站系列（WeTest、UOUIN、CFYes、vvHan、IRCF、NiREvil、天诚、Mia、ZhiXuan、JieChaoCC）、CleanIP 聚合 API，以及 gslege/CloudflareIP（All/US/JP/SG/DE/NL）、yuanxiawan/cfipv4db、Senflare（onlyno999 现役仓库）、luckyops/cf-pool、YiMing918/ym-cfip。

IPv6 分类见 `V6_SOURCES`：BestCF 导航站的 CFYes / vvHan / NiREvil IPv6 镜像、joname1/BestCFip `ipv6.txt`、IPDB `BestCF/bestcfv6.txt`、CMLiussss `addressesapi.090227.xyz/cmcc-ipv6`。V6 源先按真实国家码补查（ASN 表 / Team Cymru `origin6`），写进单独的 `ip_libs_v6.txt`；合并进 `ip_libs.txt` 的那份把地区统一改写成 `V6`，这样在 CFPick 的国家码筛选里勾一个 V6 就能选中全部 V6 候选。

脚本只依赖 Python 标准库，本地也能直接跑：

```bash
python merge_ip_libs.py --output-dir .
```

## 延迟预筛（prefilter_ip_libs.py）

每次合并写回前，会用一条 CDN 节点（vmess/xhttp）对 `ip_libs_cf.txt` 里的候选做**只测延迟、不下载**的预筛：

- 节点链接放在仓库 Secret `RK_NODE_LINK`（`vmess://...`），不写进仓库；
- 只筛 `:443` 条目；**非 443 端口原样保留**；
- 把候选 IP 作为 xray 出站的 `address`，SNI/path/mode 保持节点配置，经本地 SOCKS 请求 `generate_204`；
- 明确失败的 `:443` 条目从 `ip_libs_cf.txt` 和 `ip_libs.txt` 删除；超时/未测到的条目保留；
- 通过率低于 10% 视为预筛自身异常（runner 网络问题），整轮不删任何条目；
- 结果写入 `ip_libs_stats.json` 的 `prefilter` 字段。

> 注意：预筛跑在 GitHub hosted runner（境外），延迟只代表 runner→Cloudflare 边缘，主要用于剔除不可用 IP，不能当作国内线路排名。

本地运行示例：

```bash
./bin/xray version   # 或下载对应平台的 Xray-core
python prefilter_ip_libs.py --output-dir . --xray ./bin/xray --workers 12 --probes 2
```
