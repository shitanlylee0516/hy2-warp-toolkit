# HY2 + WARP Toolkit

更新：2026-12-16。全新 Ubuntu VPS 的参考安装器：**HY2 / UDP 443 + VLESS WebSocket TLS / TCP 443**，共用选择性 WARP 分流，另附私有备份与同机恢复工具。

公开仓库：[shitanlylee0516/hy2-warp-toolkit](https://github.com/shitanlylee0516/hy2-warp-toolkit)。MIT 许可证。只发布通用源码、测试和文档，不包含节点凭证或真实服务器备份。

## 支持范围

- Ubuntu **22.04 / 24.04**、**x86_64**、systemd、root、公网 IPv4，已安装 Python 3。
- 能连接 Ubuntu 软件源、GitHub、Cloudflare 和 Let's Encrypt。
- 全新、没有网站或代理占用相关目录及端口的 VPS；拒绝覆盖未受管理的现有服务。
- 服务商安全组自行放行 SSH、TCP 80/443、UDP 443；脚本只能设置本机 UFW。
- 不支持 ARM、其他发行版、容器、IPv6-only 或重装系统后的整机恢复。

核心固定为 **sing-box 1.14.4 / linux-amd64**，校验官方发布包 SHA-256。脚本不自动重启服务器。

## 安装

先下载、阅读脚本和条款，再执行。以下命令只适用于全新 VPS：

~~~bash
git clone https://github.com/shitanlylee0516/hy2-warp-toolkit.git
cd hy2-warp-toolkit
sha256sum -c SHA256SUMS
sudo bash install-hy2.sh
~~~

也可下载仓库 ZIP，解压后执行同样的校验和安装命令。两个 shell 脚本分别为独立入口，不会在线执行其他项目脚本。

交互时二选一：有自己的域名，或使用自己的公网 IPv4 申请可信 IP 证书。**两种方式使用相同的双节点及分流设置**，最后显示两条分享链接和一条 HTTPS 订阅链接，可导入 v2rayN。

非交互，有域名：

~~~bash
sudo bash install-hy2.sh --domain node.example.com --email you@example.com --accept-terms
~~~

无域名，将 YOUR_PUBLIC_IPV4 换成本机拥有的公网 IPv4：

~~~bash
sudo bash install-hy2.sh --ip YOUR_PUBLIC_IPV4 --email you@example.com --accept-terms
~~~

可增加 --port 32443 自定义 HY2 UDP 端口；TCP 备用入口仍为 443。排除本地 WARP 端口 40000。内部 TCP 18080 只监听回环，不要对公网放行。

邮箱用于 ACME/Certbot 联系信息，不是节点账号，也不保证到期邮件提醒。--accept-terms 表示同意 [Let's Encrypt 条款](https://letsencrypt.org/repository/) 与 [Cloudflare WARP 条款](https://www.cloudflare.com/application/terms/)，请自行阅读。

同一安装器管理的节点重跑时保留域名、端口、密码、随机订阅路径及 TCP 身份。旧管理状态只新增尚不存在的 TCP 身份；发现独立的未管理 TCP 节点则拒绝接管。**其他脚本部署的节点不要直接运行安装器覆盖**，请使用备份恢复入口。

### 域名和证书

- 有域名：A 记录指向 VPS，使用 DNS-only 灰云，先处理错误 AAAA 记录。普通 Cloudflare 橙云不能承载 HY2。
- 无域名：使用 Certbot >=5.4 的短期 IP 证书，约 6 天有效，每小时检查续期；公网 TCP 80 必须持续可达。
- 有域名模式使用常规续期。不要关闭续期入口、定时器或部署钩子。
- 保持证书验证开启。连接地址是 IP 时，也可通过正确 SNI 验证域名证书，不需要“允许不安全”。

## 结构与分流

~~~text
客户端 ── UDP 443 ── sing-box / HY2
客户端 ── TCP 443 ── Nginx / TLS + WS ── 127.0.0.1:18080 / VLESS
                                      两条节点使用相同分流
~~~

- 普通 `google.com` 和 `googleapis.com` 子域的 TCP 连接通过 WARP 优先使用 IPv6，只有 A 记录时可使用 IPv4。无记录时不改走直连。此策略不要求服务器具备原生 IPv6。
- Gemini、AI Studio、Antigravity 及共用登录等指定域名保留严格的双线路选择，初始为 IPv4。完整例外列表见安装器的 `ordinary_google_rules()`。新域名需复核。Meta、Claude 等维持原规则。
- YouTube 提示离线时分开检查首页、联网检测和实际播放。若某个 googlevideo.com 主机在多家 DNS 均返回 NXDOMAIN，可刷新播放器获取新地址，不要把签名视频链接固定到其他主机。
- 新安装生成配置时生效，下载更新不会改动现有部署。此设置不固定公网出口 IP，也不保证地区判定或账号资格。
- YouTube 网页、播放接口、视频和图片等指定域名的 TCP 连接优先匹配独立规则，固定经 WARP IPv4，不跟随 AI 线路切换。范围见安装器 YOUTUBE_DOMAINS。没有 A 记录会拒绝连接。该策略针对 IPv6 播放接口超时，不能修复上游已撤销的域名。
- Muse、Meta、Facebook、Instagram 及列出的相关资源域名走 WARP。
- 相关域名 UDP 443 被拒绝，使支持回落的客户端使用 TCP；其他流量默认走 VPS 原出口。
- 拒绝回环、私网、链路本地和云元数据目标；WARP SOCKS 只监听本机 40000。

WARP **不保证固定美国 IP、固定出口或第三方账号资格**。首页 HTTP 200、登录后可用与视频实际播放是不同验收项。地区限制也可能因账号而异；脚本不注册 AI 账号或绕过账号资格。

安装器另配置 SSH 放行、Fail2ban、自动安全更新、服务自动拉起及随机订阅路径。失败回退覆盖受管理的部署文件和服务，不撤销软件包、WARP 注册或整机所有设置。

## 备份

备份不停止服务、不重新生成凭证：

~~~bash
sudo bash hy2-backup.sh backup
sudo bash hy2-backup.sh backup --output /var/backups/hy2-oneclick/my-node-backup.tar.gz
~~~

支持标准 /etc/hy2-node 和可选独立 /etc/hy2-tcp。双节点备份核对 UUID、路径、SNI、Host、ALPN、订阅及共用分流，同时保存服务、核心、Nginx、证书续期资料和 WARP 配置。旧单 HY2 节点也可备份。

默认目录 0700、归档 0600，逐文件校验哈希，SQLite 使用在线快照。**归档含真实密码、私钥及 WARP 凭证，不加密。**只作私有保存，不要上传 GitHub、公开网盘或 issue；.gitignore 不能代替人工检查。

## 校验与同机恢复

~~~bash
sudo bash hy2-backup.sh verify /path/to/private-backup.tar.gz
sudo bash hy2-backup.sh restore /path/to/private-backup.tar.gz
~~~

只支持同一机器、系统及基础依赖仍在的配置恢复，检查机器 ID。恢复会重启相关服务并短暂断网，先确保有 SSH 维护连接。

- 检查归档路径、大小、哈希、证书链接、双节点配置和核心语法后才部署。
- 保存当前受影响文件及服务状态；失败尝试回退，回退不完整会明确报错并保留资料。
- 当前存在 TCP 节点时，拒绝用缺少 TCP 数据的旧归档部分恢复。
- 不提供跨机迁移、自动重装系统、任意服务接管或断电/磁盘损坏的整机恢复保证。

## v2rayN 与排错

- HY2 选择 sing-box，路由保持“绕过大陆”，TUN 按需开启。
- 一套实测国内访问设置：MTU 1500、直连 DNS https://dns.alidns.com/dns-query、屏蔽 AAAA。按自己的网络验证，不保证每个环境都必须采用。
- HY2 超时而 TCP 443 可达时，试 TCP-443-Backup；TCP 握手成功不等于 TLS/WS/认证成功。
- Nginx 监听 TCP 443 是正常设计，客户端不要误填内部 18080。
- Google 异常流量先检查跳转出口，不能只凭延迟或首页 200 判断。
- B 站优先使用 HTTPS，不要关闭证书校验或安全连接保护来消除警告。
- Muse 重登或等待名单需区分账号与网络；退出后页面没更新可先刷新，验证码后等待加载，避免连续提交。
- 家中可用、单位失败时，用同一台单位电脑对比办公网络和手机热点，不能直接断定 DPI。

## 离线验证

在 Linux 上运行，不会安装软件、签发证书或改动现用节点：

~~~bash
bash -n install-hy2.sh
bash -n hy2-backup.sh
bash install-hy2.sh --self-test
bash hy2-backup.sh self-test
python3 test_tcp.py
python3 test_offline.py
python3 test_archive_independent.py hy2-backup.sh
python3 test_transactions.py hy2-backup.sh
~~~

脱敏预览：

~~~bash
bash install-hy2.sh --plan --domain node.example.com --email you@example.com
~~~

测试覆盖参数、双节点身份、YouTube 规则、归档损坏/越界拒绝及失败回退。模板/核心/Nginx 的独立检查不等于全新 VPS 完整安装；未在现用服务器运行安装器、生产恢复或重新签发 IP 证书。范围之外请先在可丢弃服务器上评估。

## 安全与许可证

参见 [SECURITY.md](SECURITY.md) 和 [MIT LICENSE](LICENSE)。sing-box、Nginx、Certbot、WARP 各自的许可证或条款仍适用；不重新分发其二进制。

官方：[sing-box 1.14.4](https://github.com/SagerNet/sing-box/releases/tag/v1.14.4)、[Nginx WebSocket](https://nginx.org/en/docs/http/websocket.html)、[短期 IP 证书](https://letsencrypt.org/2026/03/11/shorter-certs-certbot)、[WARP 软件源](https://pkg.cloudflareclient.com/)。

## Google 双线路工具（按需启用）

本工具独立于安装器。默认不安装计划任务，不持续发请求。新节点的 AI 专用规则初始使用 IPv4。切换只改两个入口中 Google TCP 的解析策略和地址匹配，要求域名与目标地址族同时匹配。已有 IPv4 旧模板切换时也会修正这一条件。请勿通过重装节点升级。

### 部署

1. 核对 SHA256SUMS。服务器需采用本项目双入口、WARP 本机 SOCKS、systemd、Python 3.10+ 和 curl。需匹配现有 Google 解析、路由、拒绝三条规则，旧版缺失时工具会停止。先另存现有配置和旧工具。以管理员身份在服务器源码目录执行以下命令。

~~~bash
sudo install -m 700 google_route.py /usr/local/sbin/google_route.py
sudo python3 /usr/local/sbin/google_route.py status
~~~

2. Windows 电脑需安装 Python 3.10+、Bitvise SSH Client 和已登录的 Antigravity CLI。先手动验证主机密钥，在本机保存仅本人可访问、能无人值守登录该服务器的 Bitvise 配置。当前工具需要服务器管理权限。不要把 SSH 配置、密钥或账号凭据上传到仓库。
3. 把 google_watch.py、products.py、studio_check.py、bridge.py 和 google-check.cmd 复制到独立的本地私人目录。在同目录创建 UTF-8 无 BOM 的 settings.json。以下值仅作示例，请替换成本机绝对路径、模型名和指向同一服务器的本地 HTTP 代理端口。不要填写 API 密钥。

~~~json
{
  "profile": "C:/Private/server.tlp",
  "bitvise": "C:/Program Files/Bitvise SSH Client",
  "agy": "C:/Tools/agy.exe",
  "model": "YOUR_MODEL",
  "require_local_port": 10808
}
~~~

### 使用

双击 google-check.cmd 运行一次自动诊断。也可在该目录的命令提示符指定模式。

### 三项独立检测

安装桌面版 Chrome。在私人工具目录用启动器对应的 Python 执行 `python -m pip install --target deps playwright==1.66.0`，无需下载其他浏览器。首次运行 `google-check.cmd login`，在独立窗口登录 Gemini 和 AI Studio，确认账号后关闭该窗口。会话仅保存在本机 %LOCALAPPDATA%\GoogleRouteBrowser，勿分享该目录。登录过期时重复此步骤。CLI 使用自己的登录状态，请自行核对账号。

只在手动启动时检查。检测窗口会自动打开并关闭，期间请勿操作。Gemini 检查登录后的导航和可见、可编辑的对话输入栏，不依赖轮换提示文字，AI Studio 检查 ListModels 请求，要求 HTTP 200 且 JSON 包含 Gemini 模型标识，并捕获明确的地区报错，两者均不发送提示词。Antigravity CLI 每轮发送一次最短模型测试。仅对 unknown 项额外重试一次，CLI 重试会再消耗一次请求。登录提示或明确的地区错误不重试。普通 403、空列表、缺少请求、无法解析均视为 unknown。日志只保留模型列表的 HTTP 状态码及判断结果，不保存响应内容。日志只记录状态和线路，不记录网页内容。网页改版、非中英文界面、模型未加载等均可能产生 unknown。出现 login 或 unknown 时自动模式保留原线路。region- 后的数字依次代表 0 Gemini、1 AI Studio、2 Antigravity，可组合。三项独立判断，共用一条 Google 线路，若两边各有失败则不切换。仅诊断模式会显示两条线路各自的结果。切换后复测未全部通过会请求回退。旧节点需同步升级 google_route.py 和两条入口的规则才能在探测与日常访问中使用同一回退策略。

| 命令 | 行为 |
|---|---|
| google-check.cmd status | 查询当前线路，不请求模型 |
| google-check.cmd diagnose | 分别测试两条线路，不修改配置 |
| google-check.cmd auto | 出现地区错误的产品集合在隔离复测中一致、其余产品正常且备用线路三项通过时才切换。尝试切换后冷却 3 小时 |
| google-check.cmd ipv4 或 ipv6 | 指定目标，跳过冷却和当前线路错误判定，仍需目标测试成功。已在目标线路时不变更 |

实际测试消耗 CLI 账号额度，按个人订阅计费规则执行。网页检测只验证界面就绪，视频生成、模型调用和其他账号需另行复核。工具不处理账号验证、配额或服务资格。遵守服务条款及当地规定。

服务器探测临时监听回环地址 39424 或 39426，通过 SSH 转发，仅允许指定 Google TCP 目标，最长 150 秒。正式切换前备份至 /var/backups/google-dual/ 下独立目录。先检查两个候选配置，再依次重启 TCP 和 HY2，连接会短暂中断。正式线路三项复测成功后确认，否则尝试回退。未确认时服务器 240 秒定时器触发回退。该定时器只在切换时创建，服务器重启会清除临时定时器。

若切换时服务器重启、SSH 中断或另有配置编辑，检查 google_watch.log、两项服务状态和 /var/backups/google-dual/pending.json。仍有待确认记录时，核对其中 token 与备份后可在服务器用 sudo python3 /usr/local/sbin/google_route.py rollback TOKEN 恢复。遇到外部配置变化须人工核对，避免覆盖。请勿公开日志、备份或个人配置。

## 可选的 WARP 出口观测与故障关联

适用于已有双线路组件、systemd、Python 3.10+ 和本机 WARP SOCKS5 端口 40000 的服务器。备份后运行 `sudo bash install-observer.sh`。安装时采一次，随后每分钟执行，30 天每种地址族约 43,200 个计划样本。已有旧版定时器的服务器重新运行安装脚本后请检查下一次执行时间。电脑关机不影响采样。定时任务不调用模型、不切换线路、不重启代理服务。

本机更新 google_watch.py 和 google-check.cmd，在私人 settings.json 添加 `"observer": true`。手动诊断会通过原 SSH 连接发送线路、阶段和三项状态。记录失败不影响切换判断。运行 `google-check.cmd report` 查看近 30 天汇总。服务器也可执行 `sudo python3 /usr/local/sbin/warp_observer.py report`。

- samples 中 ok、unknown 和 changes 分别表示有效采样、无法确认和相邻有效样本的 IP 变化次数。
- events 示例 v6.prod.STUDIO.changed.region 表示日常 IPv6 检测中，AI Studio 报地区错误且最近两次采样的 IPv6 地址不同。isolated 为隔离测试，post 为切换后复测。每项统计是检测次数，同一故障可能产生多条记录。
- 事件取 20 分钟内最近样本，与此前 20 分钟内同地址族的有效样本比较。stable 表示地址相同，unknown 表示证据不足。Cloudflare 跟踪端点返回的地址、地区和机房仅供参考，不能代表 Google 实际记录。采样间隔内的短暂变化可能遗漏。日志中最近的 Connected 状态时间只作辅助线索，并非确切重连时间。
- 完整 IP 仅存于服务器 /var/lib/warp-observer/observer.db，按 UTC 时间戳滚动保留 30 天，每次写入清理超期数据。停用采集后清理也停止。请勿分享数据库、备份、SSH 配置或日志。
- 查看定时器用 `systemctl list-timers warp-observer.timer`。停用时执行 `sudo systemctl disable --now warp-observer.timer`，并在本机将 observer 改为 false，保留现有分流。

### WARP 进程健康监测

沿用上面的每分钟任务、SQLite 数据库和 30 天滚动清理。已有分钟监测的服务器备份旧脚本后可直接更新 /usr/local/sbin/warp_observer.py，权限 0700。下一轮自动生效，无需重启 WARP。采集只读取进程、系统时钟和 WARP 服务日志，不改变分流、不自动重启、不调用模型。

打开原关联报告，查看 health 分组。旧记录没有健康数据，统计从升级后开始。

| 字段 | 含义 |
|---|---|
| rss_kib、swap_kib | 进程物理内存及交换空间，除以 1024 得 MiB |
| cpu_pct | 相邻采样之间的平均 CPU 占用，100% 表示一个核心，多核可超过 100% |
| uptime_s | 当前 WARP 服务进程运行秒数，隧道重连不一定重置 |
| hangs、warnings | 看门狗首次告警 hang_tick=1 的轮数，以及所有主循环卡顿告警条数 |
| reconnects | WARP 明确报告连接失败后自动重连的次数，不把服务启动计为重连 |

last 是最近一次读数，peak 是采样最大值，sum 是有效区间合计，valid 是有效记录数。None 表示缺少数据。首次采样、进程更换、相隔超过 150 秒等情况下不计算 CPU 差值。日志按相邻时间区间计数，不保存原文。时钟回拨、日志缺失或长时间停采会影响统计。分钟采样可能错过秒级峰值，不能仅凭一条读数判断内存泄漏。原始数据和个人备份请留在私有环境。
