# cf-ech-dns

cf-ech-dns 接收 UDP、TCP 和 DoH 请求，通过启用 ECH 的 HTTP/2 连接转发到 Cloudflare DoH。服务按候选 IP 顺序转发，支持被动故障切换，不改写或缓存 DNS 应答。

## 快速开始

克隆仓库，进入项目目录并创建挂载目录：

~~~sh
git clone https://github.com/Q16KBreak/cf-ech-dns.git
cd cf-ech-dns
mkdir -p input tools
~~~

**首次启动前请编辑 [compose.yaml](compose.yaml) 的 `environment`，至少选择一种上游来源。** 服务没有内置 IP，也不会通过系统 DNS 查找上游。旧版用户请将 `.env` 中的自定义配置迁移到 `environment`，新版 Compose 文件不再自动把它们传入容器。

- 手动指定：填写 `EDGE_IPS`，多个可用的 Cloudflare IP 用逗号分隔。
- 自动优选：设置 `CFST_ENABLED: "true"` 并按下文挂载 CFST 和地址列表。
- 外部 CSV：直接在宿主机准备 `input/result.csv`，无需修改默认路径。

已有状态卷可直接复用。服务在启动监听前检查配置，若没有可用候选地址且未启用 CFST，会报错退出。后台启动后可用 `docker compose logs cf-ech-dns` 查看提示。

~~~sh
docker compose up -d --build
~~~

默认仅监听宿主机回环地址：

| 服务 | 地址 |
|---|---|
| DNS（UDP/TCP） | `127.0.0.1:5353` |
| DoH 反代入口 | `http://127.0.0.1:8080/dns-query` |
| 存活与就绪状态 | `/healthz`、`/readyz` |

如果 5353 已被 mDNS 占用，可修改 [compose.yaml](compose.yaml) 中的宿主机端口。反向代理与本服务位于同一个 Docker 网络时，使用 `http://cf-ech-dns:8080/dns-query`。请限制访问范围，避免成为公共递归解析器。

修改 Compose 配置后运行 `docker compose up -d`。使用 `docker compose down` 停止服务并保留状态卷。自定义状态卷时，请允许容器用户（UID 65532）写入 `/data`。

## 上游 IP 优选

启动时依次选用历史 IP、`EDGE_IPS` 和 CSV 中的地址，自动去重。无候选且已启用 CFST 时会立即测速。运行中热加载 CSV 时优先使用新文件中的地址。

服务不发送主动 DNS 探测。每个 IP 独立计数，真实查询连续发生 3 次传输或协议错误后停用，由后续候选补位。有效 DNS 应答（包括 NXDOMAIN）清零计数，客户端取消不计入失败。每次查询最多尝试两个端点。

服务优先使用持久化的 ECH 配置，没有缓存时通过 TLS RetryConfigs 引导。没有定时刷新任务。服务器拒绝 ECH 时，服务验证返回的新配置；若服务器未提供配置，则重新引导。并发请求共享更新结果，原查询最多因 ECH 拒绝重试一次。ECH 拒绝不计入 IP 失败次数。无法安全连接时返回 `SERVFAIL`，不回退到未启用 ECH 的连接。

### 方式一：挂载 CloudflareSpeedTest

从 [CloudflareSpeedTest Releases](https://github.com/XIU2/CloudflareSpeedTest/releases) 获取适用于本机架构的**静态链接 Linux 二进制**和地址列表，分别放入 `tools/cfst` 和 `tools/ip.txt`。Compose 将 `tools/` 只读挂载到 `/tools`。镜像基于 scratch，不含 CFST、Shell 或动态链接库。只挂载可信程序，它与 DNS 服务使用相同的容器权限。

在 `environment` 中设置 `CFST_ENABLED: "true"`。不要指定只读的 `/input/result.csv` 作为输出；默认使用可写状态卷。`CFST_BIN` 和 `CFST_IP_FILE` 使用容器内路径。

~~~sh
chmod 755 tools tools/cfst
chmod 644 tools/ip.txt
docker compose up -d --build --remove-orphans
~~~

整池不可用时，Go 服务在同一容器内异步启动一次 CFST 子进程。默认使用 HTTPing 向 Cloudflare 发送 HTTPS HEAD 请求，要求返回 204。设置 `CFST_MODE=tcp` 可改用 TCPing。两种模式都使用 443 端口、要求零丢包、禁用下载测速。HTTPing 不验证 ECH 或 DoH 是否可用。

结果写入 `/data/result.csv`，完成后自动加载；超时、出错或无可用 IP 时保留旧文件。全池停用后，每 30 秒最多放行一次真实请求尝试恢复，无请求时不探测。一次真实查询成功后才允许下次故障重新触发。重启服务会重置触发状态。

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| CFST_ENABLED | false | 是否启用内置调用 |
| CFST_BIN | /tools/cfst | 容器内二进制路径 |
| CFST_IP_FILE | /tools/ip.txt | 容器内地址列表路径 |
| CFST_MODE | http | `http`（HTTPing）或 `tcp`（TCPing） |
| CFST_URL | https://cp.cloudflare.com/generate_204 | HTTPing 的 HTTPS 测速地址 |
| CFST_HTTP_CODE | 204 | HTTPing 接受的响应状态码 |
| CFST_MAX_LATENCY | 250 | 最大延迟（毫秒） |
| CFST_TIMEOUT | 10m | 单次测速超时 |

### 方式二：提供 CSV

将候选 IP 按优先级放在 `input/result.csv` 的第一列。建议先写入临时文件，再原子替换。服务每 2 秒检查本地文件变化，更新后重新接纳停用的候选。外部测速工具应与 DNS 服务使用相同的网络出口。

## 环境变量

监听地址可以只写端口号，也兼容 `:5353`、`127.0.0.1:5353` 和 `[::1]:5353`。使用 `""` 关闭单个入口，至少保留一个入口。修改容器内端口时须同步修改 `ports` 对应的目标端口。

|变量|默认值|说明|
|---|---|---|
|DNS_LISTEN|5353|UDP 和 TCP 监听，空值关闭|
|HTTP_LISTEN|8080|明文 HTTP，TLS 在反代终止，空值关闭|
|DOH_PATH|/dns-query|精确匹配的路径|
|TRUSTED_PROXIES|空|可信反代 IP / CIDR，逗号分隔，默认忽略全部转发头|
|REAL_IP_HEADER|X-Real-IP|还可选 X-Forwarded-For 或 CF-Connecting-IP|
|REAL_IP_RECURSIVE|false|仅影响 X-Forwarded-For。默认取最右侧地址，开启后从右向左跳过可信代理|
|REAL_PORT_HEADER|X-Real-Port|客户端源端口请求头，留空关闭；只接受可信反代传来的单个端口（1–65535）|
|QUERY_LOG|true|是否向 stdout 输出含 IP 和域名的查询日志|
|EDGE_IPS|空|逗号分隔的固定候选 IP|
|CFST_CSV|/input/result.csv|外部 CSV 路径，空值关闭；启用 CFST 时默认 `/data/result.csv`，必须可写|
|CANDIDATES|20|最多读取多少个不同 CSV 地址（上限 100），额外保留上轮和固定候选|
|POOL_SIZE|5|活跃池大小，不超过 CANDIDATES|
|TIMEOUT|4s|单次上游尝试超时；反代超时应为故障切换、ECH 引导及重试留出余量|
|STATE_FILE|/data/state.json|空值关闭持久化|

## Nginx 反代

在限制客户端访问范围的 HTTPS `server` 中加入以下配置。Nginx 会覆盖 `X-Real-IP` 和 `X-Real-Port`，并将当前连接的来源 IP 追加到 `X-Forwarded-For`：

~~~nginx
location = /dns-query {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Real-Port $remote_port;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Connection "";
    proxy_read_timeout 30s;
}
~~~

仅将实际连接到服务的反代 IP 或专用网段加入 `TRUSTED_PROXIES`。未受信任的请求只记录 TCP 对端地址和端口。

使用 `REAL_IP_HEADER=X-Forwarded-For` 时，单层反代保留默认值 `REAL_IP_RECURSIVE=false`，即使客户端位于可信网段也只取最右侧地址。多层反代若要保留原有递归行为，请显式设置 `REAL_IP_RECURSIVE=true`，并将各层代理加入可信列表。此时取从右向左第一个非可信地址，全部可信时取最左侧地址。不要将普通客户端所在网段整体设为可信代理。

客户端端口应由最外层可信代理设置，内层代理保留该值。无法保证来源时，将 `REAL_PORT_HEADER` 留空。端口缺失、重复或无效时，日志中显示为 0。

## 许可证

项目原创部分采用 [MITNC-1.0](LICENSE)。第三方依赖和 CloudflareSpeedTest 适用各自的许可证。
