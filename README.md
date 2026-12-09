# caddy-wireguard：用户态 WireGuard 隧道插件

把 Caddy 的出站流量经一条**用户态 WireGuard 隧道**送到另一台主机，从那台主机出网或进入它所在的内网。隧道完全在用户态实现（`wireguard-go` + gVisor `netstack`），运行 Caddy 的机器**不需要**内核 WireGuard 模块、TUN 设备或 root 权限，也不需要改动系统路由表；入口路径（客户端到 Caddy 的 `:443`）完全不受影响，不存在整表默认路由导致的非对称路由问题。

提供三个 Caddy 模块：

| 模块 | ID | 用途 |
| --- | --- | --- |
| 全局隧道 App | `wireguard` | 集中定义**命名隧道**，供下面两个模块按名引用、共享同一个 device |
| reverse_proxy transport | `http.reverse_proxy.transport.wireguard` | 把 `reverse_proxy` 的上游拨号送进隧道——**内网转发**：公网 Caddy 反代家里/内网的服务 |
| anytls 出站 | `caddy.listeners.anytls.outbounds.wireguard` | [caddy-anytls](https://github.com/evaneonf/caddy-anytls)（v0.5.1+）的出站，认证后的代理流量经隧道从出口主机出网 |

## 构建

```sh
xcaddy build \
    --with github.com/lihuaye/caddy-wireguard
# 需要 anytls 出站时再加（要求 caddy-anytls v0.5.1 或更新版本）：
#   --with github.com/evaneonf/caddy-anytls
```

## Docker 镜像

仓库自带 [Dockerfile](Dockerfile)，产出同时包含 caddy-anytls 与本插件的 Caddy 镜像（上游 caddy-anytls 不再发布 WireGuard 变体镜像）。本插件按当前检出的源码编译，caddy-anytls 由构建参数 `CADDY_ANYTLS_VERSION`（默认 `v0.5.1`）指定，需满足 go.mod 的版本要求：

```sh
docker build -t caddy-anytls-wireguard .
# 访问不了 proxy.golang.org 的网络：
docker build --build-arg GOPROXY=https://goproxy.cn,direct -t caddy-anytls-wireguard .

docker run --rm caddy-anytls-wireguard caddy list-modules | grep -E 'anytls|wireguard'
```

运行方式与 caddy-anytls 官方镜像一致，把放着 `Caddyfile` 的目录挂到 `/etc/caddy`、数据卷挂到 `/data`：

```sh
docker run -d --name caddy \
  -p 80:80 -p 443:443 \
  -v "$PWD/config:/etc/caddy:ro" \
  -v caddy_data:/data \
  --restart unless-stopped \
  caddy-anytls-wireguard
```

## 全局隧道 App：命名隧道

在 Caddyfile 全局块里定义隧道，一次定义、处处引用。**同一套密钥全进程只能有一个 device**（见「说明与限制」），所以多个 site / 出站要共用隧道时，必须用命名隧道，而不是各配一份同密钥的内联配置。

```caddyfile
{
    wireguard {
        tunnel home {
            private_key          <base64 客户端私钥>
            peer_public_key      <base64 服务端公钥>
            endpoint             home.example.com:51820
            address              10.7.0.2
            allowed_ips          10.7.0.0/24 192.168.1.0/24
            persistent_keepalive 25
        }
    }
}
```

`tunnel <name> { … }` 块内的选项与下文 anytls 出站的内联隧道选项完全一致（见选项表；出站独有的 `tunnel` 与 `allow_private_targets` 除外）。同名全局块或同名隧道重复定义会在配置加载时报错。

## reverse_proxy 内网转发

公网 Caddy 收到 HTTPS 请求，经隧道反代到内网上游：

```caddyfile
blog.example.com {
    reverse_proxy 192.168.1.10:8080 {
        transport wireguard {
            tunnel home
        }
        health_uri /healthz    # 建议开启主动健康检查：隧道断链时尽快摘除上游
    }
}

nas.example.com {
    reverse_proxy 192.168.1.20:5000 {
        transport wireguard {
            tunnel home        # 同一条隧道，多 site 共享，不互抢
        }
    }
}
```

transport 选项：

| 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `tunnel` | 是 | 无 | 引用的命名隧道 |
| `dial_timeout` | 否 | `10s` | 单次上游拨号超时。隧道断链时 netstack 拨号**不会快速失败**（SYN 静默重传），没有这个上限每个请求都会挂到客户端放弃；负值禁用 |
| `tls_insecure_skip_verify` | 否 | 关 | 跳过上游证书校验（内网自签证书常用） |
| `tls_server_name` | 否 | 无 | 上游 TLS SNI/校验名，**仅支持静态值**（不支持占位符，与内置 transport 不同） |

https 上游（`reverse_proxy https://…`）自动启用到上游的 TLS，主动健康检查的探测也会相应用 https。

注意事项：

- **上游主机名经隧道内 DNS 解析**（默认 `1.1.1.1 8.8.8.8`，可用 `dns` 覆盖为内网解析器）——netstack 不走系统解析；要用内网名字或收窄了 `allowed_ips` 时，确保解析器在隧道可达范围内，或直接写内网 IP。
- `allowed_ips` 写清要经隧道到达的网段（如上例的隧道网段 + 内网段），不需要全隧道 `0.0.0.0/0`。

## anytls 出站

需要 [caddy-anytls](https://github.com/evaneonf/caddy-anytls) **v0.5.1 或更新版本**（本插件的 go.mod 要求 v0.5.1）：出站接口在 v0.4.0 重新设计，本插件从该版本起直接依赖它，更早的版本不兼容。caddy-anytls v0.5 起 `anytls` 块必须写 `sni`，只有 SNI 与它相同的 TLS 连接才按 AnyTLS 处理，其余交给网站；从 v0.4 升级时还要删掉已移除的 `fallback`、`node_host` 等 `node_*` 选项和 `padding_scheme`，否则配置加载失败。出站必须先具名声明，再由 `default_outbound` 或 `user` 的第三个参数引用：

```caddyfile
anytls {
    sni proxy.example.com  # 必填，与客户端节点的 SNI 相同
    outbound home wireguard {
        tunnel home    # 引用命名隧道（推荐，可与 transport 共享）
    }
    default_outbound home

    user phone-1  strong-password          # 走默认出站 home
    user laptop-1 another-password direct  # 显式直连，不进隧道
}
```

也可以不用全局 App、直接内联配置（与 `tunnel` 引用**互斥**，同时出现报错）：

```caddyfile
anytls {
    sni proxy.example.com
    outbound home wireguard {
        private_key          <base64 客户端私钥>
        peer_public_key      <base64 服务端公钥>
        preshared_key        <base64 预共享密钥，可选>
        endpoint             home.example.com:51820
        address              10.7.0.2
        allowed_ips          0.0.0.0/0 ::/0
        dns                  1.1.1.1
        mtu                  1420
        persistent_keepalive 25
        log_level            error
    }
    default_outbound home
    user phone-1 strong-password
}
```

| 选项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `tunnel` | 否 | 无 | 引用全局 App 的命名隧道，与以下所有内联隧道选项互斥 |
| `allow_private_targets` | 否 | `false` | 允许认证用户经隧道访问私网、回环、链路本地等目标（写成 `allow_private_targets` 或 `allow_private_targets true`）。默认拒绝：隧道出口通常就在家宽局域网里，否则每个代理用户都能扫描它。域名解析结果中只要有一个私网地址，整个目标被拒绝。这延续了 caddy-anytls v0.4.0 之前自带的默认策略 |
| `private_key` | 内联时必填 | 无 | 本端 WireGuard 私钥，`wg genkey` 生成的 base64（也接受 hex） |
| `peer_public_key` | 内联时必填 | 无 | 对端（出口主机）公钥 |
| `preshared_key` | 否 | 无 | 可选的对称预共享密钥 |
| `endpoint` | 内联时必填 | 无 | 对端 UDP 端点 `host:port`，host 在启动时解析一次 |
| `address` | 内联时必填 | 无 | 隧道接口本端地址，可写多个；`/prefix` 后缀会被忽略 |
| `allowed_ips` | 否 | `0.0.0.0/0 ::/0` | 路由进隧道的目标网段 |
| `dns` | 否 | `1.1.1.1 8.8.8.8` | 隧道内可达的解析器；anytls 出站的目标域名与 reverse_proxy 上游主机名经此查询。默认走公共 DNS（经隧道出口解析，不泄漏），需被 `allowed_ips` 覆盖到才可达；用内网解析器或收窄了 `allowed_ips` 时请显式配置 |
| `mtu` | 否 | `1420` | 隧道接口 MTU（见「说明与限制」的 MTU 一节） |
| `persistent_keepalive` / `keepalive` | 否 | `0`（关闭） | 保活间隔（秒），对端在 NAT 后建议设 25 |
| `log_level` | 否 | `error` | `silent` / `error` / `verbose` |

## 生成密钥

```sh
wg genkey | tee client.key | wg pubkey > client.pub
wg genkey | tee server.key | wg pubkey > server.pub
```

- `private_key` 用 `client.key`
- `peer_public_key` 用 `server.pub`
- 出口主机上的 WireGuard 用 `server.key` 作为私钥，并把 `client.pub` 加为一个 peer

## 家宽（出口）侧准备

出口主机上跑一个标准的 WireGuard 服务端。**代理出网**场景让它把隧道流量 NAT 出公网；**内网转发**场景让它把隧道流量转发进内网（下例两者都开）：

```ini
# /etc/wireguard/wg0.conf （家宽服务器）
[Interface]
PrivateKey = <server.key 内容>
Address    = 10.7.0.1/24
ListenPort = 51820
PostUp   = iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o eth0 -j MASQUERADE; iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o lan0 -j MASQUERADE; sysctl -w net.ipv4.ip_forward=1
PostDown = iptables -t nat -D POSTROUTING -s 10.7.0.0/24 -o eth0 -j MASQUERADE; iptables -t nat -D POSTROUTING -s 10.7.0.0/24 -o lan0 -j MASQUERADE

[Peer]
# Caddy 这一端
PublicKey  = <client.pub 内容>
AllowedIPs = 10.7.0.2/32
```

`eth0` 换成公网出口网卡、`lan0` 换成内网网卡（内网服务就跑在这台机器上时不需要 lan0 那条）。`endpoint` 指向家宽的公网地址与 `ListenPort`；家宽在 NAT 后没有公网端口时，需在路由器上做端口映射，或改用带公网的中转。

## 说明与限制

- **同一套密钥对，全进程只允许一个 device。** WireGuard 对端会把 peer 的 endpoint 漫游到最近一次收到流量的源地址，同密钥的多个 device 会互相抢占 endpoint、彼此打断。命名隧道就是为此存在的；代码无法阻止你「一个 App 隧道 + 一份同密钥内联出站」混用——不要这样配。
- **配置 reload 会中断经隧道的会话，且新旧配置短暂并存期间隧道整体劣化。** Caddy 先起新配置再停旧配置：新 device 用相同私钥、新源端口握手，旧会话收不到回包而超时；同时旧 device 的 keepalive/存量流量又会把对端 endpoint 反复抢回旧端口，让**新配置的隧道也间歇不可用**，直到旧配置完全退出。这个窗口默认没有上界——`grace_period` 默认无限期等待活跃连接结束，挂着 WebSocket/流式响应时会拖很久。**强烈建议在全局块设置 `grace_period`**（如 `grace_period 10s`）给窗口定界。跨 reload 复用 device（配置未变则会话不断）在计划中，尚未实现。
- **家宽换 IP 后隧道不会自愈。** `endpoint` 的域名只在启动时解析一次；家宽重拨换 IP（DDNS 更新了域名）后，Caddy 会一直朝旧 IP 发包，**全部经隧道的服务不可用，直到手动 `caddy reload`**。缓解：用 cron 定时 reload，或监控探活失败时触发 reload。运行时重解析在计划中，尚未实现。
- **不要在运行着同密钥实例的机器上跑 `caddy validate`。** validate 和失败的 reload 都会走完整 Provision——真实建 device、bind UDP、发起握手，瞬间抢走生产实例的 endpoint（有 keepalive 时约一个保活周期内自愈）。
- **MTU：默认 `1420` 按 underlay MTU 1500 计算。** 家宽常见 PPPoE（MTU 1492）或 IPv6 underlay 时外层 UDP 会超限分片，而家用路由器/运营商普遍丢分片，症状是「小请求正常、大响应卡死」。PPPoE 建议 `mtu 1412` 或更小（IPv4 underlay：underlay MTU − 80；IPv6 underlay 再减 20）。
- **anytls 出站场景下目标由本插件解析、检查、拨号。** caddy-anytls v0.4.0 起不再解析目标、也不做目标策略，未解析的目标地址直接交给出站。本插件用隧道内 netstack 向隧道 DNS（默认 `1.1.1.1 8.8.8.8`，`dns` 可覆盖）解析域名，按 `allow_private_targets` 检查全部解析结果，过滤掉隧道没有源地址的地址族，再逐个地址经隧道拨号（每个地址分得剩余超时的均等份额，最少 2 秒）。DNS 与目标流量走同一出口，不经运行 Caddy 机器的系统解析器泄漏；字面 IP 目标不查 DNS。默认解析器需被 `allowed_ips` 覆盖到才可达，收窄了 `allowed_ips` 或要用内网解析器时请显式配 `dns`。`endpoint`（WireGuard 服务器地址）的解析是例外：建隧道前隧道尚不存在，仍用宿主机解析器，且域名 endpoint 优先选用 IPv4 结果，避免 AAAA 优先而本机无 IPv6 时握手到不可达地址。
- UDP over TCP（UoT，anytls 出站场景）通过隧道内的 netstack UDP socket 转发。域名目标在发送时经隧道 DNS 解析并按同一策略检查，结果按连接缓存 30 秒、最多 256 条，因为 netstack 没有解析器缓存。netstack 的 UDP socket 是单地址族的：隧道同时配置 IPv4 和 IPv6 地址时会各开一个 socket 按目标地址族分发；只配一个族时另一族的 UoT 目标不可达。
- 隧道内的 TCP 连接是 gVisor netstack 连接，**没有操作系统级 TCP keepalive**。对端静默死亡时，reverse_proxy 场景靠 `dial_timeout` + 健康检查兜底，anytls 场景靠会话 `idle_timeout` 回收。`persistent_keepalive` 只保活 WireGuard 隧道本身，不覆盖隧道内的单条 TCP 流。
- 配置 reload / 卸载时隧道会被主动关闭（`caddy.CleanerUpper`）；共享隧道归 App 所有，transport/出站只借用、不关闭。
