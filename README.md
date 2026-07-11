# caddy-anytls WireGuard 出站

这是 `caddy-anytls` 的一个出站插件，把认证后的 AnyTLS 目标流量经一条**用户态 WireGuard 隧道**转发到另一台出口主机（例如家宽服务器），从该主机的 IP 出网。

隧道完全在用户态实现（`wireguard-go` + gVisor `netstack`），运行 Caddy 的机器**不需要**内核 WireGuard 模块、TUN 设备或 root 权限，也不需要改动系统路由表。入口（客户端到 Caddy 的 `:443`）路径完全不受影响，因此不存在整表默认路由导致的非对称路由问题。

## 与主模块的关系

- 注册 ID：`caddy.listeners.anytls.outbounds.wireguard`
- 在 `anytls` 块里通过 `outbound wireguard { ... }` 启用
- 与主模块通过 Caddy 模块命名空间解耦，是独立的 Go module

## 构建

用 `xcaddy` 同时把主模块和本插件编译进 Caddy：

```sh
xcaddy build \
    --with github.com/evaneonf/caddy-anytls \
    --with github.com/lihuaye/caddy-wireguard
```

## 配置

```caddyfile
anytls {
    user phone-1 strong-password
    outbound wireguard {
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
}
```

| 配置项 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `private_key` | 是 | 无 | 本端 WireGuard 私钥，`wg genkey` 生成的 base64（也接受 hex） |
| `peer_public_key` | 是 | 无 | 出口对端（家宽服务器）的公钥 |
| `preshared_key` | 否 | 无 | 可选的对称预共享密钥 |
| `endpoint` | 是 | 无 | 对端 UDP 端点 `host:port`，host 在启动时解析一次 |
| `address` | 是 | 无 | 隧道接口分配给本端的地址，可写多个；`/prefix` 后缀会被忽略 |
| `allowed_ips` | 否 | `0.0.0.0/0 ::/0` | 路由进隧道的目标网段，全隧道保持默认即可 |
| `dns` | 否 | 无 | 隧道内可达的解析器，仅当 netstack 需要解析主机名时用到 |
| `mtu` | 否 | `1420` | 隧道接口 MTU |
| `persistent_keepalive` / `keepalive` | 否 | `0`（关闭） | 保活间隔（秒），对端在 NAT 后建议设 25 |
| `log_level` | 否 | `error` | `silent` / `error` / `verbose` |

## 生成密钥

```sh
wg genkey | tee client.key | wg pubkey > client.pub
wg genkey | tee server.key | wg pubkey > server.pub
```

- `private_key` 用 `client.key`
- `peer_public_key` 用 `server.pub`
- 家宽服务器上的 WireGuard 用 `server.key` 作为私钥，并把 `client.pub` 加为一个 peer

## 家宽（出口）侧准备

出口主机上跑一个标准的 WireGuard 服务端，并让它把隧道来的流量 NAT 出公网：

```ini
# /etc/wireguard/wg0.conf （家宽服务器）
[Interface]
PrivateKey = <server.key 内容>
Address    = 10.7.0.1/24
ListenPort = 51820
PostUp   = iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o eth0 -j MASQUERADE; sysctl -w net.ipv4.ip_forward=1
PostDown = iptables -t nat -D POSTROUTING -s 10.7.0.0/24 -o eth0 -j MASQUERADE

[Peer]
# Caddy 这一端
PublicKey  = <client.pub 内容>
AllowedIPs = 10.7.0.2/32
```

把上面 `eth0` 换成家宽出口网卡；`endpoint` 里的域名/端口指向家宽的公网地址与 `ListenPort`。若家宽在 NAT 后没有公网端口，可改用带公网的中转，或让家宽主动连接（此时由家宽侧发起隧道、Caddy 侧作为被动端，另行配置）。

## 说明与限制

- 域名解析仍在运行 Caddy 的机器上完成（用于目标策略校验），隧道只承载到已解析 IP 的连接。若要连 DNS 也走出口，需在客户端或家宽侧另做处理。
- UDP over TCP（UoT）通过隧道内的 netstack UDP socket 转发；默认绑定第一个隧道地址。
- 配置 reload / 卸载时隧道会被主动关闭（实现了 `caddy.CleanerUpper`）。
