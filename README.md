# mdnsmap

本地链路 **mDNS / DNS-SD 资产发现** CLI(Go)。一次组播元查询 + 多轮 PTR/SRV/TXT/A/AAAA 跟踪,把子网内通告的服务聚合为结构化资产,按 CIDR 和 SRV 端口后过滤,输出文本 / JSON / YAML。

---

## 特性

- **深度 banner 覆盖**:`path=/`(HTTP)、`model=Xserve`(device-info)、`accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214`(QNAP qdiscover)、`Name=slw-nas [24:5e:be:69:a3:13]`(workstation 自动解析 MAC)。
- **三阶段查询**:先发 `_services._dns-sd._udp.local` 元 PTR,再对每个服务类型追 PTR,最后补齐缺 SRV/TXT 的实例与缺 A/AAAA 的主机。Answer/Authority/Additional 三段 RR 全量合并。
- **多网卡并行**:自动枚举所有 UP + multicast-capable 网卡并在每块上监听,也可用 `--iface` 指定。
- **后过滤**:`--cidr` 仅保留 A/AAAA 命中任一网段的资产;`--ports` 仅保留 SRV.port 命中任一区间的资产。
- **严格对齐 PRD 示例的文本格式**,并提供 JSON/YAML 输出用于管道。
- **可选主动探测**:`--active-banner` 对 `_http._tcp` 资产做一次短超时 HTTP HEAD,补 Server/Status/Location。

---

## 安装

```bash
go install github.com/nikuleo/mdnsmap/cmd/mdnsmap@latest
```

或从源码构建:

```bash
git clone <repo> && cd mdnsmap
go build -o mdnsmap ./cmd/mdnsmap
```

依赖:Go 1.24+、`github.com/miekg/dns`、`gopkg.in/yaml.v3`。

---

## 命令行

```
mdnsmap [flags]

Flags:
  -cidr string
        comma-separated CIDR list to filter discovered assets by A/AAAA (optional)
  -ports string
        comma-separated ports/ranges to filter SRV.port (e.g. "1-1024,445,5000,8080-8090")
  -iface string
        comma-separated interface names to scan (empty = auto-enumerate multicast-capable UP ifaces)
  -timeout duration
        total scan deadline (default 5s)
  -active-banner
        enable lightweight active banner enrichment (HTTP HEAD for _http._tcp)
  -text
        emit text output matching PRD example (default when no format flag given)
  -json
        emit JSON output
  -yaml
        emit YAML output
  -ipv6
        also join IPv6 mDNS multicast group ff02::fb
  -v
        verbose logging to stderr
```

### 参数语义速查

| 参数 | 语义 |
|---|---|
| `--cidr` | **后过滤**,仅保留 A/AAAA 命中任一 CIDR 的资产;留空 = 不过滤 |
| `--ports` | **后过滤** SRV.port;留空 = 不过滤;启用时无 SRV 的服务(device-info)会被丢弃 |
| `--iface` | 组播监听网卡,留空自动枚举 |
| `--timeout` | 总扫描窗口(默认 5s,内部三阶段分配) |
| `--active-banner` | v1 仅 HTTP HEAD;其它协议的主动探测属扩展点 |

### 用例

同网段全量扫描(默认文本输出):

```bash
sudo ./mdnsmap -timeout 8s
```

> macOS / 某些 Linux 发行版要求以 root 运行以绑定 224.0.0.251:5353。

按网段 + 端口过滤,输出 JSON:

```bash
./mdnsmap --cidr 192.168.1.0/24,10.0.0.0/24 \
          --ports 1-1024,5000,8080-8090 \
          --timeout 5s --json
```

只扫指定网卡、开启 HTTP 主动探测:

```bash
./mdnsmap --iface en0 --active-banner --timeout 5s
```

---

## 输出示例(文本格式)

```
services:
9/tcp workstation:
  Name=slw-nas [24:5e:be:69:a3:13]
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
5000/tcp http:
  Name=slw-nas
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
  path=/
445/tcp smb:
  Name=slw-nas
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
5000/tcp qdiscover:
  Name=slw-nas
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
  accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
device-info:
  Name=slw-nas(AFP)
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
  model=Xserve
548/tcp afpovertcp:
  Name=slw-nas(AFP)
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
answers:
  PTR:
    _workstation._tcp.local
    _http._tcp.local
    _smb._tcp.local
    _qdiscover._tcp.local
    _device-info._tcp.local
    _afpovertcp._tcp.local
```

格式细节:
- 服务顺序 = `_services._dns-sd._udp.local` PTR 的返回顺序,不再排序。
- 有 SRV:`{port}/{tcp|udp} {short}:`;无 SRV:`{short}:`(示例里的 `device-info:`)。
- `Name`:实例左侧标签;workstation 实例名形如 `name [MAC]`,自动拆出 MAC 用方括号追加。
- 多 A/AAAA 只渲染首个;JSON/YAML 保留全部。
- TXT 单键独占一行,多键合并为一行用 `,` 连接。
- 多主机响应时,每块前加 `== {IP} ==` 分隔。

### JSON 输出

```json
{
  "assets": [
    {
      "serviceType": "_workstation._tcp.local.",
      "short": "workstation",
      "proto": "tcp",
      "instanceName": "slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local.",
      "label": "slw-nas",
      "mac": "24:5e:be:69:a3:13",
      "hostname": "slw-nas.local",
      "ipv4": ["192.168.1.42"],
      "ipv6": ["fe80::265e:beff:fe69:a313"],
      "port": 9,
      "hasSRV": true,
      "ttl": 10,
      "txt": {},
      "txtOrder": [],
      "rawTxt": [],
      "sourceAnswers": ["..."]
    }
  ],
  "answers": { "PTR": ["_workstation._tcp.local.", "..."] }
}
```

---

## 项目结构

```
mdnsmap/
  cmd/mdnsmap/main.go                # flag 解析、wiring、SIGINT
  internal/cli/flags.go              # --cidr/--ports/--iface/--timeout/... 校验
  internal/model/asset.go            # Asset / ScanResult / Config / PortRange
  internal/mdns/
    socket.go                        # 网卡枚举、v4/v6 组播 join
    query.go                         # PTR/SRV/TXT/A/AAAA query 构造
    listen.go                        # deadline 驱动的 recv loop
    state.go                         # 实例/服务/主机三级缓存
    parser.go                        # ShortName、MAC 解析
    aggregator.go                    # State -> []*Asset
    filter.go                        # CIDR + ports 后过滤
    scanner.go                       # 三阶段编排
  internal/banner/                   # 服务特化 enricher(generic/http/qdiscover/...)
  internal/output/{text,json,yaml}.go
```

**依赖边界**:`miekg/dns` 只用于线格式编解码;UDP 收发、状态机、聚合、过滤、渲染全部自研。`hashicorp/mdns` / `grandcat/zeroconf` 等组播发现库**未**作为运行时依赖。

---

## 测试

```bash
go test ./...
```

覆盖:
- `internal/cli` — `--ports` 语法用例(单值/多值/区间/混合/非法)。
- `internal/mdns` — `ShortName`、`ParseLabelMAC`;**端到端聚合**(合成 `dns.RR` 喂 State,验证 Aggregate + Filter + 渲染)。
- `internal/output` — **与 PRD 示例字节级对齐的 golden 测试**。

质量闸:

```bash
go vet ./...
gofmt -l .
```

---

## 已知限制

- **mDNS 天然限本地链路**。若扫描主机与目标 CIDR 不在同二层,组播无法到达;路由默认不转发 mDNS。
- macOS / 部分 Linux 发行版需 root 权限绑 5353。
- v1 仅 `_http._tcp` 有主动探测;SMB Negotiate / TLS ClientHello 等属扩展点。
- IPv6 默认关闭,用 `--ipv6` 同时 join `ff02::fb`。

---

## 参考

- [RFC 6762 — Multicast DNS](https://datatracker.ietf.org/doc/html/rfc6762)
- [RFC 6763 — DNS-Based Service Discovery](https://datatracker.ietf.org/doc/html/rfc6763)
- [miekg/dns](https://github.com/miekg/dns) — 线格式底座
- [brutella/dnssd](https://github.com/brutella/dnssd) — Bonjour 一致性参考
- Nmap `broadcast-dns-service-discovery` — 扫描状态机参考
