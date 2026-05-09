# X-ryVPN

基于 Cloudflare Workers 的边缘计算隧道方案，支持 VLESS/Trojan/VMess 协议，提供完整的管理面板和订阅服务。

## 功能特性

- **多协议支持**: VLESS / Trojan / VMess
- **多传输方式**: WebSocket / gRPC / XHTTP
- **多格式订阅**: Base64 / Clash / Sing-box / Surge / QuanX / V2ray
- **静态IP池**: 多区域IP管理 (US/SG/JP/HK/KR/DE等)
- **完整管理面板**: 节点配置 / IP管理 / 订阅管理 / 日志查看
- **SOCKS5代理**: 支持通过SOCKS5代理连接
- **NAT64转换**: IPv4到IPv6的自动转换
- **ECH加密**: 支持Encrypted Client Hello (可选)

## 快速开始

### 1. 安装 Wrangler CLI

```bash
npm install -g wrangler
```

### 2. 部署到 Cloudflare Workers

```bash
# 克隆项目
git clone https://github.com/your-repo/xrkvpn.git
cd xrkvpn

# 登录 Cloudflare
wrangler login

# 配置 KV 命名空间 (可选，用于持久化配置)
wrangler kv:namespace create XRKVPN_KV

# 编辑 wrangler.toml，填入 KV namespace ID
# [[kv_namespaces]]
# binding = "XRKVPN_KV"
# id = "your-kv-namespace-id"

# 设置环境变量
wrangler secret put UUID
# 输入您的 UUID (格式: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)

wrangler secret put ADMIN
# 输入您的管理密码

# 部署
wrangler deploy
```

### 3. 配置订阅

部署完成后，您可以通过以下方式访问订阅：

- 根路径 `/`: 订阅管理页面
- `/sub`: 默认格式订阅 (Base64)
- `/sub/clash`: Clash 格式订阅
- `/sub/singbox`: Sing-box 格式订阅
- `/sub/surge`: Surge 格式订阅
- `/admin`: 管理面板 (需要登录)
- `/admin/login`: 管理员登录

## wrangler.toml 配置

```toml
name = "xrkvpn"
main = "_worker.js"
compatibility_date = "2024-01-01"

[vars]
# 必填配置
UUID = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
ADMIN = "your-admin-password"

# 可选配置
SUB_PATH = "sub"              # 订阅路径
ADMIN_PATH = "admin"          # 管理路径
DEFAULT_FORMAT = "vless"      # 默认订阅格式

# 安全设置
ENABLE_LOG = "false"          # 是否启用日志
ENABLE_ECH = "false"          # 是否启用 ECH
ENABLE_NAT64 = "false"        # 是否启用 NAT64

# 代理设置
PROXYIP = ""                   # 代理IP列表 (逗号分隔)
SOCKS5 = ""                    # SOCKS5代理 (socks5://host:port)
P_DOMAIN = ""                  # 主域名白名单
P_64_DOMAIN = ""               # NAT64域名

# 地区设置
ENABLE_REGIONS = "US,SG,JP,HK"  # 启用的地区
REGION_MAP = "CN:HK,TW:HK,AU:SG,CA:US,FR:DE,IT:DE,ES:DE,CH:DE,AT:DE,BE:NL,DK:SE,NO:SE,IE:GB"

# Telegram通知 (可选)
# TG_BOT_TOKEN = ""
# TG_USER_ID = ""

[[kv_namespaces]]
binding = "XRKVPN_KV"
id = ""  # 填入您的 KV namespace ID
```

## 环境变量说明

| 变量名 | 必填 | 说明 | 示例 |
|--------|------|------|------|
| UUID | 是 | 用户标识符 | `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` |
| ADMIN | 是 | 管理面板密码 | `your-password` |
| SUB_PATH | 否 | 订阅路径，默认 `sub` | `sub` |
| ADMIN_PATH | 否 | 管理路径，默认 `admin` | `admin` |
| DEFAULT_FORMAT | 否 | 默认订阅格式 | `vless`, `clash`, `singbox` |
| ENABLE_LOG | 否 | 启用日志输出 | `true`, `false` |
| ENABLE_ECH | 否 | 启用 ECH 加密 | `true`, `false` |
| ENABLE_NAT64 | 否 | 启用 NAT64 | `true`, `false` |
| PROXYIP | 否 | 反代IP列表 | `162.159.137.0:443` |
| SOCKS5 | 否 | SOCKS5代理 | `socks5://host:port` |
| ENABLE_REGIONS | 否 | 启用的地区 | `US,SG,JP,HK` |

## 订阅格式

### Base64 格式 (通用)

```bash
# 原始链接
vless://uuid@host:port?params#name
trojan://password@host:port?params#name

# Base64编码
curl https://your-worker.workers.dev/sub
```

### Clash 格式

```bash
# 订阅地址
https://your-worker.workers.dev/sub/clash
```

### Sing-box 格式

```bash
# 订阅地址
https://your-worker.workers.dev/sub/singbox
```

### Surge 格式

```bash
# 订阅地址
https://your-worker.workers.dev/sub/surge
```

## 管理面板

### 登录

访问 `/admin/login`，使用环境变量中的 `ADMIN` 密码登录。

### 功能

- **配置管理**: 查看和修改基础配置
- **节点管理**: 配置代理IP和SOCKS5
- **IP管理**: 管理自定义IP列表
- **订阅管理**: 设置默认订阅格式
- **日志**: 查看运行日志

## 客户端配置

### Clash

1. 打开 Clash 客户端
2. 进入订阅管理
3. 添加新订阅，URL: `https://your-worker.workers.dev/sub/clash`
4. 更新订阅

### V2rayN

1. 打开 V2rayN
2. 进入订阅设置
3. 添加新订阅，URL: `https://your-worker.workers.dev/sub`
4. 更新订阅

### Shadowrocket

1. 打开 Shadowrocket
2. 点击右上角 `+`
3. 选择「从URL导入」
4. URL: `https://your-worker.workers.dev/sub`

### Sing-box

1. 打开 Sing-box 客户端
2. 进入订阅管理
3. 添加新订阅，URL: `https://your-worker.workers.dev/sub/singbox`
4. 更新订阅

## IP 区域说明

| 区域代码 | 地区 | 说明 |
|----------|------|------|
| US | 美国 | 默认启用 |
| SG | 新加坡 | 默认启用 |
| JP | 日本 | 默认启用 |
| HK | 香港 | 默认启用 |
| KR | 韩国 | 可选 |
| DE | 德国 | 可选 |
| SE | 瑞典 | 可选 |
| NL | 荷兰 | 可选 |
| FI | 芬兰 | 可选 |
| GB | 英国 | 可选 |

## 地区映射

可以将其他地区映射到已有区域：

```
CN -> HK (中国 -> 香港)
TW -> HK (台湾 -> 香港)
AU -> SG (澳大利亚 -> 新加坡)
CA -> US (加拿大 -> 美国)
FR -> DE (法国 -> 德国)
```

## SOCKS5 配置

如果需要通过 SOCKS5 代理连接，配置格式如下：

```toml
SOCKS5 = "socks5://host:port"

# 带认证
SOCKS5 = "socks5://username:password@host:port"
```

## NAT64 配置

启用后，IPv4 地址会自动转换为 IPv6：

```toml
ENABLE_NAT64 = "true"
NAT64_PREFIX = "2602:fc59:b0:64::"  # 默认前缀
```

## 故障排除

### 1101 错误

Workers 脚本执行错误，检查：
- 是否正确设置了 UUID 和 ADMIN 环境变量
- 查看 Cloudflare Dashboard 日志

### 522 错误

无法连接到源服务器，检查：
- PROXYIP 配置是否正确
- 目标 IP 是否可达

### 订阅无法导入

- 确保使用正确的订阅 URL
- 部分客户端需要先 Base64 解码
- 检查客户端是否支持对应协议

## 性能优化

1. **启用 KV 缓存**: 绑定 KV 命名空间，配置会自动缓存5小时
2. **启用 IP 缓存**: IP 列表缓存30分钟
3. **选择合适地区**: 根据用户所在地区启用对应区域

## 安全建议

1. **定期更换密码**: 修改 ADMIN 环境变量
2. **使用强UUID**: 使用随机生成的 UUID
3. **启用日志**: 调试完成后可关闭日志
4. **限制访问**: 使用 Cloudflare Access 限制管理面板

## 免责声明

本项目仅供学习交流使用，请遵守当地法律法规，合理使用网络代理服务。

## License

MIT License
