# WAF Lab v3 — Cloudflare 安全学习实验室

> 一个完整的前后端实验环境，专为学习 Cloudflare 的 WAF 自定义规则、速率限制、Bot 管理、地理封锁、DNS 托管、Turnstile CAPTCHA 而设计。

![Go Version](https://img.shields.io/badge/Go-1.22-blue)
![Docker](https://img.shields.io/badge/Docker-ready-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

---

## 📋 目录

1. [项目概述](#项目概述)
2. [v3 新特性](#v3-新特性)
3. [快速开始](#快速开始)
4. [API 端点总览](#api-端点总览)
5. [Cloudflare 配置指南](#cloudflare-配置指南)
   - [域名托管 & DNS](#域名托管--dns)
   - [WAF 自定义规则](#waf-自定义规则)
   - [速率限制](#速率限制)
   - [Bot 管理](#bot-管理)
   - [地理封锁 & ASN](#地理封锁--asn)
   - [Turnstile CAPTCHA](#turnstile-captcha)
   - [托管规则集 OWASP](#托管规则集-owasp)
6. [Docker 部署](#docker-部署)
7. [前后端接口对照表](#前后端接口对照表)
8. [注意事项](#注意事项)

---

## 项目概述

WAF Lab v3 是一个运行在 Docker 容器中的 Go (Gin) + 单页前端应用。你将它部署到公网服务器，然后把域名托管到 Cloudflare，并在 Cloudflare Dashboard 配置各种安全规则。前端提供可视化的请求构建器，让你直观地看到攻击流量如何被检测，以及配置什么规则可以防御。

**技术栈：**
- 后端：Go 1.22 + Gin Framework
- 前端：纯 HTML/CSS/JS 单文件（无依赖）
- 容器：Docker (Alpine 3.19)
- 安全层：Cloudflare (反向代理 + WAF + DNS)

---

## v3 新特性

相比 v2，v3 新增以下内容：

| 功能 | 描述 |
|------|------|
| `/api/cf-headers` | 完整展示 Cloudflare 注入的请求头（CF-Ray、CF-IPCountry 等） |
| `/api/bot-check` | User-Agent 分析，演示 Bot 管理配置 |
| `/api/hotlink` | Referer/Hotlink 保护演示 |
| `/api/header-inject` | HTTP 响应头注入（CRLF）测试 |
| `/api/turnstile-verify` | Cloudflare Turnstile CAPTCHA 集成演示 |
| `/api/dns-info` | DNS 记录类型和 DNSSEC 学习说明 |
| `/api/geo-check` | 地理封锁演示（支持 simulate_country 参数） |
| `/api/waf-bypass` | WAF 绕过技巧学习（大小写、双重编码、注释插入） |
| `/api/asn-check` | ASN 查询和封锁策略说明 |
| `/admin/waf-rules` | 模拟 WAF 规则管理器（GET/POST） |
| 前端重构 | Tab 式导航、5个功能分区、CF规则面板、压力测试面板 |
| 日志增强 | 记录 CF-Ray 和 CF-Connecting-IP 到服务器日志 |
| XSS增强 | 新增 iframe、embed 等更多 XSS 变种 |

---

## 快速开始

### 方式一：Docker Compose（推荐）

```bash
# 1. 克隆项目
git clone https://github.com/yourname/waf-lab.git
cd waf-lab

# 2. 生成 go.sum（首次构建前）
docker run --rm -v $(pwd):/app -w /app golang:1.22-alpine sh -c "go mod tidy"

# 3. 构建并启动
docker compose up --build -d

# 4. 验证运行
curl http://localhost:8080/health
# 返回: {"service":"waf-lab-backend","status":"ok","version":"v3"}

# 5. 打开浏览器
# http://localhost:8080
```

### 方式二：本地 Go 运行

```bash
go mod tidy
go run .
# 访问: http://localhost:8080
```

### 方式三：构建 Docker 镜像推送

```bash
# 构建并打标签
docker build -t waf-lab:v3 .

# 推送到 Docker Hub
docker tag waf-lab:v3 yourhub/waf-lab:v3
docker push yourhub/waf-lab:v3

# 在服务器上拉取运行
docker run -d -p 8080:8080 --name waf-lab-v3 \
  -e GIN_MODE=release \
  yourhub/waf-lab:v3
```

---

## API 端点总览

### 注入攻击类

| 方法 | 路径 | 攻击类型 | 测试参数 |
|------|------|----------|----------|
| GET | `/api/users?id=` | SQL 注入 (URI) | `1 UNION SELECT...--` |
| GET | `/api/users?username=` | SQL 注入 (URI) | `' OR 1=1--` |
| POST | `/api/login` | SQL 注入 (Body) | `{"username":"admin'--"}` |
| GET | `/api/files?path=` | 路径遍历 | `../../etc/passwd` |
| POST | `/api/comment` | XSS | `{"content":"<script>alert(1)"}` |
| GET | `/api/ping?host=` | 命令注入 (RCE) | `127.0.0.1;cat /etc/passwd` |
| POST | `/api/header-inject` | CRLF 注入 | `{"header_value":"val\r\nEvil: 1"}` |

### Cloudflare 学习类

| 方法 | 路径 | 功能 |
|------|------|------|
| GET | `/api/cf-headers` | 展示所有 CF 注入的请求头 |
| GET | `/api/bot-check` | User-Agent Bot 检测分析 |
| GET | `/api/hotlink` | Referer/Hotlink 保护演示 |
| POST | `/api/turnstile-verify` | Turnstile Token 验证演示 |
| GET | `/api/dns-info?domain=` | DNS 类型和 DNSSEC 说明 |
| GET | `/api/geo-check?simulate_country=` | 地理封锁演示 |
| GET | `/api/asn-check` | ASN 查询和封锁策略 |
| GET | `/api/waf-bypass?technique=` | WAF 绕过技术学习 |

### 速率限制类

| 方法 | 路径 | 限制 | 说明 |
|------|------|------|------|
| POST | `/api/brute-login` | 5 req/min | 登录暴力破解演示 |
| GET | `/api/search` | 10 req/min | 爬虫/抓取防护演示 |
| GET | `/api/rate-status` | 无限制 | 查询当前 IP 限流状态 |

### 管理端点类

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/admin/users` | 无鉴权管理接口（应 IP 白名单保护） |
| DELETE | `/admin/users/:id` | 危险删除操作（应挑战保护） |
| GET | `/admin/config` | 配置信息泄露（应完全封锁） |
| GET | `/admin/waf-rules` | 模拟 WAF 规则列表 |
| POST | `/admin/waf-rules` | 模拟创建 WAF 规则 |
| GET | `/api/debug` | 服务器信息泄露（应完全封锁） |

---

## Cloudflare 配置指南

### 域名托管 & DNS

#### 步骤一：将域名 NS 指向 Cloudflare

1. 登录 [dash.cloudflare.com](https://dash.cloudflare.com)，点击「Add a domain」
2. 输入你的域名，选择免费计划
3. Cloudflare 会扫描现有 DNS 记录
4. 将你的域名注册商处的 Nameservers 替换为 CF 提供的两个 NS（如 `aria.ns.cloudflare.com`）
5. 等待 NS 生效（通常 5-30 分钟）

#### 步骤二：添加 A 记录指向服务器

在 CF Dashboard → DNS → Records：

```
Type: A
Name: @          (根域名) 或 waf-lab (子域名)
IPv4 address: 你的服务器公网IP
Proxy status: Proxied (橙色云朵 🟠)  ← 必须开启，否则无 WAF 保护
TTL: Auto
```

**关键概念：**
- 🟠 **橙色云朵（Proxied）** = 流量经过 CF CDN + WAF，真实 IP 被隐藏
- ☁ **灰色云朵（DNS Only）** = 仅 DNS 解析，流量直连服务器，无 WAF 保护

#### 步骤三：启用 HTTPS

CF Dashboard → SSL/TLS → Overview → 选择 **Full** 或 **Full (strict)**

---

### WAF 自定义规则

路径：**Security → WAF → Custom rules → Create rule**

> **工作流：** 先用 `Log` 模式观察哪些合法请求命中规则 → 确认无误 → 切换为 `Block`

#### SQL 注入防护

```
规则名: Block SQL Injection

表达式:
(http.request.uri.query contains "union" and http.request.uri.query contains "select")
or (http.request.uri.query contains " or 1=1")
or (http.request.uri.query contains "--")
or (http.request.uri.query contains "sleep(")
or (http.request.body contains "' or '")
or (http.request.body contains "union select")

操作: Block
```

#### XSS 防护

```
规则名: Block XSS Payloads

表达式:
(http.request.body contains "<script")
or (http.request.body contains "onerror=")
or (http.request.body contains "javascript:")
or (http.request.uri.query contains "<script")
or (http.request.body contains "<iframe")

操作: Block
```

#### 路径遍历防护

```
规则名: Block Path Traversal

表达式:
(http.request.uri.query contains "../")
or (http.request.uri.query contains "..%2F")
or (http.request.uri.query contains "..%2f")
or (http.request.uri.query contains "%2e%2e")
or (http.request.uri.query contains "....//")

操作: Block
```

#### 命令注入防护

```
规则名: Block Command Injection on Ping

表达式:
(http.request.uri.path eq "/api/ping")
and (
  (http.request.uri.query contains ";")
  or (http.request.uri.query contains "&&")
  or (http.request.uri.query contains "||")
  or (http.request.uri.query contains "`")
)

操作: Block
```

#### 管理后台 IP 白名单

```
规则名: Admin IP Allowlist

表达式:
(http.request.uri.path contains "/admin")
and (not ip.src in {你的IP/32})

操作: Block
```

#### 敏感端点封锁

```
规则名: Block Debug & Config Endpoints

表达式:
(http.request.uri.path eq "/api/debug")
or (http.request.uri.path eq "/admin/config")

操作: Block
```

---

### 速率限制

路径：**Security → WAF → Rate limiting rules → Create rule**

#### 登录暴力破解防护

```
规则名: Brute Force Login Protection
条件: URI Path eq "/api/brute-login"  AND  Same IP
请求阈值: 5 requests per 60 seconds
操作: Block
封锁时长: 10 minutes
```

#### 搜索/爬虫防护

```
规则名: Anti-Scraping Search
条件: URI Path eq "/api/search"  AND  Same IP
请求阈值: 10 requests per 60 seconds
操作: Managed Challenge
```

#### 全 API 限速

```
规则名: General API Rate Limit
条件: URI Path starts_with "/api"  AND  Same IP
请求阈值: 60 requests per 60 seconds
操作: Block
```

---

### Bot 管理

路径：**Security → Bots**

#### 免费功能（Bot Fight Mode）

在 Security → Bots → Bot Fight Mode → **Enable**

这会自动封锁已知的爬虫和扫描工具。

#### 自定义 User-Agent 规则（Custom Rules）

```
规则名: Block Known Scanners

表达式:
(http.user_agent contains "sqlmap")
or (http.user_agent contains "nikto")
or (http.user_agent contains "Scrapy")
or (http.user_agent contains "zgrab")
or (http.user_agent contains "nuclei")
or (http.user_agent eq "")

操作: Block
```

#### Pro+ 功能（Super Bot Fight Mode）

- Bot Score < 30 → Block（高置信度机器人）
- Bot Score 30-60 → Managed Challenge（可疑流量）
- Verified Bot → Allow（已验证合规爬虫如 Googlebot）

---

### 地理封锁 & ASN

#### 地理封锁示例

```
表达式: ip.geoip.country in {"CN" "RU" "KP" "IR"}
操作: Block

— 或更温和的方案 —

表达式: not ip.geoip.country in {"MY" "SG" "US" "GB"}
操作: Managed Challenge
```

#### ASN 封锁（数据中心/VPN）

```
表达式:
ip.geoip.asnum in {14061 396982 16276 8075}
(DigitalOcean / Google Cloud / OVH / Microsoft Azure)

操作: Block  或  Managed Challenge
```

#### 常用 ASN 参考

| ASN | 所属 |
|-----|------|
| 14061 | DigitalOcean |
| 396982 | Google Cloud |
| 16276 | OVH |
| 8075 | Microsoft Azure |
| 16509 | Amazon AWS |
| 13335 | Cloudflare |

---

### Turnstile CAPTCHA

#### 集成步骤

1. CF Dashboard → **Turnstile** → Add Widget
2. 填写：Widget Name、Domains（你的域名）
3. 获取 **Site Key**（前端）和 **Secret Key**（后端保密）
4. 前端集成：

```html
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>

<form>
  <div class="cf-turnstile" data-sitekey="你的SITE_KEY"></div>
  <button type="submit">提交</button>
</form>
```

5. 后端验证（本项目 `/api/turnstile-verify` 演示此逻辑）：

```go
// 调用 CF Siteverify API
resp, _ := http.PostForm("https://challenges.cloudflare.com/turnstile/v0/siteverify",
    url.Values{
        "secret":   {"你的SECRET_KEY"},
        "response": {tokenFromRequest},
    },
)
```

---

### 托管规则集 OWASP

路径：**Security → WAF → Managed rules**

启用 **Cloudflare OWASP Core Ruleset** — 这是最推荐的配置：

- 自动处理 SQL 注入、XSS、路径遍历、CRLF 注入等
- 内置大小写规范化、URL 解码
- 提供 `cf.waf.score.sqli`、`cf.waf.score.xss` 等评分字段

配置建议：

```
Sensitivity: Medium（避免误封）
Action: Managed Challenge（先观察，再改 Block）
Exclusions: 根据你的业务逐步添加白名单
```

#### URL 规范化（防绕过）

路径：**Security → Settings → Normalize HTTP**

建议开启：
- ✅ Normalize URL Path
- ✅ Normalize Incoming URLs
- 模式选择：Both（同时规范化日志和规则匹配）

---

## Docker 部署

### 完整部署流程

```bash
# 1. 服务器上安装 Docker
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER

# 2. 克隆项目
git clone https://github.com/yourname/waf-lab.git
cd waf-lab

# 3. 生成 go.sum（需要网络访问 Go 模块代理）
docker run --rm -v $(pwd):/app -w /app golang:1.22-alpine \
  sh -c "go env -w GOPROXY=https://goproxy.cn,direct && go mod tidy"

# 4. 构建并后台运行
docker compose up --build -d

# 5. 验证
curl http://localhost:8080/health
docker compose logs -f

# 6. 更新部署
git pull
docker compose up --build -d
```

### 常用命令

```bash
# 查看运行状态
docker compose ps

# 查看实时日志
docker compose logs -f --tail=100

# 进入容器调试
docker exec -it waf-lab-v3 sh

# 停止
docker compose down

# 停止并删除镜像
docker compose down --rmi all

# 重启
docker compose restart
```

### 端口映射说明

容器内部运行在 `:8080`，通过 Docker 映射到宿主机的 `8080` 端口。

如果你的服务器有防火墙，需要放行 80 和 443 端口（Cloudflare 反代后使用标准端口），并对 Cloudflare IP 开放 8080：

```bash
# 仅允许 Cloudflare 的 IP 范围访问 8080（生产环境推荐）
# Cloudflare IP 列表: https://www.cloudflare.com/ips/
ufw allow from 103.21.244.0/22 to any port 8080
ufw allow from 103.22.200.0/22 to any port 8080
# ... 其他 CF IP 段 ...
```

### 配合 Nginx 反代（可选）

如果需要 Nginx 在前面：

```nginx
server {
    listen 80;
    server_name yourdomain.com;

    location / {
        proxy_pass         http://127.0.0.1:8080;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Real-IP         $remote_addr;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

---

## 前后端接口对照表

| 前端按钮/功能 | HTTP 方法 | 后端路由 | 处理函数 | 文件 |
|--------------|-----------|----------|----------|------|
| UNION 注入 | GET | `/api/users?id=...` | `GetUsers` | handlers.go |
| SLEEP 盲注 | GET | `/api/users?id=...` | `GetUsers` | handlers.go |
| Body SQLi | POST | `/api/login` | `Login` | handlers.go |
| XSS script | POST | `/api/comment` | `PostComment` | handlers.go |
| XSS onerror | POST | `/api/comment` | `PostComment` | handlers.go |
| XSS iframe | POST | `/api/comment` | `PostComment` | handlers.go |
| 路径遍历基础 | GET | `/api/files?path=...` | `ReadFile` | handlers.go |
| 路径遍历编码 | GET | `/api/files?path=...` | `ReadFile` | handlers.go |
| 命令注入 ; | GET | `/api/ping?host=...` | `Ping` | handlers.go |
| 命令注入 && | GET | `/api/ping?host=...` | `Ping` | handlers.go |
| CRLF 注入 | POST | `/api/header-inject` | `HeaderInjection` | handlers.go |
| 绕过-大小写 | GET | `/api/waf-bypass?technique=case-variation` | `WAFBypassTest` | handlers.go |
| 绕过-双重编码 | GET | `/api/waf-bypass?technique=double-encoding` | `WAFBypassTest` | handlers.go |
| CF Headers | GET | `/api/cf-headers` | `CFHeadersInspect` | handlers.go |
| Bot 检测 | GET | `/api/bot-check` | `BotCheck` | handlers.go |
| Hotlink 保护 | GET | `/api/hotlink` | `HotlinkCheck` | handlers.go |
| Turnstile 有效 | POST | `/api/turnstile-verify` | `TurnstileVerify` | handlers.go |
| Turnstile 无效 | POST | `/api/turnstile-verify` | `TurnstileVerify` | handlers.go |
| 地理封锁 | GET | `/api/geo-check` | `GeoCheck` | handlers.go |
| 模拟 CN | GET | `/api/geo-check?simulate_country=CN` | `GeoCheck` | handlers.go |
| ASN 查询 | GET | `/api/asn-check` | `ASNCheck` | handlers.go |
| DNS 学习 | GET | `/api/dns-info` | `DNSInfo` | handlers.go |
| 速率-暴力破解 | POST | `/api/brute-login` | `BruteForceLogin` + `RateLimit(loginLimiter)` | ratelimit.go |
| 速率-搜索抓取 | GET | `/api/search` | `SearchScrape` + `RateLimit(searchLimiter)` | ratelimit.go |
| 限流状态 | GET | `/api/rate-status` | `RateLimitStatus` | ratelimit.go |
| 管理-用户列表 | GET | `/admin/users` | `AdminListUsers` | handlers.go |
| 管理-删除用户 | DELETE | `/admin/users/:id` | `AdminDeleteUser` | handlers.go |
| 管理-配置信息 | GET | `/admin/config` | `AdminConfig` | handlers.go |
| WAF 规则列表 | GET | `/admin/waf-rules` | `AdminWAFRules` | handlers.go |
| 调试信息泄露 | GET | `/api/debug` | `Debug` | handlers.go |
| 正常-用户列表 | GET | `/api/users` | `GetUsers` | handlers.go |
| 正常-登录 | POST | `/api/login` | `Login` | handlers.go |
| 正常-文件读取 | GET | `/api/files?path=readme.txt` | `ReadFile` | handlers.go |
| 健康检查 | GET | `/health` | 匿名函数 | main.go |
| 压力测试(前端) | POST | `/api/brute-login` (循环) | `BruteForceLogin` + `RateLimit` | ratelimit.go |

---

## 注意事项

1. **仅供学习** — 本项目所有「漏洞」均有安全边界，不会真正执行危险命令
2. **不要用于生产** — 请在隔离环境中使用
3. **隐藏真实 IP** — 部署后务必开启 Cloudflare Proxy（橙色云朵），防止直接访问绕过 WAF
4. **先 Log 后 Block** — 配置 WAF 规则时，先用 Log 模式观察 2-3 天，确认无误封后再切换 Block
5. **定期查看日志** — CF Dashboard → Security → Events 可查看所有 WAF 触发记录
6. **ping 命令注入安全性** — `/api/ping` 中注入字符的检测发生在 Go 层，注入字符绝不会传入 shell

---

## 学习路径建议

```
第1天: 部署项目 → 测试正常请求 → 了解 API 结构
第2天: 测试注入攻击 → 看 WAF Hint → 理解攻击原理
第3天: 在 CF 配置 Custom Rules → 验证拦截效果
第4天: 配置速率限制 → 使用压力测试触发限流
第5天: 学习 CF Headers → 配置地理封锁
第6天: 启用 Bot Management → 测试 UA 过滤
第7天: 启用 OWASP 托管规则集 → 对比自定义规则
```
