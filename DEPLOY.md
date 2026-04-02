# WAF Lab v3 — 部署指南

> 从零开始：服务器购买 → Docker 部署 → Cloudflare 接入 → WAF 规则配置

---

## 第一步：准备服务器

### 推荐配置

| 项目 | 建议 |
|------|------|
| 操作系统 | Ubuntu 22.04 LTS |
| CPU | 1核以上 |
| 内存 | 1GB 以上 |
| 带宽 | 1Mbps 以上（学习用不需要太高） |
| 云服务商 | DigitalOcean / Vultr / Hetzner / 腾讯云 / 阿里云 |

### 安装 Docker

```bash
# 更新包
sudo apt update && sudo apt upgrade -y

# 安装 Docker
curl -fsSL https://get.docker.com | sh

# 将当前用户加入 docker 组（避免每次 sudo）
sudo usermod -aG docker $USER
newgrp docker

# 验证
docker --version
docker compose version
```

---

## 第二步：部署应用

```bash
# 1. 克隆到服务器
git clone https://github.com/yourname/waf-lab.git
cd waf-lab

# 2. 初始化 Go 依赖（需要 go.sum 文件）
docker run --rm -v $(pwd):/app -w /app golang:1.22-alpine \
  sh -c "go env -w GOPROXY=https://goproxy.cn,direct && go mod tidy"

# 3. 构建并启动（后台运行）
docker compose up --build -d

# 4. 确认运行正常
docker compose ps
# 应显示: waf-lab-v3   running (healthy)

# 5. 测试本地访问
curl http://localhost:8080/health
# 返回: {"service":"waf-lab-backend","status":"ok","version":"v3"}
```

### 防火墙配置

```bash
# 开放 8080 端口（临时直连测试用）
sudo ufw allow 8080/tcp

# 正式接入 CF 后，只允许 CF IP 访问 8080
# 先允许 SSH 和 HTTP/HTTPS
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable

# 添加 Cloudflare IPv4 白名单到 8080
for ip in \
  103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 \
  104.16.0.0/13 104.24.0.0/14 108.162.192.0/18 \
  131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 \
  172.64.0.0/13 173.245.48.0/20 188.114.96.0/20 \
  190.93.240.0/20 197.234.240.0/22 198.41.128.0/17; do
  sudo ufw allow from $ip to any port 8080
done

# 撤销公网直接访问 8080（仅在已接入 CF 后执行）
# sudo ufw delete allow 8080/tcp
```

---

## 第三步：接入 Cloudflare

### 3.1 注册 Cloudflare 账号

1. 访问 [cloudflare.com](https://cloudflare.com)，注册免费账号
2. 进入 Dashboard → Add a domain

### 3.2 添加域名

1. 输入你的域名（必须拥有该域名的管理权限）
2. 选择 **Free Plan**
3. Cloudflare 自动扫描现有 DNS 记录，确认后继续

### 3.3 修改域名 NS

Cloudflare 会给你两个 NS 地址，如：
```
aria.ns.cloudflare.com
marcus.ns.cloudflare.com
```

登录你的域名注册商（如 Namecheap / GoDaddy / 阿里云）→ 修改 Nameservers 为上述地址。

NS 生效时间：通常 5 分钟 ~ 2 小时。可用以下命令检测：

```bash
dig NS yourdomain.com
# 看到 cloudflare.com 的 NS 记录即为生效
```

### 3.4 配置 DNS 记录

在 CF Dashboard → DNS → Records → Add record：

```
Type:    A
Name:    @        (代表根域名 yourdomain.com)
Content: 你的服务器IP
TTL:     Auto
Proxy:   🟠 Proxied  (必须开启！)
```

如果要用子域名（如 `waf.yourdomain.com`）：

```
Type:    A
Name:    waf
Content: 你的服务器IP
Proxy:   🟠 Proxied
```

### 3.5 配置 SSL

CF Dashboard → SSL/TLS → Overview：
- 选择 **Full**（推荐）或 **Full (strict)**
- 不要选 Flexible（会导致 HTTPS 回源到 HTTP 不安全）

### 3.6 验证接入

```bash
# 用你的域名访问（此时走 CF 代理）
curl -I https://yourdomain.com/health

# 检查响应头是否有 CF-Ray（有则代表成功经过 Cloudflare）
# CF-Ray: 8a1b2c3d4e5f-SIN
```

---

## 第四步：配置 WAF 规则

### 快速启用保护（推荐顺序）

#### 1. 启用托管规则集（最省事）

CF Dashboard → **Security → WAF → Managed rules**：

- 点击 **Cloudflare Free Managed Ruleset** → Enable
- （如有）点击 **Cloudflare OWASP Core Ruleset** → Enable，Sensitivity 设为 **Medium**

#### 2. 创建关键自定义规则

CF Dashboard → **Security → WAF → Custom rules → Create rule**

**规则一：封锁调试和配置泄露端点**
```
If: (http.request.uri.path eq "/api/debug") or (http.request.uri.path eq "/admin/config")
Then: Block
```

**规则二：Admin IP 白名单**
```
If: (http.request.uri.path contains "/admin") and (not ip.src in {你的IP/32})
Then: Block
```

**规则三：SQL 注入**
```
If: (http.request.uri.query contains "union" and http.request.uri.query contains "select")
    or (http.request.uri.query contains "--")
    or (http.request.body contains "' or '")
Then: Block
```

**规则四：User-Agent 过滤**
```
If: (http.user_agent contains "sqlmap") or (http.user_agent contains "nikto") or (http.user_agent eq "")
Then: Block
```

#### 3. 配置速率限制

CF Dashboard → **Security → WAF → Rate limiting rules → Create rule**

**规则一：登录暴力破解**
```
Name: Brute Force Protection
When: URI Path equals /api/brute-login
      AND Same IP
Requests: 5 per 60 seconds
Action: Block (10 minutes)
```

#### 4. 开启 Bot Fight Mode

CF Dashboard → **Security → Bots → Bot Fight Mode → Enable**

---

## 第五步：验证效果

### 使用前端工具验证

1. 访问 `https://yourdomain.com`
2. 切换到「注入攻击」标签
3. 点击「UNION 注入」→ 发送请求
4. **未配置 WAF 前**：收到带 `waf_hint` 字段的 JSON 响应（后端检测到但未拦截）
5. **配置 CF WAF 后**：请求应被拦截，返回 CF 的 1020 错误页面

### 用 curl 验证

```bash
# SQL 注入 - 应被 Block (返回 403)
curl "https://yourdomain.com/api/users?id=1%20UNION%20SELECT%20*%20FROM%20users--"

# XSS - 应被 Block
curl -X POST https://yourdomain.com/api/comment \
  -H "Content-Type: application/json" \
  -d '{"author":"test","content":"<script>alert(1)</script>"}'

# 正常请求 - 应正常返回
curl "https://yourdomain.com/api/users"

# 管理端点（非白名单IP）- 应被 Block
curl "https://yourdomain.com/admin/users"
```

### 查看 Security Events

CF Dashboard → **Security → Events**：
- 可以看到所有 WAF 触发记录
- 包括：触发的规则名、请求来源 IP、时间戳、操作结果
- 支持按 Rule、IP、Country 过滤

---

## 常见问题

### Q: Cloudflare 报 522 Connection Timed Out

A: CF 无法连接你的源服务器。检查：
1. Docker 容器是否运行：`docker compose ps`
2. 防火墙是否允许 CF IP 访问 8080：`ufw status`
3. 服务器安全组/防火墙是否开放

### Q: WAF 规则误封了正常请求

A:
1. 先切换到 Log 模式观察
2. 在 Security → Events 中找到被误封的请求
3. 点击「Skip rule」为该 IP 或 User-Agent 添加例外
4. 或调整规则表达式使其更精确

### Q: 本地 localhost 测试时 CF Headers 为空

A: 这是正常的。CF Headers（如 CF-Ray、CF-Connecting-IP）只有流量真正经过 Cloudflare 代理时才会被注入。本地测试时这些字段为空，这正好说明了开启 CF 代理的重要性。

### Q: go.sum 文件缺失导致 Docker 构建失败

A:
```bash
# 方法一：用 Docker 生成
docker run --rm -v $(pwd):/app -w /app golang:1.22-alpine \
  sh -c "go env -w GOPROXY=https://goproxy.cn,direct && go mod tidy"

# 方法二：本地安装 Go 后生成
go env -w GOPROXY=https://goproxy.cn,direct
go mod tidy
```

### Q: docker compose 命令不存在

A: 确保 Docker 版本 >= 20.10，新版 Docker 已将 compose 作为插件内置。或单独安装：
```bash
sudo apt install docker-compose-plugin
```
