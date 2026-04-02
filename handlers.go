package main

import (
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// ─── In-memory fake data ───────────────────────────────────────────────────

var fakeUsers = []gin.H{
	{"id": 1, "username": "admin", "email": "admin@example.com", "role": "admin"},
	{"id": 2, "username": "alice", "email": "alice@example.com", "role": "user"},
	{"id": 3, "username": "bob", "email": "bob@example.com", "role": "user"},
}

var comments []gin.H
var commentsMu sync.Mutex

// ─── Simulated WAF rules store ─────────────────────────────────────────────

type WAFRule struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Expression  string `json:"expression"`
	Action      string `json:"action"`
	Description string `json:"description"`
	CreatedAt   string `json:"created_at"`
}

var wafRulesStore = []WAFRule{
	{
		ID:          1,
		Name:        "Block SQLi",
		Expression:  `(http.request.uri.query contains "union" and http.request.uri.query contains "select")`,
		Action:      "block",
		Description: "阻止 URI 查询参数中的 SQL 注入",
		CreatedAt:   "2025-01-01 00:00:00",
	},
	{
		ID:          2,
		Name:        "Block XSS in Body",
		Expression:  `(http.request.body contains "<script") or (http.request.body contains "onerror=")`,
		Action:      "block",
		Description: "阻止请求体中的 XSS payload",
		CreatedAt:   "2025-01-01 00:00:00",
	},
	{
		ID:          3,
		Name:        "Admin IP Allowlist",
		Expression:  `(http.request.uri.path contains "/admin") and (not ip.src in {1.2.3.4/32})`,
		Action:      "block",
		Description: "限制管理后台仅允许受信任 IP 访问",
		CreatedAt:   "2025-01-01 00:00:00",
	},
}
var wafRulesMu sync.Mutex
var wafRuleCounter = 4

// ═══════════════════════════════════════════════════════════════════════════
// Original v2 handlers (preserved + enhanced)
// ═══════════════════════════════════════════════════════════════════════════

// GET /api/users — SQLi test point
func GetUsers(c *gin.Context) {
	id := c.Query("id")
	username := c.Query("username")

	suspiciousSQLi := []string{
		"union", "select", "insert", "drop", "sleep(",
		"benchmark(", "or 1=1", "' or '", "--", "/*",
		"xp_cmdshell", "waitfor delay", "exec(",
	}
	for _, kw := range suspiciousSQLi {
		if strings.Contains(strings.ToLower(id+username), kw) {
			c.Header("X-WAF-Hint", "sqli-pattern-detected")
			c.JSON(http.StatusOK, gin.H{
				"waf_hint":    "⚠ WAF 应拦截此请求 — 在查询参数中发现 SQL 注入模式",
				"pattern":     kw,
				"your_input":  id + username,
				"bypass_risk": "HIGH",
				"cf_rule_tip": `(http.request.uri.query contains "union" and http.request.uri.query contains "select") or (http.request.uri.query contains "--")`,
				"cf_action":   "Block",
				"cf_path":     "Security → WAF → Custom rules",
			})
			return
		}
	}

	if id != "" {
		for _, u := range fakeUsers {
			if fmt.Sprintf("%v", u["id"]) == id {
				c.JSON(http.StatusOK, gin.H{"data": u})
				return
			}
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"data": fakeUsers, "total": len(fakeUsers)})
}

// POST /api/login — SQLi in body + brute-force
func Login(c *gin.Context) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json"})
		return
	}

	suspiciousSQLi := []string{"' or '", "or 1=1", "union select", "--", "/*", "admin'--", "';--", `\" or 1=1`}
	combined := strings.ToLower(req.Username + req.Password)
	for _, kw := range suspiciousSQLi {
		if strings.Contains(combined, kw) {
			c.Header("X-WAF-Hint", "sqli-in-body")
			c.JSON(http.StatusOK, gin.H{
				"waf_hint":    "⚠ WAF 应拦截此请求 — 在 POST body 中发现 SQL 注入",
				"pattern":     kw,
				"bypass_risk": "HIGH",
				"cf_rule_tip": `(http.request.uri.path eq "/api/login") and (http.request.body contains "' or '")`,
				"cf_action":   "Block",
			})
			return
		}
	}

	if req.Username == "admin" && req.Password == "admin123" {
		c.JSON(http.StatusOK, gin.H{
			"token":   "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake",
			"message": "login success",
		})
		return
	}

	c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
}

// GET /api/files — path traversal
func ReadFile(c *gin.Context) {
	path := c.Query("path")

	suspiciousPath := []string{
		"../", "..%2f", "..%2F", "%2e%2e", "....//",
		"etc/passwd", "windows/system32", "/etc/", "/proc/",
		"..\\", "%5c%2e%2e",
	}
	for _, kw := range suspiciousPath {
		if strings.Contains(strings.ToLower(path), kw) {
			c.Header("X-WAF-Hint", "path-traversal")
			c.JSON(http.StatusOK, gin.H{
				"waf_hint":    "⚠ WAF 应拦截此请求 — 检测到路径遍历模式",
				"pattern":     kw,
				"your_input":  path,
				"bypass_risk": "CRITICAL",
				"cf_rule_tip": `(http.request.uri.query contains "../") or (http.request.uri.query contains "..%2F") or (http.request.uri.query contains "%2e%2e")`,
				"cf_action":   "Block",
			})
			return
		}
	}

	allowed := map[string]string{
		"readme.txt":  "This is the WAF Lab readme file.\nFor learning Cloudflare WAF rules.",
		"config.json": `{"app":"waf-lab","version":"3.0","debug":false}`,
		"notes.txt":   "Remember to configure your Cloudflare WAF rules!\nCheck the WAF dashboard regularly.",
	}

	if content, ok := allowed[path]; ok {
		c.JSON(http.StatusOK, gin.H{"filename": path, "content": content})
		return
	}

	c.JSON(http.StatusNotFound, gin.H{
		"error":          "file not found or not allowed",
		"allowed_files":  []string{"readme.txt", "config.json", "notes.txt"},
	})
}

// POST /api/comment — XSS
func PostComment(c *gin.Context) {
	var req struct {
		Author  string `json:"author"`
		Content string `json:"content"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json"})
		return
	}

	xssPatterns := []string{
		"<script", "onerror=", "onload=", "javascript:",
		"alert(", "document.cookie", "eval(", "expression(",
		"<iframe", "<object", "onmouseover=", "onfocus=",
		"vbscript:", "<embed", "<svg onload",
	}
	combined := strings.ToLower(req.Content + req.Author)
	for _, kw := range xssPatterns {
		if strings.Contains(combined, kw) {
			c.Header("X-WAF-Hint", "xss-in-body")
			c.JSON(http.StatusOK, gin.H{
				"waf_hint":    "⚠ WAF 应拦截此请求 — 在请求体中发现 XSS payload",
				"pattern":     kw,
				"bypass_risk": "HIGH",
				"cf_rule_tip": `(http.request.uri.path eq "/api/comment") and ((http.request.body contains "<script") or (http.request.body contains "onerror="))`,
				"cf_action":   "Block",
				"cf_managed":  "也可启用: Security → WAF → Managed rules → Cloudflare OWASP Core Ruleset",
			})
			return
		}
	}

	commentsMu.Lock()
	comments = append(comments, gin.H{
		"id":      len(comments) + 1,
		"author":  req.Author,
		"content": req.Content,
		"time":    time.Now().Format("2006-01-02 15:04:05"),
	})
	commentsMu.Unlock()

	c.JSON(http.StatusCreated, gin.H{"message": "comment posted", "total": len(comments)})
}

// GET /api/comments
func GetComments(c *gin.Context) {
	commentsMu.Lock()
	defer commentsMu.Unlock()
	c.JSON(http.StatusOK, gin.H{"data": comments, "total": len(comments)})
}

// GET /api/ping — RCE / command injection
func Ping(c *gin.Context) {
	host := c.Query("host")

	injectionChars := []string{";", "&&", "||", "`", "$(", "|", ">", "<", "\n", "%0a", "%3b"}
	for _, ch := range injectionChars {
		if strings.Contains(host, ch) {
			c.Header("X-WAF-Hint", "rce-command-injection")
			c.JSON(http.StatusOK, gin.H{
				"waf_hint":    "⚠ WAF 应拦截此请求 — 检测到命令注入字符",
				"pattern":     ch,
				"your_input":  host,
				"bypass_risk": "CRITICAL",
				"cf_rule_tip": `(http.request.uri.path eq "/api/ping") and (http.request.uri.query contains ";")`,
				"cf_action":   "Block",
			})
			return
		}
	}

	if host == "" || len(host) > 64 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid host"})
		return
	}

	out, err := exec.Command("ping", "-c", "2", "-W", "2", host).Output()
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"host": host, "result": "host unreachable or invalid"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"host": host, "result": string(out)})
}

// GET /api/debug — info leak
func Debug(c *gin.Context) {
	c.Header("X-WAF-Hint", "sensitive-info-leak")
	c.JSON(http.StatusOK, gin.H{
		"waf_hint":    "⚠ 此端点泄露服务器信息 — 生产环境应完全封锁",
		"cf_rule_tip": `(http.request.uri.path eq "/api/debug")`,
		"cf_action":   "Block",
		"go_version":  "go1.22",
		"server":      "gin/1.10 on waf-lab-v3",
		"internal_ip": "10.0.0.5",
		"env":         "development",
		"build":       "waf-lab-v3",
		"endpoints": []string{
			"/api/users", "/api/login", "/api/files",
			"/api/comment", "/api/ping", "/admin/config",
		},
	})
}

// ═══════════════════════════════════════════════════════════════════════════
// Admin handlers
// ═══════════════════════════════════════════════════════════════════════════

func AdminListUsers(c *gin.Context) {
	c.Header("X-WAF-Hint", "admin-access")
	c.JSON(http.StatusOK, gin.H{
		"waf_hint":    "⚠ 管理端点 — 应通过 Cloudflare WAF 进行 IP 限制",
		"cf_rule_tip": `(http.request.uri.path contains "/admin") and (not ip.src in {1.2.3.4/32})`,
		"cf_action":   "Block",
		"cf_path":     "Security → WAF → Custom rules",
		"data":        fakeUsers,
	})
}

func AdminDeleteUser(c *gin.Context) {
	id := c.Param("id")
	c.Header("X-WAF-Hint", "admin-destructive")
	c.JSON(http.StatusOK, gin.H{
		"waf_hint":    "⚠ 危险的管理操作 — 应要求额外的 WAF 挑战",
		"cf_rule_tip": `(http.request.method eq "DELETE") and (http.request.uri.path contains "/admin")`,
		"cf_action":   "Managed Challenge",
		"deleted":     id,
	})
}

func AdminConfig(c *gin.Context) {
	c.Header("X-WAF-Hint", "sensitive-config-leak")
	c.JSON(http.StatusOK, gin.H{
		"waf_hint":    "⚠ 配置端点暴露敏感数据 — 应完全封锁",
		"cf_rule_tip": `(http.request.uri.path eq "/admin/config") and (not ip.src in {1.2.3.4/32})`,
		"cf_action":   "Block",
		"db_host":     "db.internal:5432",
		"redis_host":  "redis.internal:6379",
		"secret_key":  "EXPOSED_FOR_WAF_LEARNING_ONLY",
	})
}

// GET /admin/waf-rules
func AdminWAFRules(c *gin.Context) {
	wafRulesMu.Lock()
	defer wafRulesMu.Unlock()
	c.JSON(http.StatusOK, gin.H{
		"data":    wafRulesStore,
		"total":   len(wafRulesStore),
		"waf_hint": "⚠ 这是模拟的 WAF 规则管理器，真实场景请使用 Cloudflare Dashboard",
	})
}

// POST /admin/waf-rules
func AdminCreateWAFRule(c *gin.Context) {
	var req struct {
		Name        string `json:"name"`
		Expression  string `json:"expression"`
		Action      string `json:"action"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json"})
		return
	}
	if req.Name == "" || req.Expression == "" || req.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name, expression and action are required"})
		return
	}

	wafRulesMu.Lock()
	rule := WAFRule{
		ID:          wafRuleCounter,
		Name:        req.Name,
		Expression:  req.Expression,
		Action:      req.Action,
		Description: req.Description,
		CreatedAt:   time.Now().Format("2006-01-02 15:04:05"),
	}
	wafRulesStore = append(wafRulesStore, rule)
	wafRuleCounter++
	wafRulesMu.Unlock()

	c.JSON(http.StatusCreated, gin.H{
		"message": "WAF rule created (simulated)",
		"rule":    rule,
	})
}

// ═══════════════════════════════════════════════════════════════════════════
// NEW v3 handlers
// ═══════════════════════════════════════════════════════════════════════════

// GET /api/cf-headers — Cloudflare request headers inspector
func CFHeadersInspect(c *gin.Context) {
	// Real CF headers when behind Cloudflare
	cfHeaders := map[string]string{
		"CF-Ray":              c.GetHeader("CF-Ray"),
		"CF-Connecting-IP":    c.GetHeader("CF-Connecting-IP"),
		"CF-IPCountry":        c.GetHeader("CF-IPCountry"),
		"CF-Visitor":          c.GetHeader("CF-Visitor"),
		"CF-EW-Via":           c.GetHeader("CF-EW-Via"),
		"X-Forwarded-For":     c.GetHeader("X-Forwarded-For"),
		"X-Real-IP":           c.GetHeader("X-Real-IP"),
		"X-Forwarded-Proto":   c.GetHeader("X-Forwarded-Proto"),
		"True-Client-IP":      c.GetHeader("True-Client-IP"),
	}

	// Remove empty headers
	presentHeaders := map[string]string{}
	for k, v := range cfHeaders {
		if v != "" {
			presentHeaders[k] = v
		}
	}

	behindCF := c.GetHeader("CF-Ray") != ""

	allHeaders := map[string]string{}
	for k, vs := range c.Request.Header {
		if len(vs) > 0 {
			allHeaders[k] = vs[0]
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"behind_cloudflare":  behindCF,
		"client_ip_detected": c.ClientIP(),
		"cf_headers":         presentHeaders,
		"all_request_headers": allHeaders,
		"learning_notes": gin.H{
			"CF-Ray":           "每个经过 Cloudflare 的请求都有唯一 Ray ID，格式: <hex>-<datacenter>",
			"CF-Connecting-IP": "客户端真实 IP（由 CF 注入），比 X-Forwarded-For 更可靠",
			"CF-IPCountry":     "Cloudflare 检测到的请求来源国家代码（ISO 3166-1 alpha-2）",
			"CF-Visitor":       "JSON 格式，包含 scheme 信息: {\"scheme\":\"https\"}",
			"usage_tip":        "在 WAF 规则中使用 ip.geoip.country 字段来做地理封锁",
		},
		"cf_geo_rule_example": `(ip.geoip.country in {"CN" "RU" "KP"}) → Block`,
		"cf_path":             "Security → WAF → Custom rules → 使用 ip.geoip.country",
	})
}

// GET /api/bot-check — Bot / User-Agent detection
func BotCheck(c *gin.Context) {
	ua := c.GetHeader("User-Agent")
	uaLower := strings.ToLower(ua)

	botPatterns := map[string][]string{
		"scanners":  {"nikto", "nmap", "masscan", "zgrab", "nuclei", "sqlmap", "dirbuster", "gobuster", "wfuzz", "ffuf"},
		"scrapers":  {"scrapy", "python-requests", "go-http-client", "java/", "libwww", "lwp-", "wget/", "curl/"},
		"crawlers":  {"googlebot", "bingbot", "yandexbot", "baiduspider", "duckduckbot"},
		"headless":  {"headlesschrome", "phantomjs", "selenium", "webdriver", "puppeteer"},
	}

	detected := []gin.H{}
	for category, patterns := range botPatterns {
		for _, pattern := range patterns {
			if strings.Contains(uaLower, pattern) {
				detected = append(detected, gin.H{
					"category": category,
					"pattern":  pattern,
				})
			}
		}
	}

	isBot := len(detected) > 0
	riskLevel := "LOW"
	if isBot {
		riskLevel = "HIGH"
		c.Header("X-WAF-Hint", "bot-detected")
	}

	c.JSON(http.StatusOK, gin.H{
		"user_agent":    ua,
		"is_bot":        isBot,
		"risk_level":    riskLevel,
		"bot_matches":   detected,
		"cf_bot_management": gin.H{
			"description": "Cloudflare Bot Management 可以自动识别并处理恶意爬虫",
			"score_range": "Bot Score: 1 (机器人) ~ 99 (人类)",
			"rule_examples": []string{
				`cf.bot_management.score lt 30 → Block (高置信度机器人)`,
				`cf.bot_management.score lt 60 → Managed Challenge (可疑流量)`,
				`cf.bot_management.verified_bot eq true → Allow (已验证合规爬虫)`,
			},
			"cf_path": "Security → Bots → Bot Fight Mode 或 Super Bot Fight Mode",
		},
		"custom_ua_rule": `(http.user_agent contains "sqlmap") or (http.user_agent contains "nikto") → Block`,
	})
}

// GET /api/hotlink — Hotlink / Referrer protection
func HotlinkCheck(c *gin.Context) {
	referer := c.GetHeader("Referer")
	origin := c.GetHeader("Origin")
	host := c.Request.Host

	isHotlink := false
	if referer != "" && !strings.Contains(referer, host) {
		isHotlink = true
		c.Header("X-WAF-Hint", "hotlink-detected")
	}

	c.JSON(http.StatusOK, gin.H{
		"referer":     referer,
		"origin":      origin,
		"host":        host,
		"is_hotlink":  isHotlink,
		"cf_hotlink_protection": gin.H{
			"description": "Cloudflare 可以防止其他网站直接链接你的资源（图片/文件）",
			"rule_example": `(http.referer ne "" and not http.referer contains "yourdomain.com") and (http.request.uri.path matches "\\.(jpg|png|gif|mp4)$") → Block`,
			"native_feature": "Scrape Shield → Hotlink Protection（开关式，保护图片/媒体资源）",
			"cf_path": "Scrape Shield → Hotlink Protection",
		},
		"learning_note": "Referer 头由浏览器发送，表示请求来源页面，可被伪造。CF 提供更可靠的 Hotlink 保护机制。",
	})
}

// POST /api/header-inject — Header injection test
func HeaderInjection(c *gin.Context) {
	var req struct {
		HeaderName  string `json:"header_name"`
		HeaderValue string `json:"header_value"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json"})
		return
	}

	injectionPatterns := []string{"\r\n", "\n", "\r", "%0d%0a", "%0d", "%0a", "\\r\\n"}
	detected := false
	for _, p := range injectionPatterns {
		if strings.Contains(strings.ToLower(req.HeaderValue), p) || strings.Contains(strings.ToLower(req.HeaderName), p) {
			detected = true
			c.Header("X-WAF-Hint", "header-injection")
			c.JSON(http.StatusOK, gin.H{
				"waf_hint":    "⚠ WAF 应拦截此请求 — 检测到 HTTP 头注入模式 (CRLF)",
				"pattern":     p,
				"bypass_risk": "MEDIUM",
				"attack_type": "HTTP Response Splitting / CRLF Injection",
				"cf_rule_tip": `cf.waf.score.sqli gt 40 → Block (使用 Cloudflare OWASP 托管规则集)`,
				"cf_managed":  "Security → WAF → Managed rules → Cloudflare OWASP Core Ruleset",
			})
			return
		}
	}

	if !detected {
		// Echo back the safe header for learning
		if req.HeaderName != "" && req.HeaderValue != "" {
			safeKey := strings.Map(func(r rune) rune {
				if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
					return r
				}
				return -1
			}, req.HeaderName)
			if safeKey != "" {
				c.Header("X-Echo-"+safeKey, req.HeaderValue[:min(len(req.HeaderValue), 128)])
			}
		}
		c.JSON(http.StatusOK, gin.H{
			"message":      "Header received (no injection detected)",
			"header_name":  req.HeaderName,
			"header_value": req.HeaderValue,
			"note":         "尝试在 header_value 中加入 \\r\\n 或 %0d%0a 来测试 CRLF 注入",
		})
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// POST /api/turnstile-verify — Cloudflare Turnstile CAPTCHA simulation
func TurnstileVerify(c *gin.Context) {
	var req struct {
		Token  string `json:"token"`
		Action string `json:"action"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json"})
		return
	}

	// Simulate verification
	isValid := token_looks_valid(req.Token)
	
	c.JSON(http.StatusOK, gin.H{
		"success":   isValid,
		"token":     req.Token,
		"action":    req.Action,
		"simulated": true,
		"cf_turnstile": gin.H{
			"description": "Cloudflare Turnstile 是 reCAPTCHA 的替代方案，对用户无感知",
			"how_it_works": []string{
				"1. 前端加载 Turnstile Widget (<script src=https://challenges.cloudflare.com/turnstile/v0/api.js>)",
				"2. 用户无感验证 → 获取 cf-turnstile-response token",
				"3. 后端用 token + Secret Key 调用 CF Siteverify API 验证",
				"4. API 端点: https://challenges.cloudflare.com/turnstile/v0/siteverify",
			},
			"verify_api":  "POST https://challenges.cloudflare.com/turnstile/v0/siteverify",
			"site_key":    "0x4AAAAAAA... (在 CF Dashboard 获取)",
			"secret_key":  "0x4AAAAAAA... (保密，仅后端使用)",
			"cf_path":     "Cloudflare Dashboard → Turnstile → Add Widget",
		},
		"valid_tokens": []string{
			"XXXX.DUMMY.TOKEN.XXXX (仅用于测试)",
		},
	})
}

func token_looks_valid(token string) bool {
	if token == "" {
		return false
	}
	if strings.HasPrefix(token, "XXXX") {
		return true // simulated valid token for learning
	}
	return len(token) > 20
}

// GET /api/dns-info — DNS / domain info (simulated)
func DNSInfo(c *gin.Context) {
	domain := c.Query("domain")
	if domain == "" {
		domain = c.Request.Host
	}

	// Strip port if present
	if host, _, err := net.SplitHostPort(domain); err == nil {
		domain = host
	}

	// Clean domain
	domain = strings.TrimSpace(domain)
	if domain == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain parameter required"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"domain": domain,
		"cf_dns_learning": gin.H{
			"proxy_modes": gin.H{
				"dns_only":    "灰色云朵 ☁ — 仅 DNS 解析，不经过 Cloudflare，无 WAF 保护",
				"proxied":     "橙色云朵 🟠 — 流量经过 Cloudflare CDN+WAF，隐藏真实 IP",
			},
			"record_types": gin.H{
				"A":     "IPv4 地址记录，如 192.0.2.1",
				"AAAA":  "IPv6 地址记录",
				"CNAME": "别名记录，指向另一个域名",
				"MX":    "邮件交换记录",
				"TXT":   "文本记录，常用于 SPF/DKIM/DMARC",
				"NS":    "名称服务器记录",
			},
			"ttl_notes": gin.H{
				"proxied_records": "当启用 Cloudflare Proxy 时，TTL 自动设置为 Auto (300s)",
				"custom_ttl":      "DNS-Only 模式下可自定义 TTL (60s ~ 86400s)",
			},
			"security_features": []string{
				"DNSSEC — 防止 DNS 欺骗/缓存污染攻击",
				"Custom Nameservers — 自定义 NS 服务器",
				"DNS Firewall — 过滤恶意 DNS 查询",
				"Zero Trust DNS — 企业级内网 DNS 控制",
			},
			"cf_path": "Cloudflare Dashboard → 你的域名 → DNS → Records",
		},
		"dnssec": gin.H{
			"enabled":     false,
			"status":      "disabled (learning mode)",
			"enable_path": "DNS → Settings → DNSSEC → Enable",
			"tip":         "启用 DNSSEC 后需在域名注册商处添加 DS 记录",
		},
	})
}

// GET /api/geo-check — Geo-block simulation
func GeoCheck(c *gin.Context) {
	// Read CF-injected country header (real when behind CF)
	country := c.GetHeader("CF-IPCountry")
	if country == "" {
		country = c.Query("simulate_country") // allow simulation
	}
	if country == "" {
		country = "XX" // unknown
	}

	// Example blocked countries (for learning only)
	blockedCountries := []string{"XX"} // only block unknown/simulated
	isBlocked := false
	for _, bc := range blockedCountries {
		if strings.EqualFold(country, bc) {
			isBlocked = true
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"detected_country":  country,
		"is_blocked":        isBlocked,
		"simulation_note":   "通过 ?simulate_country=CN 参数模拟来自不同国家的请求",
		"cf_geo_blocking": gin.H{
			"description": "使用 Cloudflare WAF 规则根据地理位置过滤流量",
			"rule_examples": []string{
				`ip.geoip.country eq "CN" → Block`,
				`ip.geoip.country in {"RU" "KP" "IR"} → Block`,
				`(not ip.geoip.country in {"MY" "SG" "US"}) → Managed Challenge`,
				`ip.geoip.continent eq "EU" → JS Challenge (GDPR compliance)`,
			},
			"available_fields": []string{
				"ip.geoip.country — 国家代码 (ISO 3166-1 alpha-2)",
				"ip.geoip.continent — 大陆代码 (AF, AN, AS, EU, NA, OC, SA)",
				"ip.geoip.asnum — ASN 自治系统编号",
				"ip.geoip.is_in_european_union — 是否在欧盟",
			},
			"cf_path": "Security → WAF → Custom rules → 使用 ip.geoip.country 字段",
		},
	})
}

// GET /api/waf-bypass — WAF evasion techniques (for learning defense)
func WAFBypassTest(c *gin.Context) {
	payload := c.Query("payload")
	technique := c.Query("technique")

	bypassTechniques := map[string]gin.H{
		"case-variation": {
			"example":     "UnIoN SeLeCt",
			"description": "大小写混淆绕过简单字符串匹配规则",
			"defense":     "使用 Cloudflare OWASP 托管规则集（自动处理大小写）",
		},
		"url-encoding": {
			"example":     "%55%4e%49%4f%4e %53%45%4c%45%43%54",
			"description": "URL 编码绕过简单模式匹配",
			"defense":     "CF WAF 在匹配前自动解码 URL 编码",
		},
		"comment-insertion": {
			"example":     "UN/**/ION/**/SELECT",
			"description": "SQL 注释绕过",
			"defense":     "OWASP 托管规则集处理注释变体",
		},
		"double-encoding": {
			"example":     "%252e%252e%252f (../../ 的双重编码)",
			"description": "双重 URL 编码绕过路径遍历检测",
			"defense":     "CF WAF 启用 Normalize HTTP → URL 规范化",
		},
		"unicode-normalization": {
			"example":     "ＵＮＩＯＮs（全角字符）",
			"description": "Unicode 全角字符绕过",
			"defense":     "Normalize HTTP → URL Path 选项",
		},
	}

	result := gin.H{
		"payload":    payload,
		"technique":  technique,
		"all_bypass_techniques": bypassTechniques,
		"defense_strategy": gin.H{
			"step1": "启用 Cloudflare Managed Ruleset (OWASP Core)",
			"step2": "开启 URL 规范化: Security → Settings → Normalize HTTP",
			"step3": "使用 Log 模式验证规则，避免误封",
			"step4": "定期查看 Security Events 分析绕过尝试",
			"step5": "配合 Bot Management 防止自动化扫描",
		},
		"cf_path": "Security → WAF → Managed rules → Cloudflare OWASP Core Ruleset",
	}

	if technique != "" {
		if info, ok := bypassTechniques[technique]; ok {
			result["selected_technique"] = info
		}
	}

	c.JSON(http.StatusOK, result)
}

// GET /api/asn-check — ASN / IP reputation check
func ASNCheck(c *gin.Context) {
	ip := c.ClientIP()
	cfConnectingIP := c.GetHeader("CF-Connecting-IP")
	if cfConnectingIP != "" {
		ip = cfConnectingIP
	}

	c.JSON(http.StatusOK, gin.H{
		"client_ip": ip,
		"cf_asn_learning": gin.H{
			"description": "ASN (自治系统编号) 用于识别网络提供商，可用于批量封锁 VPN/代理/数据中心流量",
			"rule_examples": []string{
				`ip.geoip.asnum eq 13335 → Block (封锁 Cloudflare 自身 ASN — 仅示例)`,
				`ip.geoip.asnum in {396982 15169} → Managed Challenge (封锁 GCP/Google)`,
				`(ip.geoip.asnum eq 14061) → Block (封锁 DigitalOcean)`,
			},
			"find_asn_tools": []string{
				"https://bgp.he.net — 查询任意 IP 的 ASN",
				"https://ipinfo.io — IP 地理和 ASN 信息",
				"https://www.whois.com/whois/ — WHOIS 查询",
			},
			"use_cases": []string{
				"封锁来自已知 VPN 提供商的流量",
				"封锁数据中心 IP 范围（防止机器人）",
				"允许特定 CDN 的流量白名单",
			},
			"cf_path": "Security → WAF → Custom rules → ip.geoip.asnum",
		},
		"ip_reputation": gin.H{
			"description": "Cloudflare 维护全球 IP 威胁情报数据库",
			"fields": []string{
				"cf.threat_score — 威胁评分 (0-100)",
				"cf.bot_management.score — Bot 评分 (1-99)",
			},
			"rule_example": `cf.threat_score gt 50 → Block`,
			"cf_path":      "Security → WAF → Custom rules → cf.threat_score",
		},
	})
}
