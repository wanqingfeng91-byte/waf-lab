package main

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// ─── Token Bucket per IP ───────────────────────────────────────────────────

type bucket struct {
	tokens    float64
	lastRefil time.Time
	mu        sync.Mutex
}

type RateLimiter struct {
	buckets  map[string]*bucket
	mu       sync.RWMutex
	rate     float64 // tokens per second
	capacity float64 // max burst
}

func NewRateLimiter(reqPerMin int, burst int) *RateLimiter {
	rl := &RateLimiter{
		buckets:  make(map[string]*bucket),
		rate:     float64(reqPerMin) / 60.0,
		capacity: float64(burst),
	}
	// cleanup goroutine
	go func() {
		for range time.Tick(5 * time.Minute) {
			rl.mu.Lock()
			for ip, b := range rl.buckets {
				b.mu.Lock()
				if time.Since(b.lastRefil) > 10*time.Minute {
					delete(rl.buckets, ip)
				}
				b.mu.Unlock()
			}
			rl.mu.Unlock()
		}
	}()
	return rl
}

func (rl *RateLimiter) Allow(ip string) (bool, float64) {
	rl.mu.Lock()
	b, ok := rl.buckets[ip]
	if !ok {
		b = &bucket{tokens: rl.capacity, lastRefil: time.Now()}
		rl.buckets[ip] = b
	}
	rl.mu.Unlock()

	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(b.lastRefil).Seconds()
	b.tokens += elapsed * rl.rate
	if b.tokens > rl.capacity {
		b.tokens = rl.capacity
	}
	b.lastRefil = now

	if b.tokens >= 1 {
		b.tokens--
		return true, b.tokens
	}
	return false, 0
}

// ─── Rate limiters for different endpoints ────────────────────────────────

var (
	loginLimiter  = NewRateLimiter(5, 5)   // 5 req/min, burst 5  — login brute-force
	apiLimiter    = NewRateLimiter(30, 10)  // 30 req/min, burst 10 — general API
	searchLimiter = NewRateLimiter(10, 3)   // 10 req/min, burst 3  — search/scraping
)

// ─── Middleware factory ────────────────────────────────────────────────────

func RateLimit(rl *RateLimiter, limitName string, reqPerMin int) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()
		ok, remaining := rl.Allow(ip)

		c.Header("X-RateLimit-Limit", strconv.Itoa(reqPerMin))
		c.Header("X-RateLimit-Remaining", strconv.Itoa(int(remaining)))
		c.Header("X-RateLimit-Policy", limitName)

		if !ok {
			c.Header("Retry-After", "60")
			c.JSON(http.StatusTooManyRequests, gin.H{
				"error":       "rate limit exceeded",
				"limit_name":  limitName,
				"limit":       reqPerMin,
				"retry_after": "60s",
				"waf_hint":    "⚠ 速率限制已触发 — 这正是 Cloudflare Rate Limiting 规则应拦截的场景",
				"cf_rule_tip": "Cloudflare → Security → WAF → Rate limiting rules\n→ If: URI Path matches /api/login\n→ Requests: 5 per 60 seconds (same IP)\n→ Action: Block (duration: 10 min)",
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

// ─── Rate limit test handlers ─────────────────────────────────────────────

// BruteForceLogin — 专门用于演示暴力破解场景
func BruteForceLogin(c *gin.Context) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json"})
		return
	}
	// Always fail except correct creds — to encourage repeated attempts
	if req.Username == "admin" && req.Password == "admin123" {
		c.JSON(http.StatusOK, gin.H{
			"token":   "eyJhbGciOiJIUzI1NiJ9.fake-jwt-token",
			"message": "login success",
		})
		return
	}
	c.JSON(http.StatusUnauthorized, gin.H{
		"error":   "invalid credentials",
		"attempt": "keep trying... (rate limit will kick in soon)",
	})
}

// SearchScrape — 模拟爬虫/数据抓取场景
func SearchScrape(c *gin.Context) {
	q := c.Query("q")
	if q == "" {
		q = "(empty)"
	}
	c.JSON(http.StatusOK, gin.H{
		"query":   q,
		"results": []string{"result 1", "result 2", "result 3"},
		"page":    c.DefaultQuery("page", "1"),
		"note":    "此端点模拟搜索/数据抓取，频繁请求会触发速率限制",
	})
}

// RateLimitStatus — 查询当前 IP 的限流状态
func RateLimitStatus(c *gin.Context) {
	ip := c.ClientIP()

	loginOk, loginRemain := loginLimiter.Allow(ip)
	// refund the token we just consumed
	if loginOk {
		loginLimiter.buckets[ip].mu.Lock()
		loginLimiter.buckets[ip].tokens++
		loginLimiter.buckets[ip].mu.Unlock()
	}

	c.JSON(http.StatusOK, gin.H{
		"your_ip": ip,
		"limits": []gin.H{
			{
				"endpoint":        "/api/brute-login",
				"limit":           "5 req/min",
				"remaining_approx": int(loginRemain),
				"cf_rule": "If URI Path eq /api/brute-login AND same IP → 5 req/60s → Block",
			},
			{
				"endpoint": "/api/search",
				"limit":    "10 req/min",
				"cf_rule":  "If URI Path eq /api/search AND same IP → 10 req/60s → Challenge",
			},
			{
				"endpoint": "/api/*",
				"limit":    "30 req/min",
				"cf_rule":  "If URI Path starts_with /api → 30 req/60s → Block",
			},
		},
		"tip": "用前端「压力测试」按钮快速发送多次请求来触发限流",
	})
}

