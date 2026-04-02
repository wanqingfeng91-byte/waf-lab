package main

import (
	"log"
	"net/http"
	"os"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	r := gin.Default()

	r.Use(cors.New(cors.Config{
		AllowAllOrigins: true,
		AllowMethods:    []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:    []string{"*"},
		ExposeHeaders: []string{
			"X-WAF-Rule", "X-Request-ID",
			"X-RateLimit-Limit", "X-RateLimit-Remaining",
			"X-WAF-Hint", "X-CF-Ray-Sim",
		},
	}))

	r.Use(RequestLogger())

	// Frontend
	r.StaticFile("/", "./frontend/index.html")
	r.Static("/static", "./frontend/static")

	// ── Health ────────────────────────────────────────────────────────────
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":  "ok",
			"service": "waf-lab-backend",
			"version": "v3",
		})
	})

	// ── API group ─────────────────────────────────────────────────────────
	api := r.Group("/api")
	{
		// ── Injection attacks ──────────────────────────────────────────
		api.GET("/users", GetUsers)
		api.POST("/login", Login)
		api.GET("/files", ReadFile)
		api.POST("/comment", PostComment)
		api.GET("/comments", GetComments)
		api.GET("/ping", Ping)

		// ── Info leak / debug ──────────────────────────────────────────
		api.GET("/debug", Debug)

		// ── Rate limit test endpoints ──────────────────────────────────
		api.POST("/brute-login", RateLimit(loginLimiter, "login-5rpm", 5), BruteForceLogin)
		api.GET("/search", RateLimit(searchLimiter, "search-10rpm", 10), SearchScrape)
		api.GET("/rate-status", RateLimitStatus)

		// ── NEW v3: Cloudflare Headers inspector ───────────────────────
		api.GET("/cf-headers", CFHeadersInspect)

		// ── NEW v3: Bot / User-Agent detection ────────────────────────
		api.GET("/bot-check", BotCheck)

		// ── NEW v3: Hotlink / Referrer protection test ─────────────────
		api.GET("/hotlink", HotlinkCheck)

		// ── NEW v3: Header injection test ─────────────────────────────
		api.POST("/header-inject", HeaderInjection)

		// ── NEW v3: Turnstile CAPTCHA simulation ───────────────────────
		api.POST("/turnstile-verify", TurnstileVerify)

		// ── NEW v3: DNS / domain info (simulated) ─────────────────────
		api.GET("/dns-info", DNSInfo)

		// ── NEW v3: Geo-block simulation ───────────────────────────────
		api.GET("/geo-check", GeoCheck)

		// ── NEW v3: Firewall bypass test (WAF evasion patterns) ────────
		api.GET("/waf-bypass", WAFBypassTest)

		// ── NEW v3: Country/ASN access control simulation ──────────────
		api.GET("/asn-check", ASNCheck)
	}

	// ── Admin group ───────────────────────────────────────────────────────
	admin := r.Group("/admin")
	{
		admin.GET("/users", AdminListUsers)
		admin.DELETE("/users/:id", AdminDeleteUser)
		admin.GET("/config", AdminConfig)
		// NEW v3: WAF rules manager simulation
		admin.GET("/waf-rules", AdminWAFRules)
		admin.POST("/waf-rules", AdminCreateWAFRule)
	}

	log.Printf("WAF Lab v3 backend running on :%s", port)
	r.Run(":" + port)
}
