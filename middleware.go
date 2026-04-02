package main

import (
	"fmt"
	"log"
	"time"

	"github.com/gin-gonic/gin"
)

// RequestLogger logs every request in a structured format.
func RequestLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		latency := time.Since(start)

		cfRay := c.GetHeader("CF-RAY")
		cfIP := c.GetHeader("CF-Connecting-IP")
		if cfRay == "" {
			cfRay = "-"
		}
		if cfIP == "" {
			cfIP = c.ClientIP()
		}

		log.Printf("[WAF-LAB] %s | %3d | %10v | %-7s %-40s | CF-Ray: %-20s | IP: %s",
			start.Format("15:04:05"),
			c.Writer.Status(),
			latency,
			c.Request.Method,
			c.Request.RequestURI,
			cfRay,
			cfIP,
		)
		_ = fmt.Sprintf("") // keep fmt import
	}
}
