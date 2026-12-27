// Package webguard provides a small, process-local HTTP guard.
// Put a CDN/WAF in front of the origin for volumetric protection.
package webguard

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bucket struct { tokens float64; updated time.Time }
type Guard struct {
	mu sync.Mutex
	clients map[string]*bucket
	global bucket
	RatePerSecond float64
	Burst float64
	GlobalRatePerSecond float64
	GlobalBurst float64
	MaxClients int
	MaxPathLength int
}

func New() *Guard {
	now := time.Now()
	return &Guard{
		clients: make(map[string]*bucket),
		global: bucket{tokens: 1000, updated: now},
		RatePerSecond: 8, Burst: 24,
		GlobalRatePerSecond: 500, GlobalBurst: 1000,
		MaxClients: 50000, MaxPathLength: 2048,
	}
}

func take(b *bucket, rate, burst float64, now time.Time) bool {
	elapsed := now.Sub(b.updated).Seconds()
	if elapsed > 0 { b.tokens += elapsed * rate }
	if b.tokens > burst { b.tokens = burst }
	b.updated = now
	if b.tokens < 1 { return false }
	b.tokens--
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil { host = r.RemoteAddr }
	if net.ParseIP(host) == nil { return "unknown" }
	// Do not trust X-Forwarded-For here. Configure a trusted-proxy parser
	// explicitly at the edge if you need the original client address.
	return host
}

func (g *Guard) allow(key string) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !take(&g.global, g.GlobalRatePerSecond, g.GlobalBurst, now) { return false }
	b := g.clients[key]
	if b == nil {
		if len(g.clients) >= g.MaxClients {
			for k, v := range g.clients {
				if now.Sub(v.updated) > 2*time.Minute { delete(g.clients, k) }
			}
		}
		if len(g.clients) >= g.MaxClients { return false }
		b = &bucket{tokens: g.Burst, updated: now}
		g.clients[key] = b
	}
	return take(b, g.RatePerSecond, g.Burst, now)
}

func (g *Guard) Middleware(next http.Handler) http.Handler {
	blocked := []string{"/.git", "/.env", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/.svn"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		maxPath := g.MaxPathLength
		if maxPath <= 0 { maxPath = 2048 }
		path := r.URL.EscapedPath()
		if len(path) > maxPath {
			http.Error(w, "not found", http.StatusNotFound); return
		}
		lower := strings.ToLower(path)
		for _, prefix := range blocked {
			if strings.HasPrefix(lower, prefix) {
				http.NotFound(w, r); return
			}
		}
		if !g.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "2")
			http.Error(w, "rate limited", http.StatusTooManyRequests); return
		}
		next.ServeHTTP(w, r)
	})
}
