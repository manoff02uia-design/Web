package webguard

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"encoding/json"
)

func VerifyTurnstile(ctx context.Context, secret, token, remoteIP string) bool {
	if secret == "" || token == "" || len(token) > 2048 { return false }
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	form := url.Values{"secret": {secret}, "response": {token}}
	if net.ParseIP(remoteIP) != nil { form.Set("remoteip", remoteIP) }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"https://challenges.cloudflare.com/turnstile/v0/siteverify",
		strings.NewReader(form.Encode()))
	if err != nil { return false }
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 4*time.Second}
	resp, err := client.Do(req)
	if err != nil { return false }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { return false }
	var result struct { Success bool `json:"success"` }
	if json.NewDecoder(resp.Body).Decode(&result) != nil { return false }
	return result.Success
}
