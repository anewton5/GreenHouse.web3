package api

import (
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// tokenBucket tracks one wallet's currently available request budget.
type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

// rateLimiter is a per-wallet token bucket limiter used for sensitive
// compliance/reporting endpoints.
type rateLimiter struct {
	mu         sync.Mutex
	buckets    map[string]*tokenBucket
	ratePerMin int
	burst      int
}

func newWalletRateLimiter(ratePerMin, burst int) *rateLimiter {
	if ratePerMin <= 0 {
		ratePerMin = 60
	}
	if burst <= 0 {
		burst = ratePerMin
	}
	return &rateLimiter{
		buckets:    make(map[string]*tokenBucket),
		ratePerMin: ratePerMin,
		burst:      burst,
	}
}

func newWalletRateLimiterFromEnv() *rateLimiter {
	ratePerMin := 60
	if raw := os.Getenv("GREENHOUSE_RATE_LIMIT_PER_MIN"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			ratePerMin = n
		}
	}
	return newWalletRateLimiter(ratePerMin, ratePerMin)
}

// Allow consumes one token for key and reports whether the request is allowed.
func (rl *rateLimiter) Allow(key string) bool {
	if key == "" {
		return true
	}

	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &tokenBucket{
			tokens:     float64(rl.burst - 1),
			lastRefill: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastRefill).Minutes()
	if elapsed > 0 {
		b.tokens += elapsed * float64(rl.ratePerMin)
		if b.tokens > float64(rl.burst) {
			b.tokens = float64(rl.burst)
		}
		b.lastRefill = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

// rateLimit enforces per-wallet request budgets on sensitive routes.
func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.walletRateLimiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		walletKey := walletFromCtx(r)
		if !s.walletRateLimiter.Allow(walletKey) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}
