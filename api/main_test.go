package api

import (
	"os"
	"testing"
)

// TestMain raises the process-wide IP rate limiters' capacity before running
// this package's test suite. globalRateLimiter/authRateLimiter are
// package-level singletons (by design, for production request throttling)
// that persist across every test in this package's single test binary run.
// No test in this package intentionally exercises their HTTP-level 429
// behavior (TestRateLimiter_* in ratelimit_test.go tests the separate
// per-wallet limiter directly, not through HTTP) — so without this override,
// the cumulative number of HTTP requests issued by the full suite against
// the same synthetic client IP can exceed the production write-request
// budget (100/min) well within the test run's sub-second wall-clock time,
// causing unrelated tests to fail with unexpected 429s.
func TestMain(m *testing.M) {
	globalRateLimiter = &ipRateLimiter{
		windows:  make(map[string][]int64),
		readMax:  1_000_000,
		writeMax: 1_000_000,
	}
	authRateLimiter = &ipRateLimiter{
		windows:  make(map[string][]int64),
		readMax:  1_000_000,
		writeMax: 1_000_000,
	}
	os.Exit(m.Run())
}
