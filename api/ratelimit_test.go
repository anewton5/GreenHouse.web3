package api

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRateLimiter_AllowsBurstThenBlocks(t *testing.T) {
	rl := newWalletRateLimiter(60, 3)

	assert.True(t, rl.Allow("wallet-a"))
	assert.True(t, rl.Allow("wallet-a"))
	assert.True(t, rl.Allow("wallet-a"))
	assert.False(t, rl.Allow("wallet-a"))
}

func TestRateLimiter_ResetsAfterWindow(t *testing.T) {
	rl := newWalletRateLimiter(60, 2)

	assert.True(t, rl.Allow("wallet-a"))
	assert.True(t, rl.Allow("wallet-a"))
	assert.False(t, rl.Allow("wallet-a"))

	rl.mu.Lock()
	bucket, ok := rl.buckets["wallet-a"]
	require.True(t, ok)
	bucket.lastRefill = time.Now().Add(-1 * time.Minute)
	rl.mu.Unlock()

	assert.True(t, rl.Allow("wallet-a"))
}

func TestRateLimiter_PerWalletIsolation(t *testing.T) {
	rl := newWalletRateLimiter(60, 1)

	assert.True(t, rl.Allow("wallet-a"))
	assert.False(t, rl.Allow("wallet-a"))

	// Wallet B has its own independent bucket and should not be affected by A.
	assert.True(t, rl.Allow("wallet-b"))
}
