package api

// Tests for Privacy Layer Implementation Plan, Phase A2 — claims endpoint
// hardening. Only the wallet itself, an admin, or an active counterparty
// (trade/RFQ relationship) may read another wallet's effective claims.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gonetwork"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newClaimsAccessTestServer(t *testing.T) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	t.Setenv("GREENHOUSE_ADMIN_WALLET_KEYS", "admin-wallet")

	bc := gonetwork.NewBlockchain(context.Background(), "claims-access-test")
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	bc.OperatorKeyProvider = gonetwork.NewLocalKeyProvider(operatorKey)

	bc.Credentials["target-wallet"] = &gonetwork.CredentialAttestation{
		WalletPublicKey: "target-wallet",
		InvestorClass:   gonetwork.InvestorClassProfessional,
		KYCStatus:       gonetwork.KYCStatusVerified,
		Jurisdiction:    "GB",
		ExpiresAt:       9999999999,
	}

	return NewServer(bc, ":0")
}

func getClaims(t *testing.T, server *Server, callerKey, targetWallet string) *httptest.ResponseRecorder {
	t.Helper()
	token, err := server.issueJWT(callerKey)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/v1/claims/"+targetWallet, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)
	return rec
}

func TestHandleListClaims_Self_Allowed(t *testing.T) {
	server := newClaimsAccessTestServer(t)
	rec := getClaims(t, server, "target-wallet", "target-wallet")
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestHandleListClaims_Admin_Allowed(t *testing.T) {
	server := newClaimsAccessTestServer(t)
	rec := getClaims(t, server, "admin-wallet", "target-wallet")
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestHandleListClaims_UnrelatedThirdParty_Forbidden(t *testing.T) {
	server := newClaimsAccessTestServer(t)
	rec := getClaims(t, server, "unrelated-wallet", "target-wallet")
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestHandleListClaims_ActiveCounterparty_Allowed(t *testing.T) {
	server := newClaimsAccessTestServer(t)
	server.bc.Trades = append(server.bc.Trades, gonetwork.Trade{
		ID:         "trade-1",
		AssetID:    "ASSET-1",
		BuyerID:    "counterparty-wallet",
		SellerID:   "target-wallet",
		Price:      100,
		Quantity:   1,
		Currency:   "EUR",
		ExecutedAt: 1,
	})
	rec := getClaims(t, server, "counterparty-wallet", "target-wallet")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		WalletKey string `json:"wallet_key"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	assert.Equal(t, "target-wallet", resp.WalletKey)
}

// TestHandleListClaims_ZKBackedClaim_MarksVerificationZK verifies the Phase
// B5 data-model fix: a claim issued via NewClaimWithCommitment (CommitmentHash
// set, no plaintext Data) is marked "verification":"zk" in the response so
// API consumers can distinguish it from legacy plaintext claims, and no
// "data" field is ever present for it.
func TestHandleListClaims_ZKBackedClaim_MarksVerificationZK(t *testing.T) {
	server := newClaimsAccessTestServer(t)
	issuerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	claim, err := gonetwork.NewClaimWithCommitment(gonetwork.ClaimTopicKYC, "target-wallet", "deadbeef", 30, issuerKey)
	require.NoError(t, err)
	server.bc.Claims["target-wallet"] = []*gonetwork.Claim{claim}

	rec := getClaims(t, server, "target-wallet", "target-wallet")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		Claims []map[string]any `json:"claims"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

	var found bool
	for _, c := range resp.Claims {
		if c["commitment_hash"] == "deadbeef" {
			found = true
			assert.Equal(t, "zk", c["verification"])
			assert.NotContains(t, c, "data")
		}
	}
	assert.True(t, found, "expected the ZK-backed claim to be present in the response")
}
