package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gonetwork"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDealCommitmentEndpoints_SealSerializedAmounts(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "deal-confidentiality-test")
	nodeKey, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = nodeKey

	issuerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	deal, err := gonetwork.NewDeal(issuerKey, "ASSET-C6", "", 500_000, 0.2, 30)
	require.NoError(t, err)
	bc.Deals[deal.ID] = deal

	server := NewServer(bc, ":0")
	token, err := server.issueJWT(base64.StdEncoding.EncodeToString(issuerKey.Public().Bytes()))
	require.NoError(t, err)

	anchorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	anchorWallet := base64.StdEncoding.EncodeToString(anchorKey.Public().Bytes())
	registry, err := gonetwork.NewMockIdentityRegistry()
	require.NoError(t, err)
	credential, err := registry.IssueCredential(anchorWallet, gonetwork.InvestorClassProfessional, "DE", 365)
	require.NoError(t, err)
	anchor, err := gonetwork.NewDealAnchor(anchorKey, deal.ID, 100_000, "EUR", credential)
	require.NoError(t, err)
	anchorBody, err := json.Marshal(map[string]any{
		"anchor_wallet_key":      anchor.AnchorWalletKey,
		"commitment_amount":      anchor.CommitmentAmount,
		"currency":               anchor.Currency,
		"committed_at":           anchor.CommittedAt,
		"anchor_signature":       base64.StdEncoding.EncodeToString(anchor.AnchorSignature),
		"credential_attestation": anchor.CredentialAttestation,
	})
	require.NoError(t, err)
	anchorReq := httptest.NewRequest(http.MethodPost, "/v1/deals/"+deal.ID+"/anchor", bytes.NewReader(anchorBody))
	anchorReq.Header.Set("Authorization", "Bearer "+token)
	anchorRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(anchorRec, anchorReq)
	require.Equal(t, http.StatusOK, anchorRec.Code)
	require.NotNil(t, deal.Anchor)
	require.NotNil(t, deal.Anchor.Envelope)
	assert.InDelta(t, 100_000.0, deal.Anchor.CommitmentAmount, 1e-9)
	var anchorResponse struct {
		Anchor struct {
			CommitmentAmount float64                `json:"commitment_amount"`
			Envelope         *gonetwork.RFQEnvelope `json:"envelope"`
		} `json:"anchor"`
	}
	require.NoError(t, json.NewDecoder(anchorRec.Body).Decode(&anchorResponse))
	assert.Zero(t, anchorResponse.Anchor.CommitmentAmount)
	assert.NotNil(t, anchorResponse.Anchor.Envelope)

	investorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	commitment, err := gonetwork.NewDealCommitment(investorKey, deal.ID, 50_000, "EUR")
	require.NoError(t, err)
	commitmentBody, err := json.Marshal(map[string]any{
		"investor_key":      commitment.InvestorKey,
		"commitment_amount": commitment.CommitmentAmount,
		"currency":          commitment.Currency,
		"committed_at":      commitment.CommittedAt,
		"signature":         base64.StdEncoding.EncodeToString(commitment.Signature),
	})
	require.NoError(t, err)
	commitmentReq := httptest.NewRequest(http.MethodPost, "/v1/deals/"+deal.ID+"/commit", bytes.NewReader(commitmentBody))
	commitmentReq.Header.Set("Authorization", "Bearer "+token)
	commitmentRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(commitmentRec, commitmentReq)
	require.Equal(t, http.StatusOK, commitmentRec.Code)
	require.Len(t, deal.CoInvestors, 1)
	require.NotNil(t, deal.CoInvestors[0].Envelope)
	assert.InDelta(t, 150_000.0, deal.TotalCommitted(), 1e-9)
	var commitmentResponse struct {
		CoInvestors []struct {
			CommitmentAmount float64                `json:"commitment_amount"`
			Envelope         *gonetwork.RFQEnvelope `json:"envelope"`
		} `json:"co_investors"`
	}
	require.NoError(t, json.NewDecoder(commitmentRec.Body).Decode(&commitmentResponse))
	require.Len(t, commitmentResponse.CoInvestors, 1)
	assert.Zero(t, commitmentResponse.CoInvestors[0].CommitmentAmount)
	assert.NotNil(t, commitmentResponse.CoInvestors[0].Envelope)
}
