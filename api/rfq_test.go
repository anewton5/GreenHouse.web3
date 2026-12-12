package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gonetwork"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seedApprovedRegistration(server *Server, walletKey string) {
	server.RegRegistry.Upsert(&gonetwork.RegistrationRecord{WalletKey: walletKey, Status: gonetwork.RegistrationStatusApproved})
}

func seedAPIDesignatedMarketMaker(t *testing.T, bc *gonetwork.Blockchain, assetID string, dealerWalletKey, lei string) {
	t.Helper()
	issuerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	claim, err := gonetwork.NewClaim(gonetwork.ClaimTopicInstitutionalRole, "", dealerWalletKey, gonetwork.EntityRoleClaimData(lei, gonetwork.EntityRoleMarketMaker), 30, issuerKey)
	require.NoError(t, err)
	bc.Claims[dealerWalletKey] = []*gonetwork.Claim{claim}
	agreement, err := gonetwork.NewMarketMakerAgreement(operatorKey, assetID, dealerWalletKey, lei, 5, 50, 1, 10, 0, 0, time.Now().Unix(), 0)
	require.NoError(t, err)
	require.NoError(t, bc.MarketMakerRegistry.RegisterMarketMaker(agreement))
}

func TestRFQRoutes_CreateAndListRequest(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-create-test")
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR"}
	server := NewServer(bc, ":0")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerWallet := base64.StdEncoding.EncodeToString(dealerKey.Public().Bytes())
	requesterToken, err := server.issueJWT(requesterWallet)
	require.NoError(t, err)
	dealerToken, err := server.issueJWT(dealerWallet)
	require.NoError(t, err)
	seedApprovedRegistration(server, requesterWallet)
	seedApprovedRegistration(server, dealerWallet)
	seedAPIDesignatedMarketMaker(t, bc, "ASSET-1", dealerWallet, "549300ACMECORP0030")

	body := `{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`
	req := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+requesterToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)
	var created gonetwork.RFQRequest
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&created))

	listReq := httptest.NewRequest(http.MethodGet, "/v1/rfq/requests?assetID=ASSET-1", nil)
	listReq.Header.Set("Authorization", "Bearer "+dealerToken)
	listRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(listRec, listReq)
	require.Equal(t, http.StatusOK, listRec.Code)
	var listed struct {
		Requests []gonetwork.RFQRequest `json:"requests"`
	}
	require.NoError(t, json.NewDecoder(listRec.Body).Decode(&listed))
	require.Len(t, listed.Requests, 1)
	assert.Equal(t, created.ID, listed.Requests[0].ID)
}

func TestRFQRoutes_QuoteEndpointRoleGateAndListQuotes(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-quote-test")
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR"}
	server := NewServer(bc, ":0")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerWallet := base64.StdEncoding.EncodeToString(dealerKey.Public().Bytes())
	requesterToken, _ := server.issueJWT(requesterWallet)
	dealerToken, _ := server.issueJWT(dealerWallet)
	nonMMToken, _ := server.issueJWT("other-wallet")
	seedApprovedRegistration(server, requesterWallet)
	seedApprovedRegistration(server, dealerWallet)
	seedApprovedRegistration(server, "other-wallet")
	seedAPIDesignatedMarketMaker(t, bc, "ASSET-1", dealerWallet, "549300ACMECORP0031")

	createReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(`{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`))
	createReq.Header.Set("Authorization", "Bearer "+requesterToken)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(createRec, createReq)
	require.Equal(t, http.StatusCreated, createRec.Code)
	var created gonetwork.RFQRequest
	require.NoError(t, json.NewDecoder(createRec.Body).Decode(&created))

	forbiddenReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests/"+created.ID+"/quotes", strings.NewReader(`{"price":10,"quantity":5,"ttl_seconds":300}`))
	forbiddenReq.Header.Set("Authorization", "Bearer "+nonMMToken)
	forbiddenReq.Header.Set("Content-Type", "application/json")
	forbiddenRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(forbiddenRec, forbiddenReq)
	assert.Equal(t, http.StatusForbidden, forbiddenRec.Code)

	quoteReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests/"+created.ID+"/quotes", strings.NewReader(`{"price":10,"quantity":5,"ttl_seconds":300}`))
	quoteReq.Header.Set("Authorization", "Bearer "+dealerToken)
	quoteReq.Header.Set("Content-Type", "application/json")
	quoteRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(quoteRec, quoteReq)
	require.Equal(t, http.StatusCreated, quoteRec.Code)

	quoteListForbidden := httptest.NewRequest(http.MethodGet, "/v1/rfq/requests/"+created.ID+"/quotes", nil)
	quoteListForbidden.Header.Set("Authorization", "Bearer "+dealerToken)
	quoteListForbiddenRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(quoteListForbiddenRec, quoteListForbidden)
	assert.Equal(t, http.StatusForbidden, quoteListForbiddenRec.Code)

	quoteListReq := httptest.NewRequest(http.MethodGet, "/v1/rfq/requests/"+created.ID+"/quotes", nil)
	quoteListReq.Header.Set("Authorization", "Bearer "+requesterToken)
	quoteListRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(quoteListRec, quoteListReq)
	require.Equal(t, http.StatusOK, quoteListRec.Code)
	var quotes struct {
		Quotes []gonetwork.RFQQuote `json:"quotes"`
	}
	require.NoError(t, json.NewDecoder(quoteListRec.Body).Decode(&quotes))
	require.Len(t, quotes.Quotes, 1)
}

func TestRFQRoutes_AcceptAndCancel(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-accept-test")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerWallet := base64.StdEncoding.EncodeToString(dealerKey.Public().Bytes())
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR", AssetType: gonetwork.AssetTypeEquity, CirculatingSupply: 20}
	bc.Holdings[gonetwork.HoldingKey(dealerWallet, "ASSET-1")] = &gonetwork.AssetHolding{AssetID: "ASSET-1", HolderID: dealerWallet, Balance: 20}
	server := NewServer(bc, ":0")
	requesterToken, _ := server.issueJWT(requesterWallet)
	dealerToken, _ := server.issueJWT(dealerWallet)
	seedApprovedRegistration(server, requesterWallet)
	seedApprovedRegistration(server, dealerWallet)
	seedAPIDesignatedMarketMaker(t, bc, "ASSET-1", dealerWallet, "549300ACMECORP0032")

	createReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(`{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`))
	createReq.Header.Set("Authorization", "Bearer "+requesterToken)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(createRec, createReq)
	require.Equal(t, http.StatusCreated, createRec.Code)
	var created gonetwork.RFQRequest
	require.NoError(t, json.NewDecoder(createRec.Body).Decode(&created))

	quoteReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests/"+created.ID+"/quotes", strings.NewReader(`{"price":10,"quantity":5,"ttl_seconds":300}`))
	quoteReq.Header.Set("Authorization", "Bearer "+dealerToken)
	quoteReq.Header.Set("Content-Type", "application/json")
	quoteRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(quoteRec, quoteReq)
	require.Equal(t, http.StatusCreated, quoteRec.Code)
	var quote gonetwork.RFQQuote
	require.NoError(t, json.NewDecoder(quoteRec.Body).Decode(&quote))

	acceptReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests/"+created.ID+"/accept", strings.NewReader(`{"quote_id":"`+quote.ID+`"}`))
	acceptReq.Header.Set("Authorization", "Bearer "+requesterToken)
	acceptReq.Header.Set("Content-Type", "application/json")
	acceptRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(acceptRec, acceptReq)
	require.Equal(t, http.StatusOK, acceptRec.Code)
	assert.Len(t, bc.Trades, 1)
	assert.Equal(t, gonetwork.RFQRequestStatusAccepted, bc.RFQRequests[created.ID].Status)

	createReq2 := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(`{"asset_id":"ASSET-1","side":"buy","quantity":2,"limit_price":9,"ttl_seconds":300}`))
	createReq2.Header.Set("Authorization", "Bearer "+requesterToken)
	createReq2.Header.Set("Content-Type", "application/json")
	createRec2 := httptest.NewRecorder()
	server.Routes().ServeHTTP(createRec2, createReq2)
	require.Equal(t, http.StatusCreated, createRec2.Code)
	var created2 gonetwork.RFQRequest
	require.NoError(t, json.NewDecoder(createRec2.Body).Decode(&created2))

	cancelReq := httptest.NewRequest(http.MethodDelete, "/v1/rfq/requests/"+created2.ID, nil)
	cancelReq.Header.Set("Authorization", "Bearer "+requesterToken)
	cancelRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(cancelRec, cancelReq)
	require.Equal(t, http.StatusOK, cancelRec.Code)
	assert.Equal(t, gonetwork.RFQRequestStatusCancelled, bc.RFQRequests[created2.ID].Status)
}

// TestRFQRoutes_CreateRequestSealsEnvelopeWhenRecipientHasEncryptionKey is a
// Phase C3 integration test: once the requester wallet has a registered
// X25519 encryption public key, handleCreateRFQRequest must (1) still return
// plaintext Quantity/LimitPrice to the original HTTP caller, and (2) seal an
// Envelope onto the on-chain copy, decryptable by a node whose
// NodeEncryptionKeyPair matches the requester's key — proving the full
// handler → SealRFQBlock → applyRFQRequest round trip.
func TestRFQRoutes_CreateRequestSealsEnvelopeWhenRecipientHasEncryptionKey(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-envelope-test")
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR"}

	nodeKP, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = nodeKP
	requesterPubBytes := nodeKP.PublicBytes()

	server := NewServer(bc, ":0")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	requesterToken, err := server.issueJWT(requesterWallet)
	require.NoError(t, err)
	server.RegRegistry.Upsert(&gonetwork.RegistrationRecord{
		WalletKey:           requesterWallet,
		Status:              gonetwork.RegistrationStatusApproved,
		EncryptionPublicKey: base64.StdEncoding.EncodeToString(requesterPubBytes),
	})

	body := `{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`
	req := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+requesterToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)

	var created gonetwork.RFQRequest
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&created))
	assert.InDelta(t, 5.0, created.Quantity, 1e-9, "the original caller must always receive plaintext")
	assert.InDelta(t, 10.0, created.LimitPrice, 1e-9, "the original caller must always receive plaintext")

	stored := bc.RFQRequests[created.ID]
	require.NotNil(t, stored)
	require.NotNil(t, stored.Envelope, "on-chain copy must carry a sealed envelope once a recipient key is registered")
	assert.InDelta(t, 5.0, stored.Quantity, 1e-9, "this node holds the matching key and must have decrypted the envelope")
	assert.InDelta(t, 10.0, stored.LimitPrice, 1e-9, "this node holds the matching key and must have decrypted the envelope")
}

// TestRFQRoutes_ListRequests_DecryptsViaServingNodeOwnKey is a Phase C4
// integration test: the requester's own encryption key never gives the
// serving node anything it can decrypt with (the private half never leaves
// the client). Only because RecipientPubKeysForRFQ (Phase C4) always adds
// this node's own NodeEncryptionKeyPair as a recipient can handleListRFQRequests
// later serve back real Quantity/LimitPrice to the very requester who
// created it, instead of permanently showing zero values.
func TestRFQRoutes_ListRequests_DecryptsViaServingNodeOwnKey(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-list-decrypt-test")
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR"}

	nodeKP, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = nodeKP

	server := NewServer(bc, ":0")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	requesterToken, err := server.issueJWT(requesterWallet)
	require.NoError(t, err)

	// The requester's own registered key is *different* from the serving
	// node's key — the server never holds its private half.
	requesterOwnKP, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	server.RegRegistry.Upsert(&gonetwork.RegistrationRecord{
		WalletKey:           requesterWallet,
		Status:              gonetwork.RegistrationStatusApproved,
		EncryptionPublicKey: base64.StdEncoding.EncodeToString(requesterOwnKP.PublicBytes()),
	})

	body := `{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`
	createReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(body))
	createReq.Header.Set("Authorization", "Bearer "+requesterToken)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(createRec, createReq)
	require.Equal(t, http.StatusCreated, createRec.Code)

	listReq := httptest.NewRequest(http.MethodGet, "/v1/rfq/requests?assetID=ASSET-1", nil)
	listReq.Header.Set("Authorization", "Bearer "+requesterToken)
	listRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(listRec, listReq)
	require.Equal(t, http.StatusOK, listRec.Code)

	var listed struct {
		Requests []rfqRequestView `json:"requests"`
	}
	require.NoError(t, json.NewDecoder(listRec.Body).Decode(&listed))
	require.Len(t, listed.Requests, 1)
	assert.False(t, listed.Requests[0].Confidential)
	assert.InDelta(t, 5.0, listed.Requests[0].Quantity, 1e-9)
	assert.InDelta(t, 10.0, listed.Requests[0].LimitPrice, 1e-9)
}

// TestRFQRoutes_ListRequests_ConfidentialWhenServingNodeCannotDecrypt is a
// Phase C4 integration test: when the serving node has no
// NodeEncryptionKeyPair configured at all (e.g. a read-only API node with no
// key relationship to this asset's delegates/dealers), handleListRFQRequests
// must not expose zero Quantity/LimitPrice as if it were real data — it must
// omit them and set Confidential instead.
func TestRFQRoutes_ListRequests_ConfidentialWhenServingNodeCannotDecrypt(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-list-confidential-test")
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR"}
	// bc.NodeEncryptionKeyPair intentionally left nil.

	server := NewServer(bc, ":0")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	requesterToken, err := server.issueJWT(requesterWallet)
	require.NoError(t, err)

	requesterOwnKP, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	server.RegRegistry.Upsert(&gonetwork.RegistrationRecord{
		WalletKey:           requesterWallet,
		Status:              gonetwork.RegistrationStatusApproved,
		EncryptionPublicKey: base64.StdEncoding.EncodeToString(requesterOwnKP.PublicBytes()),
	})

	body := `{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`
	createReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(body))
	createReq.Header.Set("Authorization", "Bearer "+requesterToken)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(createRec, createReq)
	require.Equal(t, http.StatusCreated, createRec.Code)

	listReq := httptest.NewRequest(http.MethodGet, "/v1/rfq/requests?assetID=ASSET-1", nil)
	listReq.Header.Set("Authorization", "Bearer "+requesterToken)
	listRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(listRec, listReq)
	require.Equal(t, http.StatusOK, listRec.Code)

	var listed struct {
		Requests []rfqRequestView `json:"requests"`
	}
	require.NoError(t, json.NewDecoder(listRec.Body).Decode(&listed))
	require.Len(t, listed.Requests, 1)
	assert.True(t, listed.Requests[0].Confidential)
	assert.Zero(t, listed.Requests[0].Quantity)
	assert.Zero(t, listed.Requests[0].LimitPrice)
}

// TestRFQRoutes_ListQuotes_DecryptsViaServingNodeOwnKey is the quote-side
// counterpart of TestRFQRoutes_ListRequests_DecryptsViaServingNodeOwnKey:
// the dealer's own registered key is never held by the serving node, but
// RecipientPubKeysForRFQ (Phase C4) always includes this node's own
// NodeEncryptionKeyPair, so handleListRFQQuotes can still serve real
// Price/Quantity back to the requester.
func TestRFQRoutes_ListQuotes_DecryptsViaServingNodeOwnKey(t *testing.T) {
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	bc := gonetwork.NewBlockchain(context.Background(), "rfq-api-quote-decrypt-test")
	bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Alpha", Currency: "EUR"}

	nodeKP, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = nodeKP

	server := NewServer(bc, ":0")
	requesterKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerWallet := base64.StdEncoding.EncodeToString(dealerKey.Public().Bytes())
	requesterToken, err := server.issueJWT(requesterWallet)
	require.NoError(t, err)
	dealerToken, err := server.issueJWT(dealerWallet)
	require.NoError(t, err)
	seedApprovedRegistration(server, requesterWallet)
	seedApprovedRegistration(server, dealerWallet)
	seedAPIDesignatedMarketMaker(t, bc, "ASSET-1", dealerWallet, "549300ACMECORP0032")

	createReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests", strings.NewReader(`{"asset_id":"ASSET-1","side":"buy","quantity":5,"limit_price":10,"ttl_seconds":300}`))
	createReq.Header.Set("Authorization", "Bearer "+requesterToken)
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(createRec, createReq)
	require.Equal(t, http.StatusCreated, createRec.Code)
	var created gonetwork.RFQRequest
	require.NoError(t, json.NewDecoder(createRec.Body).Decode(&created))

	quoteReq := httptest.NewRequest(http.MethodPost, "/v1/rfq/requests/"+created.ID+"/quotes", strings.NewReader(`{"price":9.5,"quantity":5,"ttl_seconds":300}`))
	quoteReq.Header.Set("Authorization", "Bearer "+dealerToken)
	quoteReq.Header.Set("Content-Type", "application/json")
	quoteRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(quoteRec, quoteReq)
	require.Equal(t, http.StatusCreated, quoteRec.Code)

	quoteListReq := httptest.NewRequest(http.MethodGet, "/v1/rfq/requests/"+created.ID+"/quotes", nil)
	quoteListReq.Header.Set("Authorization", "Bearer "+requesterToken)
	quoteListRec := httptest.NewRecorder()
	server.Routes().ServeHTTP(quoteListRec, quoteListReq)
	require.Equal(t, http.StatusOK, quoteListRec.Code)

	var quotes struct {
		Quotes []rfqQuoteView `json:"quotes"`
	}
	require.NoError(t, json.NewDecoder(quoteListRec.Body).Decode(&quotes))
	require.Len(t, quotes.Quotes, 1)
	assert.False(t, quotes.Quotes[0].Confidential)
	assert.InDelta(t, 9.5, quotes.Quotes[0].Price, 1e-9)
	assert.InDelta(t, 5.0, quotes.Quotes[0].Quantity, 1e-9)
}
