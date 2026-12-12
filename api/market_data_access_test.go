package api

// Tests for Privacy Layer Implementation Plan, Phase A1 — order book / trade /
// deal access control. Non-participants and non-admins must receive redacted
// views (aggregated depth / trade tape / deal summary) with no counterparty
// or owner wallet-key identities exposed.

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

// ---------------------------------------------------------------------------
// Order book access control
// ---------------------------------------------------------------------------

func newOrderBookTestServer(t *testing.T, assetID, bidWallet, askWallet string) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	t.Setenv("GREENHOUSE_ADMIN_WALLET_KEYS", "admin-wallet")

	bc := gonetwork.NewBlockchain(context.Background(), "orderbook-access-test")
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	bc.OperatorKeyProvider = gonetwork.NewLocalKeyProvider(operatorKey)

	bc.OrderBooks[assetID] = &gonetwork.OrderBook{
		AssetID: assetID,
		Bids: []*gonetwork.Order{
			{ID: "bid-1", AssetID: assetID, Side: gonetwork.OrderSideBid, Price: 100, Quantity: 10, PlacedBy: bidWallet, Status: gonetwork.OrderStatusOpen},
		},
		Asks: []*gonetwork.Order{
			{ID: "ask-1", AssetID: assetID, Side: gonetwork.OrderSideAsk, Price: 105, Quantity: 5, PlacedBy: askWallet, Status: gonetwork.OrderStatusOpen},
		},
	}

	return NewServer(bc, ":0")
}

func TestHandleGetOrderBook_NonParticipant_ReturnsAggregatedDepth(t *testing.T) {
	server := newOrderBookTestServer(t, "ASSET-1", "bidder-wallet", "asker-wallet")
	token, err := server.issueJWT("unrelated-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/orderbook/ASSET-1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "placed_by")
	assert.NotContains(t, rec.Body.String(), "bidder-wallet")
	assert.NotContains(t, rec.Body.String(), "asker-wallet")

	var depth gonetwork.OrderBookDepth
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&depth))
	require.Len(t, depth.Bids, 1)
	require.Len(t, depth.Asks, 1)
	assert.Equal(t, 100.0, depth.Bids[0].Price)
	assert.Equal(t, 10.0, depth.Bids[0].TotalQuantity)
	assert.Equal(t, 1, depth.Bids[0].OrderCount)
}

func TestHandleGetOrderBook_Participant_ReturnsFullBook(t *testing.T) {
	server := newOrderBookTestServer(t, "ASSET-1", "bidder-wallet", "asker-wallet")
	token, err := server.issueJWT("bidder-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/orderbook/ASSET-1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "bidder-wallet")

	var ob gonetwork.OrderBook
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&ob))
	require.Len(t, ob.Bids, 1)
	assert.Equal(t, "bidder-wallet", ob.Bids[0].PlacedBy)
}

func TestHandleGetOrderBook_Admin_ReturnsFullBook(t *testing.T) {
	server := newOrderBookTestServer(t, "ASSET-1", "bidder-wallet", "asker-wallet")
	token, err := server.issueJWT("admin-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/orderbook/ASSET-1", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var ob gonetwork.OrderBook
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&ob))
	require.Len(t, ob.Bids, 1)
	assert.Equal(t, "bidder-wallet", ob.Bids[0].PlacedBy)
	require.Len(t, ob.Asks, 1)
	assert.Equal(t, "asker-wallet", ob.Asks[0].PlacedBy)
}

// ---------------------------------------------------------------------------
// Trade history access control
// ---------------------------------------------------------------------------

func newTradeTestServer(t *testing.T, buyer, seller string) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	t.Setenv("GREENHOUSE_ADMIN_WALLET_KEYS", "admin-wallet")

	bc := gonetwork.NewBlockchain(context.Background(), "trades-access-test")
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	bc.OperatorKeyProvider = gonetwork.NewLocalKeyProvider(operatorKey)

	bc.Trades = append(bc.Trades, gonetwork.Trade{
		ID:         "trade-1",
		AssetID:    "ASSET-1",
		BuyerID:    buyer,
		SellerID:   seller,
		Price:      100,
		Quantity:   5,
		Currency:   "EUR",
		ExecutedAt: 1,
	})

	return NewServer(bc, ":0")
}

func TestHandleListTrades_WalletFilter_ForbiddenForOtherWallet(t *testing.T) {
	server := newTradeTestServer(t, "buyer-wallet", "seller-wallet")
	token, err := server.issueJWT("unrelated-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/trades?walletKey=buyer-wallet", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestHandleListTrades_OwnWalletFilter_ReturnsFullDetail(t *testing.T) {
	server := newTradeTestServer(t, "buyer-wallet", "seller-wallet")
	token, err := server.issueJWT("buyer-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/trades?walletKey=buyer-wallet", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var trades []gonetwork.Trade
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&trades))
	require.Len(t, trades, 1)
	assert.Equal(t, "seller-wallet", trades[0].SellerID)
}

func TestHandleListTrades_Unfiltered_RedactsCounterparties(t *testing.T) {
	server := newTradeTestServer(t, "buyer-wallet", "seller-wallet")
	token, err := server.issueJWT("unrelated-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/trades", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "buyer-wallet")
	assert.NotContains(t, rec.Body.String(), "seller-wallet")

	var tape []gonetwork.TradeTapeEntry
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&tape))
	require.Len(t, tape, 1)
	assert.Equal(t, 100.0, tape[0].Price)
	assert.Equal(t, 5.0, tape[0].Quantity)
}

func TestHandleListTrades_Admin_ReturnsFullDetail(t *testing.T) {
	server := newTradeTestServer(t, "buyer-wallet", "seller-wallet")
	token, err := server.issueJWT("admin-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/trades", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var trades []gonetwork.Trade
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&trades))
	require.Len(t, trades, 1)
	assert.Equal(t, "buyer-wallet", trades[0].BuyerID)
	assert.Equal(t, "seller-wallet", trades[0].SellerID)
}

// ---------------------------------------------------------------------------
// Deal access control
// ---------------------------------------------------------------------------

func newDealsTestServer(t *testing.T, issuer, anchor, coInvestor string) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	t.Setenv("GREENHOUSE_ADMIN_WALLET_KEYS", "admin-wallet")

	bc := gonetwork.NewBlockchain(context.Background(), "deals-access-test")
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	bc.OperatorKeyProvider = gonetwork.NewLocalKeyProvider(operatorKey)

	bc.Deals["deal-1"] = &gonetwork.Deal{
		ID:                "deal-1",
		AssetID:           "ASSET-1",
		IssuerKey:         issuer,
		Status:            gonetwork.DealStatusLive,
		TargetRaiseAmount: 1_000_000,
		MinAnchorFraction: 0.2,
		AnchorDeadlineAt:  123456,
		Anchor: &gonetwork.DealAnchor{
			DealID:           "deal-1",
			AnchorWalletKey:  anchor,
			CommitmentAmount: 300_000,
			Currency:         "EUR",
		},
		CoInvestors: []*gonetwork.DealCommitment{
			{DealID: "deal-1", InvestorKey: coInvestor, CommitmentAmount: 50_000, Currency: "EUR"},
		},
	}

	return NewServer(bc, ":0")
}

func TestHandleListDeals_NonParticipant_ReturnsSummaryOnly(t *testing.T) {
	server := newDealsTestServer(t, "issuer-wallet", "anchor-wallet", "coinvestor-wallet")
	token, err := server.issueJWT("unrelated-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/deals", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "anchor_wallet_key")
	assert.NotContains(t, rec.Body.String(), "co_investors")
	assert.NotContains(t, rec.Body.String(), "coinvestor-wallet")
	assert.NotContains(t, rec.Body.String(), "anchor-wallet")

	var summaries []gonetwork.DealSummary
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&summaries))
	require.Len(t, summaries, 1)
	assert.Equal(t, "deal-1", summaries[0].ID)
	assert.Equal(t, 1_000_000.0, summaries[0].TargetRaiseAmount)
	assert.Equal(t, 0.2, summaries[0].MinAnchorFraction)
}

func TestHandleListDeals_Participant_ReturnsFullDetail(t *testing.T) {
	server := newDealsTestServer(t, "issuer-wallet", "anchor-wallet", "coinvestor-wallet")
	token, err := server.issueJWT("coinvestor-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/deals", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var deals []gonetwork.Deal
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&deals))
	require.Len(t, deals, 1)
	require.NotNil(t, deals[0].Anchor)
	assert.Equal(t, "anchor-wallet", deals[0].Anchor.AnchorWalletKey)
	require.Len(t, deals[0].CoInvestors, 1)
	assert.Equal(t, "coinvestor-wallet", deals[0].CoInvestors[0].InvestorKey)
}

func TestHandleListDeals_Admin_ReturnsFullDetail(t *testing.T) {
	server := newDealsTestServer(t, "issuer-wallet", "anchor-wallet", "coinvestor-wallet")
	token, err := server.issueJWT("admin-wallet")
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v1/deals", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	server.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var deals []gonetwork.Deal
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&deals))
	require.Len(t, deals, 1)
	require.NotNil(t, deals[0].Anchor)
	require.Len(t, deals[0].CoInvestors, 1)
}
