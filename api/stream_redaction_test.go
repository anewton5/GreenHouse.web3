package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"gonetwork"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newStreamRedactionServer(t *testing.T) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	t.Setenv("GREENHOUSE_ADMIN_WALLET_KEYS", "admin-wallet")
	t.Setenv("GREENHOUSE_COMPLIANCE_READ_WALLET_KEYS", "compliance-reader")

	bc := gonetwork.NewBlockchain(context.Background(), "stream-redaction-test")
	bc.MarketMakerRegistry = gonetwork.NewMarketMakerRegistry()
	bc.MarketMakerRegistry.ByAsset["ASSET-1"] = []*gonetwork.MarketMakerAgreement{{
		ID:            "mm-1",
		AssetID:       "ASSET-1",
		DealerKey:     "dealer-wallet",
		Status:        gonetwork.MarketMakerStatusActive,
		EffectiveFrom: 1,
	}}
	bc.RFQRequests["req-1"] = &gonetwork.RFQRequest{
		ID:           "req-1",
		AssetID:      "ASSET-1",
		RequesterKey: "requester-wallet",
		Side:         gonetwork.OrderSideBid,
		Quantity:     100,
		LimitPrice:   10,
	}
	bc.RFQQuotes["req-1"] = []*gonetwork.RFQQuote{{
		ID:        "quote-1",
		RequestID: "req-1",
		DealerKey: "dealer-wallet",
		Price:     10,
		Quantity:  100,
	}}

	return NewServer(bc, ":0")
}

func mustStreamEvent(t *testing.T, eventType string, payload map[string]any) gonetwork.StreamEvent {
	t.Helper()
	b, err := json.Marshal(payload)
	require.NoError(t, err)
	return gonetwork.StreamEvent{Type: eventType, Timestamp: time.Now().Unix(), Payload: b}
}

func payloadMapFromEvent(t *testing.T, event gonetwork.StreamEvent) map[string]any {
	t.Helper()
	var payload map[string]any
	require.NoError(t, json.Unmarshal(event.Payload, &payload))
	return payload
}

func TestEventRedactor_RFQRequestCreated_NonParticipantSeesNoSensitiveFields(t *testing.T) {
	s := newStreamRedactionServer(t)
	event := mustStreamEvent(t, gonetwork.EventRFQRequestCreated, map[string]any{
		"request_id":  "req-1",
		"asset_id":    "ASSET-1",
		"requester":   "requester-wallet",
		"side":        "buy",
		"quantity":    100,
		"limit_price": 10,
		"expires_at":  123456,
	})

	view, _, ok := s.redactEventForClient(event, &wsClient{walletKey: "unrelated-wallet"})
	require.True(t, ok)

	payload := payloadMapFromEvent(t, view)
	assert.NotContains(t, payload, "requester")
	assert.NotContains(t, payload, "limit_price")
	assert.NotContains(t, payload, "expires_at")
	assert.Equal(t, "req-1", payload["request_id"])
	assert.Equal(t, "ASSET-1", payload["asset_id"])
}

func TestEventRedactor_RFQRequestCreated_RequesterSeesFullPayload(t *testing.T) {
	s := newStreamRedactionServer(t)
	event := mustStreamEvent(t, gonetwork.EventRFQRequestCreated, map[string]any{
		"request_id":  "req-1",
		"asset_id":    "ASSET-1",
		"requester":   "requester-wallet",
		"side":        "buy",
		"quantity":    100,
		"limit_price": 10,
		"expires_at":  123456,
	})

	view, _, ok := s.redactEventForClient(event, &wsClient{walletKey: "requester-wallet"})
	require.True(t, ok)

	payload := payloadMapFromEvent(t, view)
	assert.Equal(t, "requester-wallet", payload["requester"])
	assert.Equal(t, float64(10), payload["limit_price"])
	assert.Equal(t, float64(123456), payload["expires_at"])
}

func TestEventRedactor_TradeExecuted_NonCounterpartySeesRedactedTape(t *testing.T) {
	s := newStreamRedactionServer(t)
	event := mustStreamEvent(t, gonetwork.EventTradeExecuted, map[string]any{
		"trade_id":  "trade-1",
		"asset_id":  "ASSET-1",
		"buyer_id":  "buyer-wallet",
		"seller_id": "seller-wallet",
		"quantity":  10,
		"price":     101.25,
		"currency":  "EUR",
	})

	view, _, ok := s.redactEventForClient(event, &wsClient{walletKey: "unrelated-wallet"})
	require.True(t, ok)

	payload := payloadMapFromEvent(t, view)
	assert.Equal(t, "trade-1", payload["trade_id"])
	assert.Equal(t, "ASSET-1", payload["asset_id"])
	assert.Equal(t, float64(10), payload["quantity"])
	assert.Equal(t, 101.25, payload["price"])
	assert.Equal(t, "EUR", payload["currency"])
	assert.NotContains(t, payload, "buyer_id")
	assert.NotContains(t, payload, "seller_id")
}

func TestEventRedactor_CredentialIssued_SelfSeesInvestorClass_OthersDoNot(t *testing.T) {
	s := newStreamRedactionServer(t)
	event := mustStreamEvent(t, gonetwork.EventCredentialIssued, map[string]any{
		"wallet_key":     "investor-wallet",
		"investor_class": "professional",
		"kyc_status":     "approved",
		"jurisdiction":   "GB",
		"expires_at":     999999,
	})

	selfView, _, ok := s.redactEventForClient(event, &wsClient{walletKey: "investor-wallet"})
	require.True(t, ok)
	selfPayload := payloadMapFromEvent(t, selfView)
	assert.Equal(t, "professional", selfPayload["investor_class"])

	otherView, _, ok := s.redactEventForClient(event, &wsClient{walletKey: "other-wallet"})
	require.True(t, ok)
	otherPayload := payloadMapFromEvent(t, otherView)
	assert.NotContains(t, otherPayload, "investor_class")
	assert.NotContains(t, otherPayload, "jurisdiction")
	assert.Equal(t, "approved", otherPayload["kyc_status"])
}

func TestEventRedactor_SARCreated_NonComplianceViewerReceivesNoEvent(t *testing.T) {
	s := newStreamRedactionServer(t)
	event := mustStreamEvent(t, gonetwork.EventSARCreated, map[string]any{
		"sar_id":       "sar-1",
		"asset_id":     "ASSET-1",
		"matched_list": "pep",
		"reason":       "alert",
	})

	_, _, ok := s.redactEventForClient(event, &wsClient{walletKey: "unrelated-wallet"})
	assert.False(t, ok)
}

func TestHub_Broadcast_PerClientRedaction_TwoClientsDifferentPayloads(t *testing.T) {
	s := newStreamRedactionServer(t)
	requesterClient := &wsClient{walletKey: "requester-wallet", send: make(chan []byte, 1)}
	outsiderClient := &wsClient{walletKey: "outsider-wallet", send: make(chan []byte, 1)}
	s.wsHub.register(requesterClient)
	s.wsHub.register(outsiderClient)
	defer s.wsHub.unregister(requesterClient)
	defer s.wsHub.unregister(outsiderClient)

	event := mustStreamEvent(t, gonetwork.EventRFQRequestCreated, map[string]any{
		"request_id":  "req-1",
		"asset_id":    "ASSET-1",
		"requester":   "requester-wallet",
		"side":        "buy",
		"quantity":    100,
		"limit_price": 10,
		"expires_at":  123456,
	})
	s.wsHub.broadcast(event, s.redactEventForClient)

	requesterMsg := <-requesterClient.send
	outsiderMsg := <-outsiderClient.send

	var requesterEvent gonetwork.StreamEvent
	var outsiderEvent gonetwork.StreamEvent
	require.NoError(t, json.Unmarshal(requesterMsg, &requesterEvent))
	require.NoError(t, json.Unmarshal(outsiderMsg, &outsiderEvent))

	requesterPayload := payloadMapFromEvent(t, requesterEvent)
	outsiderPayload := payloadMapFromEvent(t, outsiderEvent)

	assert.Equal(t, "requester-wallet", requesterPayload["requester"])
	assert.Contains(t, requesterPayload, "limit_price")
	assert.NotContains(t, outsiderPayload, "requester")
	assert.NotContains(t, outsiderPayload, "limit_price")
}
