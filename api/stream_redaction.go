package api

import (
	"encoding/json"

	"gonetwork"
)

// EventRedactor rewrites an event payload according to the viewer identity.
// Returning include=false suppresses the event for that viewer.
type EventRedactor func(payload any, viewerWallet string, isAdmin bool, isComplianceRead bool) (redacted any, include bool)

func (s *Server) initEventRedactors() {
	s.eventRedactors = map[string]EventRedactor{
		gonetwork.EventRFQRequestCreated: redactorRFQRequestCreated(s),
		gonetwork.EventRFQQuoteSubmitted: redactorRFQQuoteSubmitted(s),
		gonetwork.EventRFQAccepted:       redactorRFQAccepted(s),
		gonetwork.EventTradeExecuted:     redactorTradeExecuted,
		gonetwork.EventCredentialIssued:  redactorCredentialIssued,
		gonetwork.EventOrderPlaced:       redactorOrderPlaced,
		gonetwork.EventOrderCancelled:    redactorOrderCancelled,
		gonetwork.EventSARCreated:        redactorComplianceOnly,
		gonetwork.EventSTORCreated:       redactorComplianceOnly,
	}
}

func (s *Server) redactEventForClient(event gonetwork.StreamEvent, c *wsClient) (gonetwork.StreamEvent, string, bool) {
	redactor, ok := s.eventRedactors[event.Type]
	if !ok {
		return event, event.Type + ":passthrough", true
	}

	var payload any
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		return gonetwork.StreamEvent{}, "", false
	}

	redactedPayload, include := redactor(payload, c.walletKey, c.isAdmin, c.isComplianceRead)
	if !include {
		return gonetwork.StreamEvent{}, "", false
	}

	encoded, err := json.Marshal(redactedPayload)
	if err != nil {
		return gonetwork.StreamEvent{}, "", false
	}

	view := event
	view.Payload = encoded
	return view, s.eventVariantKey(event.Type, redactedPayload, c), true
}

func (s *Server) eventVariantKey(eventType string, payload any, c *wsClient) string {
	m, ok := payload.(map[string]any)
	if !ok {
		if c.isAdmin {
			return eventType + ":admin"
		}
		return eventType + ":public"
	}

	switch eventType {
	case gonetwork.EventSARCreated, gonetwork.EventSTORCreated:
		return eventType + ":compliance"
	case gonetwork.EventCredentialIssued:
		if c.isAdmin {
			return eventType + ":admin"
		}
		if fieldString(m, "wallet_key") == c.walletKey {
			return eventType + ":self"
		}
		return eventType + ":public"
	case gonetwork.EventTradeExecuted:
		if c.isAdmin {
			return eventType + ":admin"
		}
		if isTradeParty(m, c.walletKey) {
			return eventType + ":party"
		}
		return eventType + ":public"
	case gonetwork.EventOrderPlaced, gonetwork.EventOrderCancelled:
		if c.isAdmin {
			return eventType + ":admin"
		}
		if fieldString(m, "placed_by") == c.walletKey {
			return eventType + ":owner"
		}
		return eventType + ":public"
	case gonetwork.EventRFQRequestCreated:
		if c.isAdmin {
			return eventType + ":admin"
		}
		if s.canViewRFQRequestDetails(m, c.walletKey) {
			return eventType + ":participant"
		}
		return eventType + ":public"
	case gonetwork.EventRFQQuoteSubmitted:
		if c.isAdmin {
			return eventType + ":admin"
		}
		if s.canViewRFQQuoteDetails(m, c.walletKey) {
			return eventType + ":participant"
		}
		return eventType + ":public"
	case gonetwork.EventRFQAccepted:
		if c.isAdmin {
			return eventType + ":admin"
		}
		if s.canViewRFQAcceptanceDetails(m, c.walletKey) {
			return eventType + ":participant"
		}
		return eventType + ":public"
	default:
		if c.isAdmin {
			return eventType + ":admin"
		}
		return eventType + ":public"
	}
}

func redactorRFQRequestCreated(s *Server) EventRedactor {
	return func(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
		m, ok := payload.(map[string]any)
		if !ok {
			return payload, true
		}
		if isAdmin || s.canViewRFQRequestDetails(m, viewerWallet) {
			return m, true
		}
		return pickFields(m, "request_id", "asset_id", "side", "quantity"), true
	}
}

func redactorRFQQuoteSubmitted(s *Server) EventRedactor {
	return func(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
		m, ok := payload.(map[string]any)
		if !ok {
			return payload, true
		}
		if isAdmin || s.canViewRFQQuoteDetails(m, viewerWallet) {
			return m, true
		}
		return pickFields(m, "request_id", "quote_id"), true
	}
}

func redactorRFQAccepted(s *Server) EventRedactor {
	return func(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
		m, ok := payload.(map[string]any)
		if !ok {
			return payload, true
		}
		if isAdmin || s.canViewRFQAcceptanceDetails(m, viewerWallet) {
			return m, true
		}
		return pickFields(m, "trade_id", "asset_id", "quantity", "price"), true
	}
}

func redactorTradeExecuted(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
	m, ok := payload.(map[string]any)
	if !ok {
		return payload, true
	}
	if isAdmin || isTradeParty(m, viewerWallet) {
		return m, true
	}
	return pickFields(m, "trade_id", "asset_id", "quantity", "price", "currency"), true
}

func redactorCredentialIssued(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
	m, ok := payload.(map[string]any)
	if !ok {
		return payload, true
	}
	if isAdmin || fieldString(m, "wallet_key") == viewerWallet {
		return m, true
	}
	return pickFields(m, "wallet_key", "kyc_status", "expires_at"), true
}

func redactorOrderPlaced(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
	m, ok := payload.(map[string]any)
	if !ok {
		return payload, true
	}
	placedBy := fieldString(m, "placed_by")
	if placedBy == "" || isAdmin || placedBy == viewerWallet {
		return m, true
	}
	return pickFields(m, "order_id", "asset_id", "side", "price", "quantity"), true
}

func redactorOrderCancelled(payload any, viewerWallet string, isAdmin bool, _ bool) (any, bool) {
	m, ok := payload.(map[string]any)
	if !ok {
		return payload, true
	}
	placedBy := fieldString(m, "placed_by")
	if placedBy == "" || isAdmin || placedBy == viewerWallet {
		return m, true
	}
	return pickFields(m, "order_id", "asset_id", "reason"), true
}

func redactorComplianceOnly(payload any, _ string, isAdmin bool, isComplianceRead bool) (any, bool) {
	if isAdmin || isComplianceRead {
		return payload, true
	}
	return nil, false
}

func (s *Server) canViewRFQRequestDetails(payload map[string]any, viewerWallet string) bool {
	if fieldString(payload, "requester") == viewerWallet {
		return true
	}
	assetID := fieldString(payload, "asset_id")
	if assetID == "" {
		return false
	}
	s.bc.Mu.RLock()
	defer s.bc.Mu.RUnlock()
	if s.bc.MarketMakerRegistry == nil {
		return false
	}
	return s.bc.MarketMakerRegistry.IsDesignatedMarketMaker(assetID, viewerWallet)
}

func (s *Server) canViewRFQQuoteDetails(payload map[string]any, viewerWallet string) bool {
	if fieldString(payload, "dealer_key") == viewerWallet {
		return true
	}
	requestID := fieldString(payload, "request_id")
	if requestID == "" {
		return false
	}
	s.bc.Mu.RLock()
	defer s.bc.Mu.RUnlock()
	if req := s.bc.RFQRequests[requestID]; req != nil && req.RequesterKey == viewerWallet {
		return true
	}
	return false
}

func (s *Server) canViewRFQAcceptanceDetails(payload map[string]any, viewerWallet string) bool {
	if fieldString(payload, "buyer_id") == viewerWallet || fieldString(payload, "seller_id") == viewerWallet {
		return true
	}
	requestID := fieldString(payload, "request_id")
	quoteID := fieldString(payload, "quote_id")
	if requestID == "" {
		return false
	}
	s.bc.Mu.RLock()
	defer s.bc.Mu.RUnlock()
	if req := s.bc.RFQRequests[requestID]; req != nil && req.RequesterKey == viewerWallet {
		return true
	}
	for _, q := range s.bc.RFQQuotes[requestID] {
		if q != nil && q.ID == quoteID && q.DealerKey == viewerWallet {
			return true
		}
	}
	return false
}

func isTradeParty(payload map[string]any, wallet string) bool {
	return fieldString(payload, "buyer_id") == wallet || fieldString(payload, "seller_id") == wallet
}

func pickFields(payload map[string]any, fields ...string) map[string]any {
	out := make(map[string]any, len(fields))
	for _, k := range fields {
		if v, ok := payload[k]; ok {
			out[k] = v
		}
	}
	return out
}

func fieldString(payload map[string]any, key string) string {
	v, ok := payload[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}
