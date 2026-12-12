package gonetwork

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHasActiveCounterpartyRelationship_TradeMatch(t *testing.T) {
	bc := &Blockchain{
		Trades: []Trade{
			{ID: "t1", AssetID: "A", BuyerID: "wallet-a", SellerID: "wallet-b", Price: 1, Quantity: 1},
		},
	}
	assert.True(t, HasActiveCounterpartyRelationship(bc, "wallet-a", "wallet-b"))
	assert.True(t, HasActiveCounterpartyRelationship(bc, "wallet-b", "wallet-a"), "must be order-independent")
}

func TestHasActiveCounterpartyRelationship_RFQMatch(t *testing.T) {
	bc := &Blockchain{
		RFQRequests: map[string]*RFQRequest{
			"req-1": {ID: "req-1", RequesterKey: "wallet-a"},
		},
		RFQQuotes: map[string][]*RFQQuote{
			"req-1": {{ID: "quote-1", RequestID: "req-1", DealerKey: "wallet-b"}},
		},
	}
	assert.True(t, HasActiveCounterpartyRelationship(bc, "wallet-a", "wallet-b"))
	assert.True(t, HasActiveCounterpartyRelationship(bc, "wallet-b", "wallet-a"), "must be order-independent")
}

func TestHasActiveCounterpartyRelationship_NoMatch(t *testing.T) {
	bc := &Blockchain{
		Trades: []Trade{
			{ID: "t1", AssetID: "A", BuyerID: "wallet-a", SellerID: "wallet-c", Price: 1, Quantity: 1},
		},
		RFQRequests: map[string]*RFQRequest{
			"req-1": {ID: "req-1", RequesterKey: "wallet-a"},
		},
		RFQQuotes: map[string][]*RFQQuote{
			"req-1": {{ID: "quote-1", RequestID: "req-1", DealerKey: "wallet-c"}},
		},
	}
	assert.False(t, HasActiveCounterpartyRelationship(bc, "wallet-a", "wallet-b"))
	assert.False(t, HasActiveCounterpartyRelationship(nil, "wallet-a", "wallet-b"), "nil blockchain must fail closed")
	assert.False(t, HasActiveCounterpartyRelationship(bc, "", "wallet-b"), "empty wallet must fail closed")
}
