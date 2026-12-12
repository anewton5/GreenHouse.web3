package gonetwork

// ---------------------------------------------------------------------------
// Counterparty relationship helper (Privacy Layer Implementation Plan, Phase A2)
// ---------------------------------------------------------------------------

// HasActiveCounterpartyRelationship reports whether walletA and walletB have
// a recorded trading relationship on-chain: either they appear together as a
// Buyer/Seller pair in bc.Trades, or one of them is the RequesterKey on an
// RFQRequest that the other has quoted as a DealerKey. Used to gate
// visibility of sensitive per-wallet data (e.g. claims) to legitimate
// counterparties without opening it to any authenticated caller.
func HasActiveCounterpartyRelationship(bc *Blockchain, walletA, walletB string) bool {
	if bc == nil || walletA == "" || walletB == "" {
		return false
	}
	for _, t := range bc.Trades {
		if (t.BuyerID == walletA && t.SellerID == walletB) || (t.BuyerID == walletB && t.SellerID == walletA) {
			return true
		}
	}
	for _, req := range bc.RFQRequests {
		if req == nil {
			continue
		}
		var counterparty string
		switch req.RequesterKey {
		case walletA:
			counterparty = walletB
		case walletB:
			counterparty = walletA
		default:
			continue
		}
		for _, quote := range bc.RFQQuotes[req.ID] {
			if quote != nil && quote.DealerKey == counterparty {
				return true
			}
		}
	}
	return false
}
