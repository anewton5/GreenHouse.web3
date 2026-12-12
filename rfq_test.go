package gonetwork

import (
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newRFQTestBlockchain(t *testing.T) *Blockchain {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", ConsensusModeHTTP)
	return NewBlockchain(t.Context(), "rfq-test")
}

func seedDesignatedMarketMaker(t *testing.T, bc *Blockchain, assetID string, dealerKey *PrivateKey, lei string) string {
	t.Helper()
	operatorKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	issuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKeyStr := base64.StdEncoding.EncodeToString(dealerKey.Public().Bytes())
	claim, err := NewClaim(ClaimTopicInstitutionalRole, "", dealerKeyStr, EntityRoleClaimData(lei, EntityRoleMarketMaker), 30, issuerKey)
	require.NoError(t, err)
	bc.Claims[dealerKeyStr] = []*Claim{claim}
	agreement, err := NewMarketMakerAgreement(operatorKey, assetID, dealerKeyStr, lei, 5, 50, 1, 10, 0, 0, time.Now().Unix(), 0)
	require.NoError(t, err)
	require.NoError(t, bc.MarketMakerRegistry.RegisterMarketMaker(agreement))
	return dealerKeyStr
}

// TestValidateRFQAcceptCompliance_JurisdictionRuleAppliesToClaimsOnlyBuyer is
// a regression test for the silent-skip bug identified in
// PRIVACY_LAYER_IMPLEMENTATION_PLAN.md Phase B0:
// ValidateRFQAcceptCompliance's jurisdiction-rule enforcement used to only
// fire `if buyerCred != nil`, which was always false for a ZK-only-onboarded
// buyer (no legacy CredentialAttestation). This asserts ApplyJurisdictionRule
// now fires and can block a claims-only buyer exactly as it would a
// legacy-credentialed one.
func TestValidateRFQAcceptCompliance_JurisdictionRuleAppliesToClaimsOnlyBuyer(t *testing.T) {
	bc := newRFQTestBlockchain(t)

	// Block AssetTypeEquity in jurisdiction "XY" — a plain, non-complex asset
	// type so MiFID II suitability never blocks this test independently of
	// the jurisdiction check under test.
	bc.JurisdictionRules["XY"] = &JurisdictionRule{
		CountryCode:       "XY",
		BlockedAssetTypes: []AssetType{AssetTypeEquity},
	}

	issuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	asset, err := NewAsset(issuerKey, AssetTypeEquity, 100_000, "EUR", AssetMetadata{CompanyName: "TestCo"}, TransferRestrictions{})
	require.NoError(t, err)

	sellerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	sellerKeyStr := base64.StdEncoding.EncodeToString(sellerKey.Public().Bytes())

	buyerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	buyerKeyStr := base64.StdEncoding.EncodeToString(buyerKey.Public().Bytes())

	// Buyer is claims-only-onboarded: a real Claim attests to jurisdiction
	// "XY" residency, but there is deliberately no legacy
	// CredentialAttestation in bc.Credentials for this wallet.
	claimIssuerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	jurClaim, err := NewClaim(ClaimTopicJurisdictionResident, "", buyerKeyStr, "XY", 30, claimIssuerKey)
	require.NoError(t, err)
	bc.Claims[buyerKeyStr] = []*Claim{jurClaim}

	err = bc.ValidateRFQAcceptCompliance(buyerKeyStr, sellerKeyStr, asset, 1, 100, "rfq:test-regression")
	require.Error(t, err, "ApplyJurisdictionRule must fire for a claims-only-onboarded buyer exactly as it would for a legacy-credentialed one")
	assert.Contains(t, err.Error(), "blocked")
}

func TestRFQRequestAndQuote_SignVerifyTamper(t *testing.T) {
	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)

	req, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 10, 12.5, time.Now().Unix()+300)
	require.NoError(t, err)
	assert.True(t, req.VerifySignature(requesterKey.Public()))
	req.Quantity = 11
	assert.False(t, req.VerifySignature(requesterKey.Public()))

	quote, err := NewRFQQuote(dealerKey, "request-1", 12.0, 10, time.Now().Unix()+300)
	require.NoError(t, err)
	assert.True(t, quote.VerifySignature(dealerKey.Public()))
	quote.Price = 13.0
	assert.False(t, quote.VerifySignature(dealerKey.Public()))
}

func TestRFQQuoteRejectedForNonDesignatedDealer(t *testing.T) {
	bc := newRFQTestBlockchain(t)
	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)

	request, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 10, 12.5, time.Now().Unix()+300)
	require.NoError(t, err)
	quote, err := NewRFQQuote(dealerKey, request.ID, 12.0, 10, time.Now().Unix()+300)
	require.NoError(t, err)

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: request.RequesterKey, RequiredSigs: 0}, Action: RFQActionRequest, Request: *request}})
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: quote.DealerKey, RequiredSigs: 0}, Action: RFQActionQuote, Quote: *quote}})

	assert.Empty(t, bc.RFQQuotes[request.ID])
	require.NotNil(t, bc.RFQRequests[request.ID])
	assert.Equal(t, RFQRequestStatusOpen, bc.RFQRequests[request.ID].Status)
}

func TestRFQAccept_HappyPathAndDoubleAcceptRejected(t *testing.T) {
	bc := newRFQTestBlockchain(t)
	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	otherDealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)

	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", dealerKey, "549300ACMECORP0020")
	otherDealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", otherDealerKey, "549300ACMECORP0021")
	bc.Assets["ASSET-001"] = &Asset{ID: "ASSET-001", Name: "Alpha", Currency: "EUR", AssetType: AssetTypeEquity, CirculatingSupply: 20}
	bc.Holdings[HoldingKey(dealerKeyStr, "ASSET-001")] = &AssetHolding{AssetID: "ASSET-001", HolderID: dealerKeyStr, Balance: 20}
	bc.Holdings[HoldingKey(otherDealerKeyStr, "ASSET-001")] = &AssetHolding{AssetID: "ASSET-001", HolderID: otherDealerKeyStr, Balance: 20}

	request, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 10, 12.5, time.Now().Unix()+300)
	require.NoError(t, err)
	quote1, err := NewRFQQuote(dealerKey, request.ID, 12.0, 10, time.Now().Unix()+300)
	require.NoError(t, err)
	quote2, err := NewRFQQuote(otherDealerKey, request.ID, 12.2, 10, time.Now().Unix()+300)
	require.NoError(t, err)

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionRequest, Request: *request}})
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: dealerKeyStr, RequiredSigs: 0}, Action: RFQActionQuote, Quote: *quote1}})
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: otherDealerKeyStr, RequiredSigs: 0}, Action: RFQActionQuote, Quote: *quote2}})
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionAccept, Request: *request, AcceptID: quote1.ID}})

	require.Len(t, bc.Trades, 1)
	assert.Equal(t, RFQRequestStatusAccepted, bc.RFQRequests[request.ID].Status)
	assert.Equal(t, RFQQuoteStatusAccepted, bc.RFQQuotes[request.ID][0].Status)
	assert.Equal(t, RFQQuoteStatusRejected, bc.RFQQuotes[request.ID][1].Status)
	assert.InDelta(t, 10.0, bc.Holdings[HoldingKey(requesterKeyStr, "ASSET-001")].Balance, 1e-9)
	assert.InDelta(t, 10.0, bc.Holdings[HoldingKey(dealerKeyStr, "ASSET-001")].Balance, 1e-9)
	assert.Len(t, bc.RegulatoryReports, 1)

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionAccept, Request: *request, AcceptID: quote1.ID}})
	assert.Len(t, bc.Trades, 1)
}

// TestRFQAccept_PartialFill_LeavesRemainderOpen verifies the settleRFQFill fix:
// accepting a quote smaller than the request's remaining quantity reduces the
// request's Quantity and leaves it Quoted (not force-closed), so the balance
// can still be filled by another quote. Only once the remainder is fully
// consumed does the request transition to Accepted and its other quotes get
// rejected.
func TestRFQAccept_PartialFill_LeavesRemainderOpen(t *testing.T) {
	bc := newRFQTestBlockchain(t)
	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	otherDealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)

	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", dealerKey, "549300ACMECORP0023")
	otherDealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", otherDealerKey, "549300ACMECORP0024")
	bc.Assets["ASSET-001"] = &Asset{ID: "ASSET-001", Name: "Alpha", Currency: "EUR", AssetType: AssetTypeEquity, CirculatingSupply: 20}
	bc.Holdings[HoldingKey(dealerKeyStr, "ASSET-001")] = &AssetHolding{AssetID: "ASSET-001", HolderID: dealerKeyStr, Balance: 20}
	bc.Holdings[HoldingKey(otherDealerKeyStr, "ASSET-001")] = &AssetHolding{AssetID: "ASSET-001", HolderID: otherDealerKeyStr, Balance: 20}

	// Requester wants 10 units; dealer only quotes 4 (partial), otherDealer quotes 10.
	request, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 10, 12.5, time.Now().Unix()+300)
	require.NoError(t, err)
	quote1, err := NewRFQQuote(dealerKey, request.ID, 12.0, 4, time.Now().Unix()+300)
	require.NoError(t, err)
	quote2, err := NewRFQQuote(otherDealerKey, request.ID, 12.2, 10, time.Now().Unix()+300)
	require.NoError(t, err)

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionRequest, Request: *request}})
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: dealerKeyStr, RequiredSigs: 0}, Action: RFQActionQuote, Quote: *quote1}})
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: otherDealerKeyStr, RequiredSigs: 0}, Action: RFQActionQuote, Quote: *quote2}})

	// Accept the smaller quote first: only 4 of the 10 requested units are filled.
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionAccept, Request: *request, AcceptID: quote1.ID}})

	require.Len(t, bc.Trades, 1)
	assert.InDelta(t, 4.0, bc.Trades[0].Quantity, 1e-9)
	require.NotNil(t, bc.RFQRequests[request.ID])
	assert.Equal(t, RFQRequestStatusQuoted, bc.RFQRequests[request.ID].Status,
		"request must remain open (Quoted) after a partial fill, not be force-closed")
	assert.InDelta(t, 6.0, bc.RFQRequests[request.ID].Quantity, 1e-9,
		"remaining quantity must be reduced by the filled amount")
	assert.Equal(t, RFQQuoteStatusAccepted, bc.RFQQuotes[request.ID][0].Status)
	assert.Equal(t, RFQQuoteStatusActive, bc.RFQQuotes[request.ID][1].Status,
		"sibling active quotes must NOT be rejected while the request still has an unfilled balance")

	// Accept the second quote for the remaining balance: request is now fully filled.
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionAccept, Request: *request, AcceptID: quote2.ID}})

	require.Len(t, bc.Trades, 2)
	assert.InDelta(t, 6.0, bc.Trades[1].Quantity, 1e-9)
	assert.Equal(t, RFQRequestStatusAccepted, bc.RFQRequests[request.ID].Status)
	assert.InDelta(t, 0.0, bc.RFQRequests[request.ID].Quantity, 1e-9)
	assert.Equal(t, RFQQuoteStatusAccepted, bc.RFQQuotes[request.ID][1].Status)
	assert.InDelta(t, 10.0, bc.Holdings[HoldingKey(requesterKeyStr, "ASSET-001")].Balance, 1e-9)
	assert.InDelta(t, 16.0, bc.Holdings[HoldingKey(dealerKeyStr, "ASSET-001")].Balance, 1e-9)
	assert.InDelta(t, 14.0, bc.Holdings[HoldingKey(otherDealerKeyStr, "ASSET-001")].Balance, 1e-9)
}

func TestExpireRFQRequestsQuotesAndCancel(t *testing.T) {
	bc := newRFQTestBlockchain(t)
	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)

	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", dealerKey, "549300ACMECORP0022")
	req := &RFQRequest{ID: "req-1", AssetID: "ASSET-001", RequesterKey: requesterKeyStr, Side: OrderSideBid, Quantity: 5, ExpiresAt: time.Now().Unix() - 1, Status: RFQRequestStatusOpen}
	quote := &RFQQuote{ID: "q-1", RequestID: req.ID, DealerKey: dealerKeyStr, Price: 10, Quantity: 5, ExpiresAt: time.Now().Unix() - 1, Status: RFQQuoteStatusActive}
	bc.RFQRequests[req.ID] = req
	bc.RFQQuotes[req.ID] = []*RFQQuote{quote}

	bc.ExpireRFQRequests()
	bc.ExpireRFQQuotes()
	assert.Equal(t, RFQRequestStatusExpired, req.Status)
	assert.Equal(t, RFQQuoteStatusExpired, quote.Status)

	openReq := &RFQRequest{ID: "req-2", AssetID: "ASSET-001", RequesterKey: requesterKeyStr, Side: OrderSideBid, Quantity: 5, ExpiresAt: time.Now().Unix() + 300, Status: RFQRequestStatusOpen}
	activeQuote := &RFQQuote{ID: "q-2", RequestID: openReq.ID, DealerKey: dealerKeyStr, Price: 11, Quantity: 5, ExpiresAt: time.Now().Unix() + 300, Status: RFQQuoteStatusActive}
	bc.RFQRequests[openReq.ID] = openReq
	bc.RFQQuotes[openReq.ID] = []*RFQQuote{activeQuote}
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionCancel, Request: *openReq}})
	assert.Equal(t, RFQRequestStatusCancelled, bc.RFQRequests[openReq.ID].Status)
	assert.Equal(t, RFQQuoteStatusRejected, bc.RFQQuotes[openReq.ID][0].Status)
}

func TestPersistence_SaveAndLoadState_RoundTripRFQState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rfq.db")
	bs, err := OpenBlockStore(path)
	require.NoError(t, err)
	defer bs.Close()

	bc := newRFQTestBlockchain(t)
	bc.RFQRequests["req-1"] = &RFQRequest{ID: "req-1", AssetID: "ASSET-001", RequesterKey: "buyer", Quantity: 5, ExpiresAt: time.Now().Unix() + 300, Status: RFQRequestStatusQuoted}
	bc.RFQQuotes["req-1"] = []*RFQQuote{{ID: "quote-1", RequestID: "req-1", DealerKey: "dealer", Price: 10, Quantity: 5, ExpiresAt: time.Now().Unix() + 300, Status: RFQQuoteStatusActive}}
	require.NoError(t, bs.SaveState(bc, 9))

	bc2 := newRFQTestBlockchain(t)
	lastApplied, err := bs.LoadState(bc2)
	require.NoError(t, err)
	assert.Equal(t, 9, lastApplied)
	require.NotNil(t, bc2.RFQRequests["req-1"])
	assert.Equal(t, RFQRequestStatusQuoted, bc2.RFQRequests["req-1"].Status)
	require.Len(t, bc2.RFQQuotes["req-1"], 1)
	assert.Equal(t, RFQQuoteStatusActive, bc2.RFQQuotes["req-1"][0].Status)
}

// ---------------------------------------------------------------------------
// Phase C3 — RFQ envelope encryption wiring
// ---------------------------------------------------------------------------

// seedEncryptionKeyForWallet attaches an X25519 encryption public key to
// walletKey's CredentialAttestation (creating one if it doesn't already
// exist), mirroring what commitIssuedCredential does in production.
func seedEncryptionKeyForWallet(t *testing.T, bc *Blockchain, walletKey string, pub [32]byte) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString(pub[:])
	if cred := bc.Credentials[walletKey]; cred != nil {
		cred.EncryptionPublicKey = b64
		return
	}
	bc.Credentials[walletKey] = &CredentialAttestation{WalletPublicKey: walletKey, EncryptionPublicKey: b64}
}

func TestRecipientPubKeysForRFQ_CollectsRequesterDealerAndDelegate(t *testing.T) {
	bc := newRFQTestBlockchain(t)

	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	requesterEncKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var requesterPub [32]byte
	copy(requesterPub[:], requesterEncKP.PublicBytes())
	seedEncryptionKeyForWallet(t, bc, requesterKeyStr, requesterPub)

	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", dealerKey, "549300ACMECORP0030")
	dealerEncKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var dealerPub [32]byte
	copy(dealerPub[:], dealerEncKP.PublicBytes())
	seedEncryptionKeyForWallet(t, bc, dealerKeyStr, dealerPub)

	delegateEncKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var delegatePub [32]byte
	copy(delegatePub[:], delegateEncKP.PublicBytes())
	bc.Delegates = append(bc.Delegates, Node{EncryptionPublicKey: delegatePub})

	recipients, err := bc.RecipientPubKeysForRFQ("ASSET-001", requesterKeyStr)
	require.NoError(t, err)
	assert.ElementsMatch(t, [][32]byte{requesterPub, dealerPub, delegatePub}, recipients)
}

func TestRecipientPubKeysForRFQ_DeduplicatesAndErrorsWhenEmpty(t *testing.T) {
	bc := newRFQTestBlockchain(t)

	_, err := bc.RecipientPubKeysForRFQ("ASSET-001", "unknown-wallet")
	require.Error(t, err, "no recipient with a configured encryption key should error")

	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	encKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var pub [32]byte
	copy(pub[:], encKP.PublicBytes())
	seedEncryptionKeyForWallet(t, bc, requesterKeyStr, pub)

	// Delegate reuses the same key as the requester — must be deduplicated.
	bc.Delegates = append(bc.Delegates, Node{EncryptionPublicKey: pub})

	recipients, err := bc.RecipientPubKeysForRFQ("ASSET-001", requesterKeyStr)
	require.NoError(t, err)
	assert.Equal(t, [][32]byte{pub}, recipients)
}

func TestTryOpenRFQEnvelope_NoNodeKeyConfiguredFails(t *testing.T) {
	bc := newRFQTestBlockchain(t)
	recipientKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var recipientPub [32]byte
	copy(recipientPub[:], recipientKP.PublicBytes())

	env, err := SealRFQFields(RFQSensitiveFields{Quantity: 5, LimitPrice: 10}, [][32]byte{recipientPub})
	require.NoError(t, err)

	_, err = bc.tryOpenRFQEnvelope(env)
	require.Error(t, err, "a node with no NodeEncryptionKeyPair configured must not be able to decrypt")
}

func TestTryOpenRFQEnvelope_NonRecipientNodeFails(t *testing.T) {
	bc := newRFQTestBlockchain(t)
	recipientKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var recipientPub [32]byte
	copy(recipientPub[:], recipientKP.PublicBytes())

	env, err := SealRFQFields(RFQSensitiveFields{Quantity: 5, LimitPrice: 10}, [][32]byte{recipientPub})
	require.NoError(t, err)

	// bc's own node key is a *different* keypair, not a recipient of env.
	observerKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = observerKP

	_, err = bc.tryOpenRFQEnvelope(env)
	require.Error(t, err, "a node that is not a recipient of the envelope must not be able to decrypt it")
}

// TestApplyRFQRequest_DecryptsEnvelopeForRecipientNode is an integration test
// for Phase C3: when this node's NodeEncryptionKeyPair matches a recipient
// of the request's Envelope, applyRFQRequest (invoked via SealRFQBlock) must
// recover the real Quantity/LimitPrice into the canonical bc.RFQRequests
// entry, even though the transaction's own Quantity/LimitPrice fields are
// zeroed (as the sealing API handler would send them).
func TestApplyRFQRequest_DecryptsEnvelopeForRecipientNode(t *testing.T) {
	bc := newRFQTestBlockchain(t)

	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())

	nodeKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = nodeKP
	var nodePub [32]byte
	copy(nodePub[:], nodeKP.PublicBytes())

	env, err := SealRFQFields(RFQSensitiveFields{Quantity: 42, LimitPrice: 9.5}, [][32]byte{nodePub})
	require.NoError(t, err)

	req, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 42, 9.5, time.Now().Unix()+300)
	require.NoError(t, err)
	// Simulate the API handler's on-chain copy: sensitive fields zeroed,
	// envelope attached.
	onChainReq := *req
	onChainReq.Quantity = 0
	onChainReq.LimitPrice = 0
	onChainReq.Envelope = env

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionRequest, Request: onChainReq}})

	stored := bc.RFQRequests[req.ID]
	require.NotNil(t, stored)
	assert.InDelta(t, 42.0, stored.Quantity, 1e-9, "recipient node must recover plaintext Quantity from the envelope")
	assert.InDelta(t, 9.5, stored.LimitPrice, 1e-9, "recipient node must recover plaintext LimitPrice from the envelope")
}

// TestApplyRFQRequest_NonRecipientNodeSeesZeroValues confirms the
// deliberate, documented Phase C limitation: a node without a matching
// NodeEncryptionKeyPair (e.g. a non-delegate observer) cannot decrypt the
// envelope and stores zero-valued Quantity/LimitPrice, exactly matching what
// the broadcast block payload itself carries for it.
func TestApplyRFQRequest_NonRecipientNodeSeesZeroValues(t *testing.T) {
	bc := newRFQTestBlockchain(t)

	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())

	otherKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var otherPub [32]byte
	copy(otherPub[:], otherKP.PublicBytes())

	// bc has no NodeEncryptionKeyPair configured at all (observer node).
	env, err := SealRFQFields(RFQSensitiveFields{Quantity: 42, LimitPrice: 9.5}, [][32]byte{otherPub})
	require.NoError(t, err)

	req, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 42, 9.5, time.Now().Unix()+300)
	require.NoError(t, err)
	onChainReq := *req
	onChainReq.Quantity = 0
	onChainReq.LimitPrice = 0
	onChainReq.Envelope = env

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionRequest, Request: onChainReq}})

	stored := bc.RFQRequests[req.ID]
	require.NotNil(t, stored)
	assert.Zero(t, stored.Quantity)
	assert.Zero(t, stored.LimitPrice)
}

// TestApplyRFQQuote_DecryptsEnvelopeForRecipientNode mirrors
// TestApplyRFQRequest_DecryptsEnvelopeForRecipientNode for quotes: Price/
// Quantity are recovered from the Envelope by a recipient node.
func TestApplyRFQQuote_DecryptsEnvelopeForRecipientNode(t *testing.T) {
	bc := newRFQTestBlockchain(t)

	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	requesterKeyStr := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKeyStr := seedDesignatedMarketMaker(t, bc, "ASSET-001", dealerKey, "549300ACMECORP0031")

	nodeKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	bc.NodeEncryptionKeyPair = nodeKP
	var nodePub [32]byte
	copy(nodePub[:], nodeKP.PublicBytes())

	request, err := NewRFQRequest(requesterKey, "ASSET-001", OrderSideBid, 10, 12.5, time.Now().Unix()+300)
	require.NoError(t, err)
	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: requesterKeyStr, RequiredSigs: 0}, Action: RFQActionRequest, Request: *request}})

	env, err := SealRFQFields(RFQSensitiveFields{Price: 11.75, Quantity: 10}, [][32]byte{nodePub})
	require.NoError(t, err)
	quote, err := NewRFQQuote(dealerKey, request.ID, 11.75, 10, time.Now().Unix()+300)
	require.NoError(t, err)
	onChainQuote := *quote
	onChainQuote.Price = 0
	onChainQuote.Quantity = 0
	onChainQuote.Envelope = env

	bc.SealRFQBlock([]RFQTransaction{{Tx: Transaction{Sender: dealerKeyStr, RequiredSigs: 0}, Action: RFQActionQuote, Quote: onChainQuote}})

	require.Len(t, bc.RFQQuotes[request.ID], 1)
	stored := bc.RFQQuotes[request.ID][0]
	assert.InDelta(t, 11.75, stored.Price, 1e-9, "recipient node must recover plaintext Price from the envelope")
	assert.InDelta(t, 10.0, stored.Quantity, 1e-9, "recipient node must recover plaintext Quantity from the envelope")
}
