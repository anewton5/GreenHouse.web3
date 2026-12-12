package gonetwork

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func applyRFQTestBlock(bc *Blockchain, block Block) {
	bc.Mu.Lock()
	defer bc.Mu.Unlock()
	bc.applyBlockState(&block)
}

func TestApplyRFQRequest_MultiDelegate_AllReachSameComplianceVerdict(t *testing.T) {
	requesterKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	requesterWallet := base64.StdEncoding.EncodeToString(requesterKey.Public().Bytes())

	const assetID = "ASSET-C5"
	nodes := make([]*Blockchain, 3)
	keyPairs := make([]*EncryptionKeyPair, len(nodes))
	delegateKeys := make([][32]byte, len(nodes))
	for i := range nodes {
		keyPairs[i], err = GenerateEncryptionKeyPair()
		require.NoError(t, err)
		copy(delegateKeys[i][:], keyPairs[i].PublicBytes())
	}

	for i := range nodes {
		nodes[i] = newRFQTestBlockchain(t)
		nodes[i].NodeEncryptionKeyPair = keyPairs[i]
		for _, encryptionKey := range delegateKeys {
			nodes[i].Delegates = append(nodes[i].Delegates, Node{EncryptionPublicKey: encryptionKey})
		}
		dealerWallet := seedDesignatedMarketMaker(t, nodes[i], assetID, dealerKey, "549300ACMECORP0040")
		nodes[i].Assets[assetID] = &Asset{ID: assetID, Name: "C5 Asset", Currency: "EUR", AssetType: AssetTypeEquity, CirculatingSupply: 100}
		nodes[i].Holdings[HoldingKey(dealerWallet, assetID)] = &AssetHolding{AssetID: assetID, HolderID: dealerWallet, Balance: 100}
	}

	request, err := NewRFQRequest(requesterKey, assetID, OrderSideBid, 10, 12.5, time.Now().Unix()+300)
	require.NoError(t, err)
	requestEnvelope, err := SealRFQFields(RFQSensitiveFields{Quantity: 10, LimitPrice: 12.5}, delegateKeys)
	require.NoError(t, err)
	onChainRequest := *request
	onChainRequest.Quantity = 0
	onChainRequest.LimitPrice = 0
	onChainRequest.Envelope = requestEnvelope

	quote, err := NewRFQQuote(dealerKey, request.ID, 12, 10, time.Now().Unix()+300)
	require.NoError(t, err)
	quoteEnvelope, err := SealRFQFields(RFQSensitiveFields{Quantity: 10, Price: 12}, delegateKeys)
	require.NoError(t, err)
	onChainQuote := *quote
	onChainQuote.Quantity = 0
	onChainQuote.Price = 0
	onChainQuote.Envelope = quoteEnvelope

	requestBlock := Block{Index: 1, RFQTransactions: []RFQTransaction{{
		Tx: Transaction{Sender: requesterWallet, RequiredSigs: 0}, Action: RFQActionRequest, Request: onChainRequest,
	}}}
	quoteBlock := Block{Index: 2, RFQTransactions: []RFQTransaction{{
		Tx: Transaction{Sender: quote.DealerKey, RequiredSigs: 0}, Action: RFQActionQuote, Quote: onChainQuote,
	}}}
	acceptBlock := Block{Index: 3, RFQTransactions: []RFQTransaction{{
		Tx: Transaction{Sender: requesterWallet, RequiredSigs: 0}, Action: RFQActionAccept,
		Request: RFQRequest{ID: request.ID}, AcceptID: quote.ID,
	}}}

	complianceResults := make([]error, len(nodes))
	for i, node := range nodes {
		applyRFQTestBlock(node, requestBlock)
		applyRFQTestBlock(node, quoteBlock)

		storedRequest := node.RFQRequests[request.ID]
		require.NotNil(t, storedRequest)
		require.Len(t, node.RFQQuotes[request.ID], 1)
		storedQuote := node.RFQQuotes[request.ID][0]
		assert.InDelta(t, 10.0, storedRequest.Quantity, 1e-9)
		assert.InDelta(t, 12.5, storedRequest.LimitPrice, 1e-9)
		assert.InDelta(t, 12.0, storedQuote.Price, 1e-9)
		assert.InDelta(t, 10.0, storedQuote.Quantity, 1e-9)

		complianceResults[i] = node.ValidateRFQAcceptCompliance(
			requesterWallet, quote.DealerKey, node.Assets[assetID], storedRequest.Quantity, storedQuote.Price, "rfq:"+quote.ID,
		)
		applyRFQTestBlock(node, acceptBlock)
	}

	for i := 1; i < len(nodes); i++ {
		assert.Equal(t, complianceResults[0] == nil, complianceResults[i] == nil)
		assert.Equal(t, nodes[0].RFQRequests[request.ID].Status, nodes[i].RFQRequests[request.ID].Status)
		assert.Equal(t, nodes[0].RFQQuotes[request.ID][0].Status, nodes[i].RFQQuotes[request.ID][0].Status)
	}
	assert.NoError(t, complianceResults[0])
	assert.Equal(t, RFQRequestStatusAccepted, nodes[0].RFQRequests[request.ID].Status)
	assert.Equal(t, RFQQuoteStatusAccepted, nodes[0].RFQQuotes[request.ID][0].Status)
}

func TestNonDelegateObserver_CannotDecryptRFQEnvelope(t *testing.T) {
	delegateKey, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var delegatePub [32]byte
	copy(delegatePub[:], delegateKey.PublicBytes())

	requestEnvelope, err := SealRFQFields(RFQSensitiveFields{Quantity: 8, LimitPrice: 15}, [][32]byte{delegatePub})
	require.NoError(t, err)
	quoteEnvelope, err := SealRFQFields(RFQSensitiveFields{Quantity: 8, Price: 14.5}, [][32]byte{delegatePub})
	require.NoError(t, err)

	observer := newRFQTestBlockchain(t)
	dealerKey, err := GeneratePrivateKey()
	require.NoError(t, err)
	dealerWallet := seedDesignatedMarketMaker(t, observer, "ASSET-C5", dealerKey, "549300ACMECORP0041")
	observer.RFQRequests["request-c5"] = &RFQRequest{
		ID: "request-c5", AssetID: "ASSET-C5", RequesterKey: "requester", Status: RFQRequestStatusOpen,
		ExpiresAt: time.Now().Unix() + 300, Envelope: requestEnvelope,
	}
	applyRFQTestBlock(observer, Block{Index: 1, RFQTransactions: []RFQTransaction{{
		Action: RFQActionRequest, Request: *observer.RFQRequests["request-c5"],
	}}})

	observer.RFQQuotes["request-c5"] = nil
	applyRFQTestBlock(observer, Block{Index: 2, RFQTransactions: []RFQTransaction{{
		Action: RFQActionQuote,
		Quote: RFQQuote{ID: "quote-c5", RequestID: "request-c5", DealerKey: dealerWallet, Status: RFQQuoteStatusActive,
			ExpiresAt: time.Now().Unix() + 300, Envelope: quoteEnvelope},
	}}})

	_, err = observer.tryOpenRFQEnvelope(requestEnvelope)
	require.Error(t, err)
	assert.Zero(t, observer.RFQRequests["request-c5"].Quantity)
	assert.Zero(t, observer.RFQRequests["request-c5"].LimitPrice)
	require.Len(t, observer.RFQQuotes["request-c5"], 1)
	assert.Zero(t, observer.RFQQuotes["request-c5"][0].Quantity)
	assert.Zero(t, observer.RFQQuotes["request-c5"][0].Price)
}
