package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"gonetwork"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newComplianceRBACServer(t *testing.T) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")
	t.Setenv("GREENHOUSE_ADMIN_WALLET_KEYS", "admin-wallet")
	t.Setenv("GREENHOUSE_COMPLIANCE_READ_WALLET_KEYS", "compliance-reader")

	bc := gonetwork.NewBlockchain(context.Background(), "compliance-rbac-test")
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	bc.OperatorKeyProvider = gonetwork.NewLocalKeyProvider(operatorKey)

	bc.PendingSARs["sar-1"] = &gonetwork.SARDraft{
		ID:          "sar-1",
		SenderKey:   "sender",
		ReceiverKey: "receiver",
		AssetID:     "ASSET-1",
		Amount:      100,
		Currency:    "EUR",
		Reason:      "flag",
		MatchedList: "pep",
		CreatedAt:   100,
		Status:      gonetwork.SARStatusPending,
	}

	return NewServer(bc, ":0")
}

func issueToken(t *testing.T, s *Server, wallet string) string {
	t.Helper()
	tok, err := s.issueJWT(wallet)
	require.NoError(t, err)
	return tok
}

func performAuthedRequest(t *testing.T, s *Server, method, path, wallet, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+issueToken(t, s, wallet))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func TestJwtComplianceRead_ComplianceReadWallet_CanList(t *testing.T) {
	s := newComplianceRBACServer(t)
	rec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/sar", "compliance-reader", "")
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestJwtComplianceRead_ComplianceReadWallet_CannotResolve(t *testing.T) {
	s := newComplianceRBACServer(t)
	rec := performAuthedRequest(t, s, http.MethodPost, "/v1/compliance/sar/sar-1/resolve", "compliance-reader", `{"action":"file"}`)
	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestJwtComplianceRead_AdminWallet_CanListAndResolve(t *testing.T) {
	s := newComplianceRBACServer(t)

	listRec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/sar", "admin-wallet", "")
	require.Equal(t, http.StatusOK, listRec.Code)

	resolveRec := performAuthedRequest(t, s, http.MethodPost, "/v1/compliance/sar/sar-1/resolve", "admin-wallet", `{"action":"file"}`)
	require.Equal(t, http.StatusOK, resolveRec.Code)

	var sar gonetwork.SARDraft
	require.NoError(t, json.NewDecoder(resolveRec.Body).Decode(&sar))
	assert.Equal(t, gonetwork.SARStatusFiled, sar.Status)
	assert.Equal(t, "admin-wallet", sar.ResolvedBy)
}

func TestJwtComplianceRead_UnrelatedWallet_Forbidden(t *testing.T) {
	s := newComplianceRBACServer(t)
	rec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/sar", "unrelated-wallet", "")
	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestHandleListSARs_Pagination_DefaultAndMaxLimit(t *testing.T) {
	s := newComplianceRBACServer(t)
	s.bc.PendingSARs = make(map[string]*gonetwork.SARDraft)
	for i := 0; i < 600; i++ {
		id := "sar-" + strconv.Itoa(i)
		s.bc.PendingSARs[id] = &gonetwork.SARDraft{
			ID:          id,
			SenderKey:   "sender",
			ReceiverKey: "receiver",
			AssetID:     "ASSET-1",
			Amount:      100,
			Currency:    "EUR",
			Reason:      "flag",
			MatchedList: "pep",
			CreatedAt:   int64(i),
			Status:      gonetwork.SARStatusPending,
		}
	}

	defaultRec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/sar", "compliance-reader", "")
	require.Equal(t, http.StatusOK, defaultRec.Code)
	var defaultResp struct {
		Count  int                   `json:"count"`
		Total  int                   `json:"total"`
		Limit  int                   `json:"limit"`
		Offset int                   `json:"offset"`
		SARs   []*gonetwork.SARDraft `json:"sars"`
	}
	require.NoError(t, json.NewDecoder(defaultRec.Body).Decode(&defaultResp))
	assert.Equal(t, 50, defaultResp.Count)
	assert.Equal(t, 600, defaultResp.Total)
	assert.Equal(t, 50, defaultResp.Limit)
	assert.Equal(t, 0, defaultResp.Offset)
	require.Len(t, defaultResp.SARs, 50)
	assert.Equal(t, int64(0), defaultResp.SARs[0].CreatedAt)
	assert.Equal(t, int64(49), defaultResp.SARs[49].CreatedAt)

	maxRec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/sar?limit=999", "compliance-reader", "")
	require.Equal(t, http.StatusOK, maxRec.Code)
	var maxResp struct {
		Count int `json:"count"`
		Total int `json:"total"`
		Limit int `json:"limit"`
	}
	require.NoError(t, json.NewDecoder(maxRec.Body).Decode(&maxResp))
	assert.Equal(t, 500, maxResp.Count)
	assert.Equal(t, 600, maxResp.Total)
	assert.Equal(t, 500, maxResp.Limit)
}

func TestHandleListSARs_DateRangeFilter(t *testing.T) {
	s := newComplianceRBACServer(t)
	s.bc.PendingSARs = map[string]*gonetwork.SARDraft{
		"sar-a": {
			ID:          "sar-a",
			SenderKey:   "sender",
			ReceiverKey: "receiver",
			AssetID:     "ASSET-1",
			Amount:      100,
			Currency:    "EUR",
			Reason:      "flag",
			MatchedList: "pep",
			CreatedAt:   100,
			Status:      gonetwork.SARStatusPending,
		},
		"sar-b": {
			ID:          "sar-b",
			SenderKey:   "sender",
			ReceiverKey: "receiver",
			AssetID:     "ASSET-1",
			Amount:      100,
			Currency:    "EUR",
			Reason:      "flag",
			MatchedList: "pep",
			CreatedAt:   200,
			Status:      gonetwork.SARStatusPending,
		},
		"sar-c": {
			ID:          "sar-c",
			SenderKey:   "sender",
			ReceiverKey: "receiver",
			AssetID:     "ASSET-1",
			Amount:      100,
			Currency:    "EUR",
			Reason:      "flag",
			MatchedList: "pep",
			CreatedAt:   300,
			Status:      gonetwork.SARStatusPending,
		},
	}

	rec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/sar?since=150&until=250", "compliance-reader", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		Count int                   `json:"count"`
		SARs  []*gonetwork.SARDraft `json:"sars"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.Equal(t, 1, resp.Count)
	require.Len(t, resp.SARs, 1)
	assert.Equal(t, "sar-b", resp.SARs[0].ID)
}

func TestHandleListSTORs_Pagination_DefaultAndMaxLimit(t *testing.T) {
	s := newComplianceRBACServer(t)
	s.bc.PendingSTORs = make(map[string]*gonetwork.STORDraft)
	for i := 0; i < 600; i++ {
		id := "stor-" + strconv.Itoa(i)
		s.bc.PendingSTORs[id] = &gonetwork.STORDraft{
			ID:          id,
			Category:    gonetwork.STORMarketManipulation,
			AssetID:     "ASSET-1",
			OrderID:     "order-1",
			WalletKey:   "wallet-1",
			Description: "pattern",
			DetectedAt:  int64(i),
			Resolution:  gonetwork.STORResolutionPendingReview,
		}
	}

	defaultRec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/stor", "compliance-reader", "")
	require.Equal(t, http.StatusOK, defaultRec.Code)
	var defaultResp struct {
		Count  int                    `json:"count"`
		Total  int                    `json:"total"`
		Limit  int                    `json:"limit"`
		Offset int                    `json:"offset"`
		STORs  []*gonetwork.STORDraft `json:"stors"`
	}
	require.NoError(t, json.NewDecoder(defaultRec.Body).Decode(&defaultResp))
	assert.Equal(t, 50, defaultResp.Count)
	assert.Equal(t, 600, defaultResp.Total)
	assert.Equal(t, 50, defaultResp.Limit)
	assert.Equal(t, 0, defaultResp.Offset)
	require.Len(t, defaultResp.STORs, 50)
	assert.Equal(t, int64(0), defaultResp.STORs[0].DetectedAt)
	assert.Equal(t, int64(49), defaultResp.STORs[49].DetectedAt)

	maxRec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/stor?limit=999", "compliance-reader", "")
	require.Equal(t, http.StatusOK, maxRec.Code)
	var maxResp struct {
		Count int `json:"count"`
		Total int `json:"total"`
		Limit int `json:"limit"`
	}
	require.NoError(t, json.NewDecoder(maxRec.Body).Decode(&maxResp))
	assert.Equal(t, 500, maxResp.Count)
	assert.Equal(t, 600, maxResp.Total)
	assert.Equal(t, 500, maxResp.Limit)
}

func TestHandleListSTORs_DateRangeFilter(t *testing.T) {
	s := newComplianceRBACServer(t)
	s.bc.PendingSTORs = map[string]*gonetwork.STORDraft{
		"stor-a": {
			ID:          "stor-a",
			Category:    gonetwork.STORMarketManipulation,
			AssetID:     "ASSET-1",
			OrderID:     "order-1",
			WalletKey:   "wallet-a",
			Description: "pattern-a",
			DetectedAt:  100,
			Resolution:  gonetwork.STORResolutionPendingReview,
		},
		"stor-b": {
			ID:          "stor-b",
			Category:    gonetwork.STORMarketManipulation,
			AssetID:     "ASSET-1",
			OrderID:     "order-2",
			WalletKey:   "wallet-b",
			Description: "pattern-b",
			DetectedAt:  200,
			Resolution:  gonetwork.STORResolutionPendingReview,
		},
		"stor-c": {
			ID:          "stor-c",
			Category:    gonetwork.STORMarketManipulation,
			AssetID:     "ASSET-1",
			OrderID:     "order-3",
			WalletKey:   "wallet-c",
			Description: "pattern-c",
			DetectedAt:  300,
			Resolution:  gonetwork.STORResolutionPendingReview,
		},
	}

	rec := performAuthedRequest(t, s, http.MethodGet, "/v1/compliance/stor?since=150&until=250", "compliance-reader", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		Count int                    `json:"count"`
		STORs []*gonetwork.STORDraft `json:"stors"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.Equal(t, 1, resp.Count)
	require.Len(t, resp.STORs, 1)
	assert.Equal(t, "stor-b", resp.STORs[0].ID)
}

func TestHandleListInsiders_Pagination_DefaultAndMaxLimit(t *testing.T) {
	s := newComplianceRBACServer(t)
	s.bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Asset 1"}
	list := &gonetwork.InsiderList{AssetID: "ASSET-1"}
	for i := 0; i < 600; i++ {
		list.Add(&gonetwork.InsiderRecord{
			ID:            "ins-" + strconv.Itoa(i),
			FullName:      "Person " + strconv.Itoa(i),
			Role:          "Director",
			Organisation:  "Org",
			AddedAt:       int64(i),
			AddedByWallet: "admin-wallet",
			Reason:        "Access",
		})
	}
	s.bc.InsiderLists["ASSET-1"] = list

	defaultRec := performAuthedRequest(t, s, http.MethodGet, "/v1/assets/ASSET-1/insiders", "compliance-reader", "")
	require.Equal(t, http.StatusOK, defaultRec.Code)
	var defaultResp struct {
		Count   int                        `json:"count"`
		Total   int                        `json:"total"`
		Limit   int                        `json:"limit"`
		Offset  int                        `json:"offset"`
		Records []*gonetwork.InsiderRecord `json:"records"`
	}
	require.NoError(t, json.NewDecoder(defaultRec.Body).Decode(&defaultResp))
	assert.Equal(t, 50, defaultResp.Count)
	assert.Equal(t, 600, defaultResp.Total)
	assert.Equal(t, 50, defaultResp.Limit)
	assert.Equal(t, 0, defaultResp.Offset)
	require.Len(t, defaultResp.Records, 50)
	assert.Equal(t, int64(0), defaultResp.Records[0].AddedAt)
	assert.Equal(t, int64(49), defaultResp.Records[49].AddedAt)

	maxRec := performAuthedRequest(t, s, http.MethodGet, "/v1/assets/ASSET-1/insiders?limit=999", "compliance-reader", "")
	require.Equal(t, http.StatusOK, maxRec.Code)
	var maxResp struct {
		Count int `json:"count"`
		Total int `json:"total"`
		Limit int `json:"limit"`
	}
	require.NoError(t, json.NewDecoder(maxRec.Body).Decode(&maxResp))
	assert.Equal(t, 500, maxResp.Count)
	assert.Equal(t, 600, maxResp.Total)
	assert.Equal(t, 500, maxResp.Limit)
}

func TestHandleListInsiders_DateRangeFilter(t *testing.T) {
	s := newComplianceRBACServer(t)
	s.bc.Assets["ASSET-1"] = &gonetwork.Asset{ID: "ASSET-1", Name: "Asset 1"}
	s.bc.InsiderLists["ASSET-1"] = &gonetwork.InsiderList{
		AssetID: "ASSET-1",
		Records: []*gonetwork.InsiderRecord{
			{
				ID:            "ins-a",
				AssetID:       "ASSET-1",
				FullName:      "Person A",
				Role:          "Director",
				AddedAt:       100,
				AddedByWallet: "admin-wallet",
				Reason:        "Access A",
			},
			{
				ID:            "ins-b",
				AssetID:       "ASSET-1",
				FullName:      "Person B",
				Role:          "Director",
				AddedAt:       200,
				AddedByWallet: "admin-wallet",
				Reason:        "Access B",
			},
			{
				ID:            "ins-c",
				AssetID:       "ASSET-1",
				FullName:      "Person C",
				Role:          "Director",
				AddedAt:       300,
				AddedByWallet: "admin-wallet",
				Reason:        "Access C",
			},
		},
	}

	rec := performAuthedRequest(t, s, http.MethodGet, "/v1/assets/ASSET-1/insiders?since=150&until=250", "compliance-reader", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		Count   int                        `json:"count"`
		Records []*gonetwork.InsiderRecord `json:"records"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	require.Equal(t, 1, resp.Count)
	require.Len(t, resp.Records, 1)
	assert.Equal(t, "ins-b", resp.Records[0].ID)
}
