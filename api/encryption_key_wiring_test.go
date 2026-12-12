package api

// Tests for Phase C1's dual-keypair wiring: commitIssuedCredential copies a
// wallet's X25519 encryption public key (submitted at registration time)
// onto the on-chain CredentialAttestation when the credential is issued.

import (
	"context"
	"encoding/base64"
	"testing"

	"gonetwork"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newEncryptionKeyWiringTestServer(t *testing.T) *Server {
	t.Helper()
	t.Setenv("GONETWORK_NO_P2P", "1")
	t.Setenv("GREENHOUSE_CONSENSUS_MODE", "http")

	bc := gonetwork.NewBlockchain(context.Background(), "encryption-key-wiring-test")
	operatorKey, err := gonetwork.GeneratePrivateKey()
	require.NoError(t, err)
	bc.OperatorKeyProvider = gonetwork.NewLocalKeyProvider(operatorKey)

	return NewServer(bc, ":0")
}

func TestCommitIssuedCredential_CopiesEncryptionPublicKeyFromRegistration(t *testing.T) {
	server := newEncryptionKeyWiringTestServer(t)
	walletKey := "wallet-with-encryption-key"

	kp, err := gonetwork.GenerateEncryptionKeyPair()
	require.NoError(t, err)
	encKeyB64 := base64.StdEncoding.EncodeToString(kp.PublicBytes())

	server.RegRegistry.Upsert(&gonetwork.RegistrationRecord{
		WalletKey:           walletKey,
		EncryptionPublicKey: encKeyB64,
	})

	att := &gonetwork.CredentialAttestation{
		WalletPublicKey: walletKey,
		InvestorClass:   gonetwork.InvestorClassRetail,
		KYCStatus:       gonetwork.KYCStatusVerified,
		Jurisdiction:    "GB",
		ExpiresAt:       9999999999,
	}
	server.commitIssuedCredential(att)

	stored := server.bc.Credentials[walletKey]
	require.NotNil(t, stored)
	assert.Equal(t, encKeyB64, stored.EncryptionPublicKey)
}

func TestCommitIssuedCredential_PreservesExplicitEncryptionPublicKey(t *testing.T) {
	server := newEncryptionKeyWiringTestServer(t)
	walletKey := "wallet-explicit-key"

	server.RegRegistry.Upsert(&gonetwork.RegistrationRecord{
		WalletKey:           walletKey,
		EncryptionPublicKey: "registry-value-should-not-be-used",
	})

	att := &gonetwork.CredentialAttestation{
		WalletPublicKey:     walletKey,
		InvestorClass:       gonetwork.InvestorClassRetail,
		KYCStatus:           gonetwork.KYCStatusVerified,
		Jurisdiction:        "GB",
		ExpiresAt:           9999999999,
		EncryptionPublicKey: "already-set-value",
	}
	server.commitIssuedCredential(att)

	stored := server.bc.Credentials[walletKey]
	require.NotNil(t, stored)
	assert.Equal(t, "already-set-value", stored.EncryptionPublicKey)
}

func TestCommitIssuedCredential_NoRegistrationRecord_LeavesEncryptionPublicKeyEmpty(t *testing.T) {
	server := newEncryptionKeyWiringTestServer(t)
	walletKey := "wallet-never-registered"

	att := &gonetwork.CredentialAttestation{
		WalletPublicKey: walletKey,
		InvestorClass:   gonetwork.InvestorClassRetail,
		KYCStatus:       gonetwork.KYCStatusVerified,
		Jurisdiction:    "GB",
		ExpiresAt:       9999999999,
	}
	server.commitIssuedCredential(att)

	stored := server.bc.Credentials[walletKey]
	require.NotNil(t, stored)
	assert.Empty(t, stored.EncryptionPublicKey)
}
