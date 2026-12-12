package gonetwork

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	"golang.org/x/crypto/sha3"

	"gonetwork/zk"
)

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

// InvestorClass classifies a participant for regulatory eligibility checks.
type InvestorClass string

const (
	InvestorClassRetail       InvestorClass = "retail"
	InvestorClassProfessional InvestorClass = "professional"
	InvestorClassEligibleCP   InvestorClass = "eligible_cp"
	InvestorClassAccredited   InvestorClass = "accredited"
)

// KYCStatus tracks the KYC verification state of a participant wallet.
type KYCStatus string

const (
	KYCStatusNone     KYCStatus = "none"
	KYCStatusPending  KYCStatus = "pending"
	KYCStatusVerified KYCStatus = "verified"
	KYCStatusRejected KYCStatus = "rejected"
	KYCStatusExpired  KYCStatus = "expired"
)

// IdentityCredential is held off-chain by the wallet owner and the registry.
// It contains NO personal data — only verifiable claims (class, jurisdiction, expiry).
// The registry signs it; the wallet owner presents it when challenged.
type IdentityCredential struct {
	WalletPublicKey   string
	InvestorClass     InvestorClass
	KYCStatus         KYCStatus
	Jurisdiction      string // ISO 3166-1 alpha-2
	IssuedAt          int64
	ExpiresAt         int64
	RegistryID        string // base64-encoded public key of the issuing registry node
	RegistrySignature []byte // Ed25519 sig over all fields (with RegistrySignature=nil)
}

// CredentialAttestation is the on-chain record of a participant's verified identity.
// Only the credential hash and a duplication of the eligibility fields live on-chain —
// no personal data is committed to the blockchain.
type CredentialAttestation struct {
	WalletPublicKey   string
	CredentialHash    string        // SHA3-256 hex of the IdentityCredential JSON (pre-signature; same hash that RegistrySignature covers)
	InvestorClass     InvestorClass // duplicated for fast on-chain eligibility checks
	KYCStatus         KYCStatus     // duplicated for fast on-chain eligibility checks
	Jurisdiction      string        // duplicated for fast on-chain eligibility checks
	ExpiresAt         int64
	RegistrySignature []byte // same signature as on the parent IdentityCredential
	// EncryptionPublicKey is the wallet's base64-encoded X25519 public key
	// (see keys.go EncryptionKeyPair), submitted by the wallet client at
	// registration time (RegistrationRecord.EncryptionPublicKey) and copied
	// here by commitIssuedCredential when the credential is issued. Used by
	// Phase C's RFQ envelope encryption to identify recipients — the wallet's
	// private half never leaves the client. Empty for wallets onboarded
	// before Phase C.
	EncryptionPublicKey string `json:"encryption_public_key,omitempty"`
}

// CredentialTransaction is broadcast via P2P when the registry issues an attestation.
// It is included in a block, committing the credential on-chain.
type CredentialTransaction struct {
	Attestation CredentialAttestation
}

// ---------------------------------------------------------------------------
// IdentityRegistry interface
// ---------------------------------------------------------------------------

// IdentityRegistry is the interface both the mock and any future live KYC provider
// must implement. All identity checks in assets.go and orderbook.go use this
// interface — never a concrete type.
type IdentityRegistry interface {
	// IssueCredential creates and signs an attestation for a wallet.
	// In production this is called by the registry operator after off-chain KYC.
	// In the mock it is called immediately with no checks.
	IssueCredential(
		walletKey string,
		class InvestorClass,
		jurisdiction string,
		validForDays int,
	) (*CredentialAttestation, error)

	// VerifyCredential checks that a wallet has a valid, non-expired credential.
	VerifyCredential(walletKey string) (*CredentialAttestation, error)

	// RegistryPublicKey returns the registry's public key for signature verification.
	RegistryPublicKey() *PublicKey

	// IssueClaim issues and signs a topic-scoped Claim for walletKey, using the
	// same registry key that signs CredentialAttestations via IssueCredential.
	// Part of the Phase 2 claim-topic architecture (see claims.go).
	IssueClaim(walletKey string, topic ClaimTopic, data string, validForDays int) (*Claim, error)

	// IssueZKEligibilityCommitment computes a MiMC commitment binding
	// rawAttribute to a freshly generated random salt, returning the
	// commitment (to be stored on-chain via NewClaimWithCommitment) and the
	// salt. rawAttribute and salt are returned once, out-of-band, to the
	// wallet holder — never persisted server-side — so only the holder can
	// later construct a ZKClaimProof witness proving knowledge of
	// (rawAttribute, salt) satisfying the stored commitment. Part of the
	// Phase B4 real ZK-KYC proof-issuance path (see
	// PRIVACY_LAYER_IMPLEMENTATION_PLAN.md).
	IssueZKEligibilityCommitment(walletKey string, topic ClaimTopic, rawAttribute string) (commitmentHash string, salt []byte, err error)
}

// computeZKEligibilityCommitment derives a MiMC commitment binding
// rawAttribute (SHA3-256-encoded into a field element) to a freshly
// generated random salt, returning the commitment as a hex string and the
// raw salt bytes. Shared by every IdentityRegistry implementation's
// IssueZKEligibilityCommitment, mirroring how NewIdentityCredential is the
// single choke point for CredentialAttestation issuance.
func computeZKEligibilityCommitment(rawAttribute string) (commitmentHash string, salt []byte, err error) {
	salt = make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return "", nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	attrDigest := sha3.Sum256([]byte(rawAttribute))
	attrInt := new(big.Int).SetBytes(attrDigest[:])
	saltInt := new(big.Int).SetBytes(salt)
	commitment := zk.CommitmentHash(attrInt, saltInt)
	return hex.EncodeToString(commitment.Bytes()), salt, nil
}

// ---------------------------------------------------------------------------
// IdentityCredential functions
// ---------------------------------------------------------------------------

// NormalizeInvestorClass maps MiFID II classification vocabulary used by
// RegistrationRecord.Classification.Class ("elective_professional",
// "eligible_counterparty") to the canonical on-chain InvestorClass constants
// used by CredentialAttestation and every eligibility check in this codebase.
// Called from NewIdentityCredential — the single choke point through which all
// three IdentityRegistry implementations (Mock, Operator, Onfido) issue
// credentials — so every CredentialAttestation carries a canonical class value
// regardless of which vocabulary the caller used. Unrecognised values pass
// through unchanged.
func NormalizeInvestorClass(class InvestorClass) InvestorClass {
	switch class {
	case "elective_professional":
		return InvestorClassProfessional
	case "eligible_counterparty":
		return InvestorClassEligibleCP
	default:
		return class
	}
}

// NewIdentityCredential creates and signs a new identity credential.
// The credential is signed by the registry key; any mutation is detectable.
func NewIdentityCredential(
	walletKey string,
	class InvestorClass,
	jurisdiction string,
	validForDays int,
	registryKey *PrivateKey,
) (*IdentityCredential, error) {
	if walletKey == "" {
		return nil, fmt.Errorf("wallet key must not be empty")
	}
	if jurisdiction == "" {
		return nil, fmt.Errorf("jurisdiction must not be empty")
	}
	if registryKey == nil {
		return nil, fmt.Errorf("registry key must not be nil")
	}
	if validForDays <= 0 {
		return nil, fmt.Errorf("validForDays must be greater than zero")
	}
	class = NormalizeInvestorClass(class)

	now := time.Now().Unix()
	registryID := base64.StdEncoding.EncodeToString(registryKey.Public().Bytes())

	c := &IdentityCredential{
		WalletPublicKey:   walletKey,
		InvestorClass:     class,
		KYCStatus:         KYCStatusVerified,
		Jurisdiction:      jurisdiction,
		IssuedAt:          now,
		ExpiresAt:         now + int64(validForDays)*86400,
		RegistryID:        registryID,
		RegistrySignature: nil, // must be nil during signing
	}

	data, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal credential for signing: %w", err)
	}
	hash := sha3.Sum256(data)
	c.RegistrySignature = registryKey.Sign(hash[:]).Bytes()

	return c, nil
}

// VerifySignature checks the registry's Ed25519 signature on the credential.
// Returns false if the credential has been tampered with.
func (c *IdentityCredential) VerifySignature(registryPubKey *PublicKey) bool {
	credCopy := *c
	credCopy.RegistrySignature = nil
	data, err := json.Marshal(credCopy)
	if err != nil {
		return false
	}
	hash := sha3.Sum256(data)
	sig := &Signature{value: c.RegistrySignature}
	return sig.Verify(registryPubKey, hash[:])
}

// IsExpired returns true if the credential has passed its expiry timestamp.
func (c *IdentityCredential) IsExpired() bool {
	return time.Now().Unix() > c.ExpiresAt
}

// ToAttestation converts an IdentityCredential into an on-chain CredentialAttestation.
// CredentialHash is the SHA3-256 of the credential JSON with RegistrySignature set to
// nil — the same pre-signature hash that RegistrySignature actually covers. This allows
// ValidateBlock to verify the signature on-chain without the full IdentityCredential.
func (c *IdentityCredential) ToAttestation() *CredentialAttestation {
	credCopy := *c
	credCopy.RegistrySignature = nil
	data, _ := json.Marshal(credCopy)
	hash := sha3.Sum256(data)

	return &CredentialAttestation{
		WalletPublicKey:   c.WalletPublicKey,
		CredentialHash:    hex.EncodeToString(hash[:]),
		InvestorClass:     c.InvestorClass,
		KYCStatus:         c.KYCStatus,
		Jurisdiction:      c.Jurisdiction,
		ExpiresAt:         c.ExpiresAt,
		RegistrySignature: c.RegistrySignature,
	}
}

// ---------------------------------------------------------------------------
// CredentialAttestation functions
// ---------------------------------------------------------------------------

// IsValid returns true if the credential is verified and has not expired.
func (a *CredentialAttestation) IsValid() bool {
	return a.KYCStatus == KYCStatusVerified && time.Now().Unix() <= a.ExpiresAt
}

// IsAccredited returns true if the credential is valid and the investor class
// is above retail (professional, eligible counterparty, or accredited).
func (a *CredentialAttestation) IsAccredited() bool {
	return a.IsValid() && a.InvestorClass != InvestorClassRetail
}

// ---------------------------------------------------------------------------
// MockIdentityRegistry
// ---------------------------------------------------------------------------

// MockIdentityRegistry implements IdentityRegistry using real Ed25519 keys.
// Credentials are issued instantly with no off-chain checks.
// It is the test double used in all tests that involve identity.
type MockIdentityRegistry struct {
	registryKey *PrivateKey
	registryPub *PublicKey
	credentials map[string]*CredentialAttestation
}

// NewMockIdentityRegistry generates a fresh Ed25519 registry key and returns
// a ready-to-use MockIdentityRegistry.
func NewMockIdentityRegistry() (*MockIdentityRegistry, error) {
	key, err := GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate registry key: %w", err)
	}
	pub := key.Public()
	return &MockIdentityRegistry{
		registryKey: key,
		registryPub: pub,
		credentials: make(map[string]*CredentialAttestation),
	}, nil
}

// IssueCredential creates and stores an attestation for walletKey.
func (r *MockIdentityRegistry) IssueCredential(
	walletKey string,
	class InvestorClass,
	jurisdiction string,
	validForDays int,
) (*CredentialAttestation, error) {
	cred, err := NewIdentityCredential(walletKey, class, jurisdiction, validForDays, r.registryKey)
	if err != nil {
		return nil, err
	}
	attestation := cred.ToAttestation()
	r.credentials[walletKey] = attestation
	return attestation, nil
}

// VerifyCredential returns the stored attestation for walletKey, or an error
// if no credential has been issued.
func (r *MockIdentityRegistry) VerifyCredential(walletKey string) (*CredentialAttestation, error) {
	a, ok := r.credentials[walletKey]
	if !ok {
		return nil, fmt.Errorf("no credential found for wallet %s", walletKey)
	}
	return a, nil
}

// RegistryPublicKey returns the registry's public key for signature verification.
func (r *MockIdentityRegistry) RegistryPublicKey() *PublicKey {
	return r.registryPub
}

// IssueClaim creates and signs a topic-scoped Claim for walletKey.
func (r *MockIdentityRegistry) IssueClaim(walletKey string, topic ClaimTopic, data string, validForDays int) (*Claim, error) {
	return NewClaim(topic, "", walletKey, data, validForDays, r.registryKey)
}

// IssueZKEligibilityCommitment implements IdentityRegistry.
func (r *MockIdentityRegistry) IssueZKEligibilityCommitment(walletKey string, topic ClaimTopic, rawAttribute string) (string, []byte, error) {
	return computeZKEligibilityCommitment(rawAttribute)
}
