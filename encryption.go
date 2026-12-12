package gonetwork

// ---------------------------------------------------------------------------
// RFQ envelope encryption — Phase C2 (see PRIVACY_LAYER_IMPLEMENTATION_PLAN.md)
//
// Field-level envelope encryption for RFQ sensitive fields (Quantity,
// LimitPrice, Price), so the underlying RFQTransaction can still be broadcast
// in full over the existing single P2P gossip topic (see p2p.go) without
// exposing these fields to non-recipient observers. Recipients are the RFQ
// requester, designated market makers, and the current dBFT delegate set
// (collected by Phase C3's recipientPubKeysForRFQ) — every recipient
// independently recovers the plaintext via its own X25519 EncryptionKeyPair
// (see keys.go), with no shared secret ever distributed out-of-band.
//
// Construction: a single random AES-256-GCM data key encrypts the fields
// once; that data key is then sealed individually for each recipient's
// public key via nacl/box's anonymous sealed-box construction
// (box.SealAnonymous/OpenAnonymous) — the sealing node needs no prior
// relationship with recipients, and a fresh ephemeral sender keypair is
// generated per recipient by SealAnonymous itself.
// ---------------------------------------------------------------------------

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"

	"golang.org/x/crypto/nacl/box"
)

// rfqDataKeySize is the AES-256 data-key size in bytes.
const rfqDataKeySize = 32

// RFQEnvelope carries an AES-256-GCM-encrypted RFQSensitiveFields payload
// plus a per-recipient sealed copy of the data key that decrypts it.
type RFQEnvelope struct {
	Nonce      [24]byte          `json:"nonce"`
	Ciphertext []byte            `json:"ciphertext"`
	Recipients map[string][]byte `json:"recipients"` // recipient pubkey (base64) -> sealed data key
}

// RFQSensitiveFields is the set of RFQ fields hidden from non-recipients via
// field-level envelope encryption.
type RFQSensitiveFields struct {
	Quantity, LimitPrice, Price, CommitmentAmount float64
}

func SealDealCommitmentAmount(amount float64, recipientPubKeys [][32]byte) (*RFQEnvelope, error) {
	if amount <= 0 {
		return nil, fmt.Errorf("commitment amount must be greater than zero")
	}
	return SealRFQFields(RFQSensitiveFields{CommitmentAmount: amount}, recipientPubKeys)
}

func OpenDealCommitmentAmount(env *RFQEnvelope, recipientPub, recipientPriv [32]byte) (float64, error) {
	fields, err := OpenRFQFields(env, recipientPub, recipientPriv)
	if err != nil {
		return 0, err
	}
	if fields.CommitmentAmount <= 0 {
		return 0, fmt.Errorf("decrypted commitment amount must be greater than zero")
	}
	return fields.CommitmentAmount, nil
}

// SealRFQFields encrypts fields once under a fresh random AES-256-GCM data
// key, then seals that data key individually for each entry in
// recipientPubKeys via box.SealAnonymous. Returns an error if
// recipientPubKeys is empty (an envelope with no recipients can never be
// opened by anyone) or if any cryptographic operation fails.
func SealRFQFields(fields RFQSensitiveFields, recipientPubKeys [][32]byte) (*RFQEnvelope, error) {
	if len(recipientPubKeys) == 0 {
		return nil, fmt.Errorf("SealRFQFields: at least one recipient public key is required")
	}

	plaintext, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("SealRFQFields: failed to marshal fields: %w", err)
	}

	dataKey := make([]byte, rfqDataKeySize)
	if _, err := io.ReadFull(rand.Reader, dataKey); err != nil {
		return nil, fmt.Errorf("SealRFQFields: failed to generate data key: %w", err)
	}

	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, fmt.Errorf("SealRFQFields: cipher init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("SealRFQFields: GCM init: %w", err)
	}

	var nonce [24]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:gcm.NonceSize()]); err != nil {
		return nil, fmt.Errorf("SealRFQFields: failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce[:gcm.NonceSize()], plaintext, nil)

	recipients := make(map[string][]byte, len(recipientPubKeys))
	for _, pub := range recipientPubKeys {
		pubCopy := pub
		sealed, err := box.SealAnonymous(nil, dataKey, &pubCopy, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("SealRFQFields: failed to seal data key for a recipient: %w", err)
		}
		recipients[base64.StdEncoding.EncodeToString(pub[:])] = sealed
	}

	return &RFQEnvelope{Nonce: nonce, Ciphertext: ciphertext, Recipients: recipients}, nil
}

// OpenRFQFields decrypts env for the caller identified by
// (recipientPub, recipientPriv). Returns an error if the caller's public key
// has no entry in env.Recipients, if the sealed data key fails to
// authenticate, or if the ciphertext fails to authenticate/decrypt.
func OpenRFQFields(env *RFQEnvelope, recipientPub, recipientPriv [32]byte) (*RFQSensitiveFields, error) {
	if env == nil {
		return nil, fmt.Errorf("OpenRFQFields: envelope is nil")
	}

	sealed, ok := env.Recipients[base64.StdEncoding.EncodeToString(recipientPub[:])]
	if !ok {
		return nil, fmt.Errorf("OpenRFQFields: caller is not a recipient of this envelope")
	}

	dataKey, ok := box.OpenAnonymous(nil, sealed, &recipientPub, &recipientPriv)
	if !ok {
		return nil, fmt.Errorf("OpenRFQFields: failed to open sealed data key")
	}

	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, fmt.Errorf("OpenRFQFields: cipher init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("OpenRFQFields: GCM init: %w", err)
	}

	plaintext, err := gcm.Open(nil, env.Nonce[:gcm.NonceSize()], env.Ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("OpenRFQFields: failed to decrypt ciphertext (wrong key or tampered data): %w", err)
	}

	var fields RFQSensitiveFields
	if err := json.Unmarshal(plaintext, &fields); err != nil {
		return nil, fmt.Errorf("OpenRFQFields: failed to unmarshal decrypted fields: %w", err)
	}
	return &fields, nil
}
