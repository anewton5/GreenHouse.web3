package gonetwork

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealRFQFields_AuthorizedRecipientDecrypts(t *testing.T) {
	kp, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var pub, priv [32]byte
	copy(pub[:], kp.PublicBytes())
	priv = kp.priv

	fields := RFQSensitiveFields{Quantity: 100, LimitPrice: 12.5, Price: 12.75}
	env, err := SealRFQFields(fields, [][32]byte{pub})
	require.NoError(t, err)
	require.NotNil(t, env)

	got, err := OpenRFQFields(env, pub, priv)
	require.NoError(t, err)
	assert.Equal(t, fields, *got)
}

func TestOpenRFQFields_NonRecipientFails(t *testing.T) {
	kp, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var pub [32]byte
	copy(pub[:], kp.PublicBytes())

	fields := RFQSensitiveFields{Quantity: 10, LimitPrice: 1, Price: 1}
	env, err := SealRFQFields(fields, [][32]byte{pub})
	require.NoError(t, err)

	// A different keypair — never granted access to this envelope.
	otherKP, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var otherPub, otherPriv [32]byte
	copy(otherPub[:], otherKP.PublicBytes())
	otherPriv = otherKP.priv

	_, err = OpenRFQFields(env, otherPub, otherPriv)
	assert.Error(t, err)
}

func TestOpenRFQFields_TamperedCiphertextFails(t *testing.T) {
	kp, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var pub, priv [32]byte
	copy(pub[:], kp.PublicBytes())
	priv = kp.priv

	fields := RFQSensitiveFields{Quantity: 5, LimitPrice: 2, Price: 2.1}
	env, err := SealRFQFields(fields, [][32]byte{pub})
	require.NoError(t, err)

	tampered := *env
	tamperedCiphertext := append([]byte(nil), env.Ciphertext...)
	tamperedCiphertext[0] ^= 0xFF
	tampered.Ciphertext = tamperedCiphertext

	_, err = OpenRFQFields(&tampered, pub, priv)
	assert.Error(t, err)
}

func TestSealRFQFields_MultipleRecipientsAllDecryptIndependently(t *testing.T) {
	kp1, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	kp2, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	kp3, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)

	var pub1, priv1, pub2, priv2, pub3, priv3 [32]byte
	copy(pub1[:], kp1.PublicBytes())
	priv1 = kp1.priv
	copy(pub2[:], kp2.PublicBytes())
	priv2 = kp2.priv
	copy(pub3[:], kp3.PublicBytes())
	priv3 = kp3.priv

	fields := RFQSensitiveFields{Quantity: 250, LimitPrice: 99.99, Price: 100.5}
	env, err := SealRFQFields(fields, [][32]byte{pub1, pub2, pub3})
	require.NoError(t, err)
	require.Len(t, env.Recipients, 3)

	for _, recipient := range []struct {
		pub, priv [32]byte
	}{
		{pub1, priv1},
		{pub2, priv2},
		{pub3, priv3},
	} {
		got, err := OpenRFQFields(env, recipient.pub, recipient.priv)
		require.NoError(t, err)
		assert.Equal(t, fields, *got)
	}
}

func TestSealRFQFields_NoRecipients_ReturnsError(t *testing.T) {
	_, err := SealRFQFields(RFQSensitiveFields{Quantity: 1}, nil)
	assert.Error(t, err)
}

func TestOpenRFQFields_NilEnvelope_ReturnsError(t *testing.T) {
	kp, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var pub, priv [32]byte
	copy(pub[:], kp.PublicBytes())
	priv = kp.priv

	_, err = OpenRFQFields(nil, pub, priv)
	assert.Error(t, err)
}

func TestSealDealCommitmentAmount_AuthorizedRecipientDecrypts(t *testing.T) {
	keyPair, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var publicKey [32]byte
	copy(publicKey[:], keyPair.PublicBytes())

	envelope, err := SealDealCommitmentAmount(250_000, [][32]byte{publicKey})
	require.NoError(t, err)
	amount, err := OpenDealCommitmentAmount(envelope, publicKey, keyPair.priv)
	require.NoError(t, err)
	assert.InDelta(t, 250_000.0, amount, 1e-9)
}

func TestOpenDealCommitmentAmount_NonRecipientFails(t *testing.T) {
	recipient, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	observer, err := GenerateEncryptionKeyPair()
	require.NoError(t, err)
	var recipientPub, observerPub [32]byte
	copy(recipientPub[:], recipient.PublicBytes())
	copy(observerPub[:], observer.PublicBytes())

	envelope, err := SealDealCommitmentAmount(250_000, [][32]byte{recipientPub})
	require.NoError(t, err)
	_, err = OpenDealCommitmentAmount(envelope, observerPub, observer.priv)
	require.Error(t, err)
}
