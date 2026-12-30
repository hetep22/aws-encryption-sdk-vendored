// Package esdkvendored pins the AWS Encryption SDK for Go and the AWS
// Cryptographic Material Providers Library (MPL) and vendors them, along with
// all of their dependencies (including the AWS SDK KMS client), into ./vendor
// so they can be built offline.
//
// Two kinds of keyring are wrapped here:
//
//   - RawAESKeyring: you supply a 256-bit wrapping key; encrypt/decrypt run
//     entirely locally with no network access.
//   - KMSKeyring: the data key is generated/unwrapped by AWS KMS, so
//     Encrypt/Decrypt make KMS API calls at runtime.
//
// Both produce standard AWS Encryption SDK messages, interoperable with the
// Java, Python, JavaScript, C, .NET, Rust and CLI implementations.
package esdkvendored

import (
	"context"
	"fmt"

	mpl "github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl/awscryptographymaterialproviderssmithygenerated"
	mpltypes "github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl/awscryptographymaterialproviderssmithygeneratedtypes"
	esdk "github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk/awscryptographyencryptionsdksmithygenerated"
	esdktypes "github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk/awscryptographyencryptionsdksmithygeneratedtypes"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// Keyring is an MPL keyring usable with Encrypt and Decrypt.
type Keyring = mpltypes.IKeyring

// Client bundles an Encryption SDK client and a Material Providers client.
type Client struct {
	ESDK *esdk.Client
	MPL  *mpl.Client
}

// New returns a Client using the strictest commitment policy,
// REQUIRE_ENCRYPT_REQUIRE_DECRYPT (the SDK default).
func New() (*Client, error) {
	policy := mpltypes.ESDKCommitmentPolicyRequireEncryptRequireDecrypt
	e, err := esdk.NewClient(esdktypes.AwsEncryptionSdkConfig{CommitmentPolicy: &policy})
	if err != nil {
		return nil, fmt.Errorf("encryption sdk client: %w", err)
	}
	m, err := mpl.NewClient(mpltypes.MaterialProvidersConfig{})
	if err != nil {
		return nil, fmt.Errorf("material providers client: %w", err)
	}
	return &Client{ESDK: e, MPL: m}, nil
}

// RawAESKeyring returns a keyring that wraps data keys locally with a 256-bit
// AES-GCM key. namespace and name identify the key and must match on decrypt.
func (c *Client) RawAESKeyring(ctx context.Context, namespace, name string, key []byte) (Keyring, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("raw AES wrapping key must be 32 bytes, got %d", len(key))
	}
	return c.MPL.CreateRawAesKeyring(ctx, mpltypes.CreateRawAesKeyringInput{
		KeyNamespace: namespace,
		KeyName:      name,
		WrappingKey:  key,
		WrappingAlg:  mpltypes.AesWrappingAlgAlgAes256GcmIv12Tag16,
	})
}

// KMSKeyring returns a keyring that uses the given KMS key (full key ARN) via
// kmsClient. Encrypt and Decrypt will call KMS.
func (c *Client) KMSKeyring(ctx context.Context, kmsClient *kms.Client, keyARN string) (Keyring, error) {
	return c.MPL.CreateAwsKmsKeyring(ctx, mpltypes.CreateAwsKmsKeyringInput{
		KmsClient: kmsClient,
		KmsKeyId:  keyARN,
	})
}

// Encrypt encrypts plaintext under keyring. encryptionContext is
// authenticated (not secret) metadata stored in the message.
func (c *Client) Encrypt(ctx context.Context, keyring Keyring, plaintext []byte, encryptionContext map[string]string) ([]byte, error) {
	out, err := c.ESDK.Encrypt(ctx, esdktypes.EncryptInput{
		Plaintext:         plaintext,
		EncryptionContext: encryptionContext,
		Keyring:           keyring,
	})
	if err != nil {
		return nil, err
	}
	return out.Ciphertext, nil
}

// Decrypt decrypts an Encryption SDK message. If expectedContext is non-nil,
// every key/value in it must be present in the message's encryption context.
func (c *Client) Decrypt(ctx context.Context, keyring Keyring, ciphertext []byte, expectedContext map[string]string) ([]byte, error) {
	out, err := c.ESDK.Decrypt(ctx, esdktypes.DecryptInput{
		Ciphertext:        ciphertext,
		EncryptionContext: expectedContext,
		Keyring:           keyring,
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
