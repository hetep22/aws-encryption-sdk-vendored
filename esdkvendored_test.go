package esdkvendored

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

func randKey(t *testing.T) []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRawAESRoundTripAndFailures(t *testing.T) {
	ctx := context.Background()
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	kr, err := c.RawAESKeyring(ctx, "my-app", "key-1", randKey(t))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("attack at dawn")
	ec := map[string]string{"purpose": "test", "tenant": "acme"}

	ct, err := c.Encrypt(ctx, kr, plaintext, ec)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := c.Decrypt(ctx, kr, ct, map[string]string{"tenant": "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted %q, want %q", got, plaintext)
	}

	t.Run("wrong key", func(t *testing.T) {
		other, err := c.RawAESKeyring(ctx, "my-app", "key-1", randKey(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Decrypt(ctx, other, ct, nil); err == nil {
			t.Fatal("decrypt with wrong key succeeded")
		}
	})
	t.Run("tampered ciphertext", func(t *testing.T) {
		bad := bytes.Clone(ct)
		bad[len(bad)-20] ^= 0x01
		if _, err := c.Decrypt(ctx, kr, bad, nil); err == nil {
			t.Fatal("decrypt of tampered ciphertext succeeded")
		}
	})
	t.Run("encryption context mismatch", func(t *testing.T) {
		if _, err := c.Decrypt(ctx, kr, ct, map[string]string{"tenant": "evil"}); err == nil {
			t.Fatal("decrypt with mismatched encryption context succeeded")
		}
	})
	t.Run("bad key length", func(t *testing.T) {
		if _, err := c.RawAESKeyring(ctx, "my-app", "k", make([]byte, 16)); err == nil {
			t.Fatal("accepted 16-byte key")
		}
	})
}

// fakeKMS implements just enough of GenerateDataKey/Decrypt for the KMS keyring.
type fakeKMS struct {
	t     *testing.T
	keyID string
	mu    sync.Mutex
	keys  map[string][]byte // ciphertext blob (b64) -> data key
	calls []string
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		f.t.Errorf("request not SigV4-signed")
	}
	var req map[string]any
	body, _ := io.ReadAll(r.Body)
	json.Unmarshal(body, &req)
	op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, op)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	var resp map[string]any
	switch op {
	case "GenerateDataKey":
		n := 32
		if v, ok := req["NumberOfBytes"].(float64); ok {
			n = int(v)
		}
		dk := make([]byte, n)
		rand.Read(dk)
		blob := make([]byte, 48)
		rand.Read(blob)
		b := base64.StdEncoding.EncodeToString(blob)
		f.keys[b] = dk
		resp = map[string]any{"KeyId": f.keyID, "Plaintext": dk, "CiphertextBlob": blob}
	case "Decrypt":
		dk, ok := f.keys[req["CiphertextBlob"].(string)]
		if !ok {
			w.WriteHeader(400)
			io.WriteString(w, `{"__type":"InvalidCiphertextException","message":"bad blob"}`)
			return
		}
		resp = map[string]any{"KeyId": f.keyID, "Plaintext": dk}
	default:
		f.t.Errorf("unexpected KMS op %q", op)
		w.WriteHeader(400)
		return
	}
	json.NewEncoder(w).Encode(resp) // []byte fields marshal as base64, as KMS expects
}

func TestKMSKeyringAgainstFakeKMS(t *testing.T) {
	ctx := context.Background()
	const arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
	f := &fakeKMS{t: t, keyID: arn, keys: map[string][]byte{}}
	srv := httptest.NewServer(f)
	defer srv.Close()

	kmsClient := kms.New(kms.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint: aws.String(srv.URL),
	})
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	kr, err := c.KMSKeyring(ctx, kmsClient, arn)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("kms-wrapped secret")
	ct, err := c.Encrypt(ctx, kr, plaintext, map[string]string{"app": "demo"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(ctx, kr, ct, map[string]string{"app": "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted %q", got)
	}
	if strings.Join(f.calls, ",") != "GenerateDataKey,Decrypt" {
		t.Fatalf("KMS calls = %v", f.calls)
	}
}
