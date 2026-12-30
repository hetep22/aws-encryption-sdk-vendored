# aws-encryption-sdk-vendored

A Go module that pins the [AWS Encryption SDK for Go](https://github.com/aws/aws-encryption-sdk)
and the [AWS Cryptographic Material Providers Library](https://github.com/aws/aws-cryptographic-material-providers-library)
(MPL) and vendors them, together with all of their dependencies (including the AWS SDK KMS
client), into `vendor/` so they build with no network access.

Both libraries are **v0.4.0 (pre-1.0)**, so the API may change between releases.

## Keyrings: what "offline" means

| Keyring | Network at runtime? | Use it when |
|---|---|---|
| `RawAESKeyring` | **None.** Encrypt/decrypt run entirely locally | You manage a 256-bit wrapping key yourself |
| `KMSKeyring` | Calls AWS KMS (`GenerateDataKey` on encrypt, `Decrypt` on decrypt) | The wrapping key lives in KMS |

Either way the output is a standard AWS Encryption SDK message, readable by the Java, Python,
JavaScript, C, .NET, Rust and CLI implementations. The client uses the strictest commitment
policy, `REQUIRE_ENCRYPT_REQUIRE_DECRYPT` (the SDK default).

## Usage

```go
c, _ := esdkvendored.New()

// Fully offline:
kr, _ := c.RawAESKeyring(ctx, "my-app", "key-1", key32bytes)

// Or with KMS:
// kr, _ := c.KMSKeyring(ctx, kms.NewFromConfig(cfg), "arn:aws:kms:us-east-1:111122223333:key/...")

ct, _ := c.Encrypt(ctx, kr, []byte("secret"), map[string]string{"tenant": "acme"})
pt, _ := c.Decrypt(ctx, kr, ct, map[string]string{"tenant": "acme"})
```

The encryption context is authenticated but **not** encrypted, so don't put secrets in it.
On decrypt, every key/value you pass must match the message.

## Build / test offline

```sh
GOFLAGS=-mod=vendor GOPROXY=off go test ./...
```

The tests need no AWS account. They cover a raw AES round trip, rejection of a wrong key,
tampered ciphertext and a mismatched encryption context, and a KMS-keyring round trip against
a local fake KMS endpoint.

## Platform support

Builds on **Linux and macOS**. **Windows does not build** with MPL v0.4.0: upstream
`smithy-dafny-standard-library/Time_/externs.go` calls `syscall.Getrusage`, which only exists
on Unix-like systems. This needs an upstream fix.

## Updating

```sh
go get github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk@latest \
       github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl@latest
go mod tidy
go mod vendor
```

## Vendored modules

| Module | Version | License file |
|---|---|---|
| github.com/aws/aws-cryptographic-material-providers-library/releases/go/dynamodb | v0.4.0 | `vendor/github.com/aws/aws-cryptographic-material-providers-library/releases/go/dynamodb/LICENSE` |
| github.com/aws/aws-cryptographic-material-providers-library/releases/go/kms | v0.4.0 | `vendor/github.com/aws/aws-cryptographic-material-providers-library/releases/go/kms/LICENSE` |
| github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl | v0.4.0 | `vendor/github.com/aws/aws-cryptographic-material-providers-library/releases/go/mpl/LICENSE` |
| github.com/aws/aws-cryptographic-material-providers-library/releases/go/primitives | v0.4.0 | `vendor/github.com/aws/aws-cryptographic-material-providers-library/releases/go/primitives/LICENSE` |
| github.com/aws/aws-cryptographic-material-providers-library/releases/go/smithy-dafny-standard-library | v0.4.0 | `vendor/github.com/aws/aws-cryptographic-material-providers-library/releases/go/smithy-dafny-standard-library/LICENSE` |
| github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk | v0.4.0 | `vendor/github.com/aws/aws-encryption-sdk/releases/go/encryption-sdk/LICENSE` |
| github.com/aws/aws-sdk-go-v2 | v1.51.4 | `vendor/github.com/aws/aws-sdk-go-v2/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/config | v1.32.17 | `vendor/github.com/aws/aws-sdk-go-v2/config/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/credentials | v1.22.5 | `vendor/github.com/aws/aws-sdk-go-v2/credentials/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/feature/ec2/imds | v1.20.19 | `vendor/github.com/aws/aws-sdk-go-v2/feature/ec2/imds/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/internal/configsources | v1.5.22 | `vendor/github.com/aws/aws-sdk-go-v2/internal/configsources/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 | v2.8.22 | `vendor/github.com/aws/aws-sdk-go-v2/internal/endpoints/v2/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/internal/v4a | v1.5.22 | `vendor/github.com/aws/aws-sdk-go-v2/internal/v4a/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/dynamodb | v1.57.3 | `vendor/github.com/aws/aws-sdk-go-v2/service/dynamodb/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding | v1.13.34 | `vendor/github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery | v1.11.23 | `vendor/github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/internal/presigned-url | v1.14.22 | `vendor/github.com/aws/aws-sdk-go-v2/service/internal/presigned-url/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/kms | v1.66.2 | `vendor/github.com/aws/aws-sdk-go-v2/service/kms/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/signin | v1.16.5 | `vendor/github.com/aws/aws-sdk-go-v2/service/signin/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/sso | v1.41.5 | `vendor/github.com/aws/aws-sdk-go-v2/service/sso/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/ssooidc | v1.46.5 | `vendor/github.com/aws/aws-sdk-go-v2/service/ssooidc/LICENSE.txt` |
| github.com/aws/aws-sdk-go-v2/service/sts | v1.57.5 | `vendor/github.com/aws/aws-sdk-go-v2/service/sts/LICENSE.txt` |
| github.com/aws/smithy-go | v1.33.1 | `vendor/github.com/aws/smithy-go/LICENSE` |
| github.com/dafny-lang/DafnyRuntimeGo/v4 | v4.11.3 | `vendor/github.com/dafny-lang/DafnyRuntimeGo/v4/LICENSE` |
| github.com/google/uuid | v1.6.0 | `vendor/github.com/google/uuid/LICENSE` |
