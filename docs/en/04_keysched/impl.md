# Implementing the Key Schedule

On this page, we implement HKDF-Expand-Label and the Key Schedule in `key_schedule.go`.

## Implement HKDF-Expand-Label

RFC 9846 defines HKDF-Expand-Label as follows.

> ```c
> HKDF-Expand-Label(Secret, Label, Context, Length) =
>     HKDF-Expand(Secret, HkdfLabel, Length)
>
> Where HkdfLabel is specified as:
>
> struct {
>     uint16 length = Length;
>     opaque label<7..255> = "tls13 " + Label;
>     opaque context<0..255> = Context;
> } HkdfLabel;
> ```
>
> Source: [RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label is a function that turns `HkdfLabel` into bytes and passes it to HKDF-Expand as info. We implement the `hkdfLabel` struct first, then the `hkdfExpandLabel` function.

### Implement HkdfLabel

We turn the RFC's `HkdfLabel` directly into the Go struct `hkdfLabel`. Every TLS 1.3 label is prefixed with `"tls13 "`, so the constructor `newHkdfLabel` adds it. `label` and `context` are variable-length fields of up to 255 bytes, so the `marshal` method uses `withUint8Length` to prepend a 1-byte length to each.

::: code-group

```go [key_schedule.go]
package tls13

type hkdfLabel struct {
	length  uint16
	label   string
	context []byte
}

func newHkdfLabel(label string, context []byte, length int) *hkdfLabel {
	return &hkdfLabel{
		length:  uint16(length),
		label:   "tls13 " + label,
		context: context,
	}
}

func (l *hkdfLabel) marshal() []byte {
	b := appendUint16(nil, l.length)
	b = append(b, withUint8Length([]byte(l.label))...)
	return append(b, withUint8Length(l.context)...)
}
```

:::

### Implement hkdfExpandLabel

`hkdfExpandLabel` turns the `hkdfLabel` struct created by `newHkdfLabel` into bytes with the `marshal` method and passes those bytes to `hkdf.Expand` as `info`. `hkdf.Expand` takes `info` as a `string`, but a Go `string` can hold arbitrary bytes, so the conversion does not change the contents.

::: code-group

```go [key_schedule.go]
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := newHkdfLabel(label, context, length)
	out, err := hkdf.Expand(sha256.New, secret, string(hkdfLabel.marshal()), length)
	if err != nil {
		panic(err)
	}
	return out
}
```

:::

## Build the Key Schedule

We turn the Key Schedule figure into Go functions, from top to bottom.

### Compute the Transcript Hash

`transcript` appends the handshake messages sent and received with `write`, and `sum` returns the hash at that point. The `Sum` method of `hash.Hash` does not change the state, so we can keep calling `write` after calling `sum`.

The Transcript Hash is needed many times during the handshake. Deriving the handshake keys uses the hash up to ServerHello, verifying the server's Finished uses the hash up to CertificateVerify, and so on: we use hashes of the same message sequence, from the beginning up to different points, at different times. Storing the messages and hashing them all together each time would give the same value, but SHA-256 returns the same hash whether the data is fed in several pieces or all at once. Therefore, if we feed each message to the hash function with `Write` in the order it arrives, we do not need to keep all the messages, and we do not need to recompute from the beginning. Go's `crypto/tls` uses the same approach.

::: code-group

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/sha256"
	"hash"
)

type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	return &transcript{h: sha256.New()}
}

func (t *transcript) write(msg []byte) {
	t.h.Write(msg)
}

func (t *transcript) sum() []byte {
	return t.h.Sum(nil)
}
```

:::

### Implement HKDF-Extract and Derive-Secret

`hkdfExtract` is a function that reorders the arguments of `hkdf.Extract` to match the RFC's `HKDF-Extract(salt, IKM)`. Go's `hkdf.Extract` takes `IKM` first, so we make it possible to write calls in the same order as the RFC's formula. `deriveSecret` is the RFC's Derive-Secret and outputs 32 bytes, the hash length.

::: code-group

```go [key_schedule.go]
func hkdfExtract(salt, ikm []byte) []byte {
	secret, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return secret
}

func deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return hkdfExpandLabel(secret, label, transcriptHash, sha256.Size)
}
```

:::

### Derive the Secret of Each Stage

`deriveEarlySecret`, `deriveHandshakeSecret`, and `deriveMainSecret` correspond to the Early Secret, Handshake Secret, and Main Secret stages of the [Key Schedule figure](/en/04_keysched/schedule#overview-of-the-derivation-tree). For the Handshake Secret and the Main Secret, we Extract with a salt made from the previous stage's secret with `"derived"`. The `Messages` for `"derived"` is empty, so we pass the SHA-256 of an empty byte string as `context`.

::: code-group

```go [key_schedule.go]
func deriveEarlySecret() []byte {
	zeros := make([]byte, sha256.Size)
	return hkdfExtract(zeros, zeros)
}

func deriveHandshakeSecret(sharedSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(deriveEarlySecret(), "derived", emptyHash[:])
	return hkdfExtract(salt, sharedSecret)
}

func deriveMainSecret(handshakeSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(handshakeSecret, "derived", emptyHash[:])
	return hkdfExtract(salt, make([]byte, sha256.Size))
}
```

:::

This book does not use PSK, so the Early Secret is a fixed value computed from 32 bytes of zeros. However, it is needed to create the salt for the Handshake Secret, so it cannot be omitted.

## Code Written on This Page

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
├── client_hello.go
├── extensions.go
├── server_hello.go
└── key_schedule.go
```

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/sha256"
	"hash"
)

type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	return &transcript{h: sha256.New()}
}

func (t *transcript) write(msg []byte) {
	t.h.Write(msg)
}

func (t *transcript) sum() []byte {
	return t.h.Sum(nil)
}

func hkdfExtract(salt, ikm []byte) []byte {
	secret, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return secret
}

func deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return hkdfExpandLabel(secret, label, transcriptHash, sha256.Size)
}

func deriveEarlySecret() []byte {
	zeros := make([]byte, sha256.Size)
	return hkdfExtract(zeros, zeros)
}

func deriveHandshakeSecret(sharedSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(deriveEarlySecret(), "derived", emptyHash[:])
	return hkdfExtract(salt, sharedSecret)
}

func deriveMainSecret(handshakeSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(handshakeSecret, "derived", emptyHash[:])
	return hkdfExtract(salt, make([]byte, sha256.Size))
}

type hkdfLabel struct {
	length  uint16
	label   string
	context []byte
}

func newHkdfLabel(label string, context []byte, length int) *hkdfLabel {
	return &hkdfLabel{
		length:  uint16(length),
		label:   "tls13 " + label,
		context: context,
	}
}

func (l *hkdfLabel) marshal() []byte {
	b := appendUint16(nil, l.length)
	b = append(b, withUint8Length([]byte(l.label))...)
	return append(b, withUint8Length(l.context)...)
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := newHkdfLabel(label, context, length)
	out, err := hkdf.Expand(sha256.New, secret, string(hkdfLabel.marshal()), length)
	if err != nil {
		panic(err)
	}
	return out
}
```

:::
