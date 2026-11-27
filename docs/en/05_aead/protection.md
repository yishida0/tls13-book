# Encrypting and Decrypting Records

On this page, we assemble the values that TLS 1.3 passes to AEAD and implement the processing that encrypts records and the processing that decrypts them in `record_protection.go`.

## Values TLS 1.3 Passes to AEAD

How exactly the values passed to AEAD are chosen depends on the protocol that uses it. When TLS 1.3 uses AES-128-GCM, they are as shown in Table 1.

| Input | General meaning | Value in TLS 1.3 |
|---|---|---|
| Key | A secret key shared by the sender and the receiver | The 16-byte `[sender]_write_key` derived from the traffic secret |
| Nonce | A one-time value never used twice with the same key | The XOR of the 12-byte `[sender]_write_iv` derived from the traffic secret and the sequence number |
| Plaintext | The data to encrypt | TLSInnerPlaintext |
| AAD | Data that is not encrypted but is covered by tamper detection | The 5-byte header of TLSCiphertext |

*Values TLS 1.3 passes to AEAD*

`[sender]` is replaced by `client` or `server`, depending on which side sends the record.

The `cipher.AEAD` returned by `newAESGCM` has `Seal`, which performs authenticated encryption, and `Open`, which performs authenticated decryption.

```go
ciphertext := aead.Seal(dst, nonce, plaintext, additionalData)
plaintext, err := aead.Open(dst, nonce, ciphertext, additionalData)
```

The key is not among the arguments of `Seal` and `Open`. This is because `cipher.AEAD` holds the key that was passed to `aes.NewCipher`.

`dst` is where the result is written; if you pass `nil`, `Seal` and `Open` create and return a new slice.

On this page, we create the key, iv, nonce, and AAD from Table 1 in order, and finally call `Seal` and `Open`.

## Key and IV

The traffic secret used in this book is a 32-byte value, and we do not use it directly as the AEAD key. AES-128-GCM needs two values with different purposes: a 16-byte key and a 12-byte iv. Therefore, from the same traffic secret, we derive `[sender]_write_key` and `[sender]_write_iv` with HKDF-Expand-Label, changing the label to `"key"` and `"iv"`.

> ```c
> [sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
> [sender]_write_iv  = HKDF-Expand-Label(Secret, "iv", "", iv_length)
> ```
>
> Source: [RFC 9846 §7.3 Traffic Key Calculation](https://datatracker.ietf.org/doc/html/rfc9846#section-7.3)

### Implementation

Implement the `trafficKeys` function, which takes both the key and the iv out of a traffic secret. The context is empty, so we pass `nil` to `hkdfExpandLabel`.

::: code-group

```go [key_schedule.go]
func trafficKeys(secret []byte) (key, iv []byte) {
	key = hkdfExpandLabel(secret, "key", nil, 16)
	iv = hkdfExpandLabel(secret, "iv", nil, 12)
	return key, iv
}
```

:::

## Nonce

A nonce (number used once) is a value used together with the key in encryption. Even when multiple pieces of data are encrypted with the same key, changing the nonce produces different encryption results.

With AEAD, the same key and nonce pair must not be reused. Therefore, TLS needs to prepare a different nonce for each record. On the other hand, for the receiver to decrypt a record, the sender and the receiver must each be able to generate the same nonce.

So TLS 1.3 generates nonces using a per-record sequence number. The sender and the receiver each manage the sequence number of encrypted records internally and increment it by 1 every time they process a record. Because TLS extracts records from a byte stream that TCP delivers in order, the sender's and the receiver's sequence numbers match in normal communication.
Therefore, both sides can compute the same nonce without sending the nonce itself.

TLS 1.3 generates the nonce for each record by combining a fixed iv derived from the traffic secret with the sequence number. The exact generation method is defined in [RFC 9846 §5.3](https://datatracker.ietf.org/doc/html/rfc9846#section-5.3). Put simply, it takes the following two steps.

1. Prepend 4 bytes of zeros to the 8-byte sequence number to make it 12 bytes, the same as the iv
2. Compute the XOR of the 12-byte sequence number and the iv

$$
\mathit{nonce} = \mathit{iv} \oplus (\texttt{00000000} \parallel \mathit{seq})
$$

<p class="math-note"><span>iv: 12-byte fixed value</span><span>seq: 8-byte sequence number</span><span>00000000: 4 bytes of zeros padding the left</span></p>

### Implementation

To create the nonce, we need to remember the sequence number, which changes every time a record is processed, across records. So we gather the values used to protect records in one direction into a struct called `recordProtection`. `recordProtection` holds three things: the `cipher.AEAD`, which holds the key inside it, the iv, and the sequence number.

The key, iv, and sequence number are managed separately for the sending direction and the receiving direction. In this book, we create one `recordProtection` for sending and one for receiving, and each counts its own sequence number.

`newRecordProtection` takes the key and the iv out of a traffic secret and creates a `recordProtection`. The sequence number starts at 0, so we leave `seq` at Go's zero value.

::: code-group

```go [record_protection.go]
type recordProtection struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordProtection(trafficSecret []byte) *recordProtection {
	key, iv := trafficKeys(trafficSecret)
	return &recordProtection{aead: newAESGCM(key), iv: iv}
}
```

:::

Prepare the `nextNonce` method, which creates a nonce from the iv and the sequence number. `nextNonce` creates the nonce by XORing the sequence number into the last 8 bytes of a 12-byte copy of the iv, and then advances the sequence number by one.

::: code-group

```go [record_protection.go]
func (p *recordProtection) nextNonce() []byte {
	nonce := make([]byte, len(p.iv))
	copy(nonce, p.iv)
	tail := nonce[len(nonce)-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^p.seq)
	p.seq++
	return nonce
}
```

:::

## AAD

In TLS 1.3, the 5-byte header of TLSCiphertext is used as the AAD.

> ```c
> additional_data = TLSCiphertext.opaque_type ||
>                   TLSCiphertext.legacy_record_version ||
>                   TLSCiphertext.length
> ```
>
> Source: [RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

![Header of a server record from RFC 8448. The 5-byte header becomes the AAD, and the length 02 a2 is the sum of 658 bytes of ciphertext and a 16-byte authentication tag](./img/12.svg)

The header is used as the AAD because it is data that must be sent unencrypted but whose tampering we want to detect.

Before decrypting, the receiver needs to read the header's `length` to know how much of the bytes arriving over TCP make up one record. Therefore, the sender cannot encrypt the header. On the other hand, a plaintext header can be rewritten by an attacker on the network path. If the header is included in the AAD, when the header is rewritten, the receiver notices the tampering because verification of the authentication tag fails.

### Implementation

The `additionalData` function builds the 5-byte header from the record type, version, and length and returns it as the AAD. When sending, the type is `0x17` and the version is `0x0303`. When receiving, the values from the received header are passed as they are. If the received values were replaced with fixed values, tampering with the header would not be reflected in the verification of the authentication tag.

::: code-group

```go [record_protection.go]
func additionalData(contentType ContentType, version TLSVersion, length int) []byte {
	return []byte{
		byte(contentType),
		byte(version >> 8), byte(version & 0xff),
		byte(length >> 8), byte(length),
	}
}
```

:::

## Implement Decryption and Encryption

Implement `decrypt`, which uses `Open`, and `encrypt`, which uses `Seal`. `decrypt` takes a `TLSPlaintext` containing the header and the ciphertext and returns the decrypted `tlsInnerPlaintext`. `encrypt` takes the data type and the content and returns the ciphertext and the authentication tag.

::: code-group

```go [record_protection.go]
func (p *recordProtection) decrypt(rec *TLSPlaintext) (*tlsInnerPlaintext, error) {
	innerBytes, err := p.aead.Open(nil, p.nextNonce(), rec.Payload, additionalData(rec.Type, rec.Version, int(rec.Length)))
	if err != nil {
		return nil, err
	}
	return parseTLSInnerPlaintext(innerBytes)
}

func (p *recordProtection) encrypt(contentType ContentType, plaintext []byte) (encryptedRecord []byte) {
	inner := &tlsInnerPlaintext{content: plaintext, contentType: contentType}
	innerBytes := inner.marshal()
	ciphertextLen := len(innerBytes) + p.aead.Overhead()
	return p.aead.Seal(nil, p.nextNonce(), innerBytes, additionalData(ContentTypeApplicationData, TLS_VERSION_1_2, ciphertextLen))
}
```

:::

The `length` in the AAD is the combined length of the ciphertext and the authentication tag. `decrypt` uses the received record's `Length`, and `encrypt` adds the length of the authentication tag (`Overhead()`, 16 bytes for AES-GCM) to the length of the TLSInnerPlaintext. If verification of the authentication tag fails, `Open` returns an error without returning the plaintext.

## Code Written on This Page

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── bytes.go
├── client_hello.go
├── common.go
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [record_protection.go]
package tls13

import (
	"crypto/cipher"
	"encoding/binary"
)

type recordProtection struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordProtection(trafficSecret []byte) *recordProtection {
	key, iv := trafficKeys(trafficSecret)
	return &recordProtection{aead: newAESGCM(key), iv: iv}
}

func (p *recordProtection) nextNonce() []byte {
	nonce := make([]byte, len(p.iv))
	copy(nonce, p.iv)
	tail := nonce[len(nonce)-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^p.seq)
	p.seq++
	return nonce
}

func additionalData(contentType ContentType, version TLSVersion, length int) []byte {
	return []byte{
		byte(contentType),
		byte(version >> 8), byte(version & 0xff),
		byte(length >> 8), byte(length),
	}
}

func (p *recordProtection) decrypt(rec *TLSPlaintext) (*tlsInnerPlaintext, error) {
	innerBytes, err := p.aead.Open(nil, p.nextNonce(), rec.Payload, additionalData(rec.Type, rec.Version, int(rec.Length)))
	if err != nil {
		return nil, err
	}
	return parseTLSInnerPlaintext(innerBytes)
}

func (p *recordProtection) encrypt(contentType ContentType, plaintext []byte) (encryptedRecord []byte) {
	inner := &tlsInnerPlaintext{content: plaintext, contentType: contentType}
	innerBytes := inner.marshal()
	ciphertextLen := len(innerBytes) + p.aead.Overhead()
	return p.aead.Seal(nil, p.nextNonce(), innerBytes, additionalData(ContentTypeApplicationData, TLS_VERSION_1_2, ciphertextLen))
}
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

func trafficKeys(secret []byte) (key, iv []byte) {
	key = hkdfExpandLabel(secret, "key", nil, 16)
	iv = hkdfExpandLabel(secret, "iv", nil, 12)
	return key, iv
}
```

:::
