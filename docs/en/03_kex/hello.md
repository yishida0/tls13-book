# The Roles of ClientHello and ServerHello

In [Chapter 2](/en/02_record/record), we built the container shared by all TLS messages. In this chapter, we build the messages that go inside it.
We deal with ClientHello and ServerHello, which are exchanged at the start of TLS communication. Let's use the container from the previous chapter to send and receive these two messages.

## TLS Communication Starts with "Nice to Meet You"

TLS communication can start with the client and the server knowing nothing about each other, for example when you talk to the server of a website you are visiting for the first time.
Neither the encryption method nor the key used for encryption has been decided. The exchange of ClientHello and ServerHello decides the encryption method and the key in one round trip.

This exchange decides two things.

1. Agree on the tools to use: the TLS version, cipher suite, key exchange method, and signature algorithms. The client lists what it supports, and the server picks from that list
2. Exchange the key material: both sides send each other a public key, and each computes the same shared secret on its own side

As we explain in detail in [Chapter 5](/en/05_aead/aead), TLS exchanges data using symmetric encryption.
To communicate with symmetric encryption, the client and the server must hold the same key.
To create that key, the client and the server exchange public keys through ClientHello and ServerHello, and both compute the same shared secret.

## Data Structure of ClientHello

Let's start with the structure of ClientHello. The RFC defines ClientHello as follows.

> ```rust
> struct {
>     ProtocolVersion legacy_version = 0x0303;    /* TLS v1.2 */
>     Random random;
>     opaque legacy_session_id<0..32>;
>     CipherSuite cipher_suites<2..2^16-2>;
>     opaque legacy_compression_methods<1..2^8-1>;
>     Extension extensions<7..2^16-1>;
> } ClientHello;
> ```
>
> Source: [RFC 9846 §4.2.2 Client Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.2)

![Fields of ClientHello and their lengths in order](./img/8.svg)

::: tip How to tell whether a length field is needed
The ClientHello struct does not show a single length field, but the actual byte string contains them. You can tell from the notation after the type name.

If it has `<floor..ceiling>`, the field is variable-length and a length precedes its contents. The width of the length is the number of bytes needed to represent the ceiling.

> Variable-length vectors are defined by specifying a subrange of legal lengths, inclusively, using the notation `<floor..ceiling>`. When these are encoded, the actual length precedes the vector's contents in the byte stream. The length will be in the form of a number consuming as many bytes as required to hold the vector's specified maximum (ceiling) length.
>
> Source: [RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

For `<0..32>`, the ceiling 32 fits in 1 byte, so the length is 1 byte. For `<2..2^16-2>`, it is 2 bytes. The floor is a constraint on the minimum length of the contents, so it does not affect the width.

Fields with `[n]`, and types themselves such as `uint16`, are fixed-length and have no length.

> The length of the vector is not included in the encoded stream.
>
> Source: [RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

Applying this to the six fields of ClientHello, four of them have a length: `legacy_session_id` (1 byte), `cipher_suites` (2 bytes), `legacy_compression_methods` (1 byte), and `extensions` (2 bytes). `legacy_version` and `random` have none.
:::

## Meaning of Each ClientHello Field and the Values We Set

| Field | Role | Value in this book |
|---|---|---|
| `legacy_version` | Used for version negotiation in TLS 1.2 and earlier. A fixed value is placed here to avoid servers that reject high version numbers. The real version negotiation is handled by the `supported_versions` extension | `0x0303` (TLS 1.2) |
| `random` | A 32-byte random value that changes for every connection. Through the Transcript Hash it becomes part of key derivation and signatures, and prevents reuse of past exchanges | Generated with `crypto/rand` |
| `legacy_session_id` | The identifier used for session resumption in TLS 1.2. In TLS 1.3, resumption was merged into PSK, and this field has no role | Length 0 (compatibility mode not used) |
| `cipher_suites` | Lists the record protection algorithm and the hash function used with HKDF, in order of preference | Only `TLS_AES_128_GCM_SHA256` |
| `legacy_compression_methods` | The list of compression methods in TLS 1.2 and earlier. TLS 1.3 removed compression itself | `{0}` (null compression) |
| `extensions` | All real negotiation happens here. Besides declaring the version, key exchange method, and signature schemes, the public key and the destination are also sent here | Five extensions ([Implementing Extensions](/en/03_kex/ext), [The Key Distribution Problem and Key Exchange](/en/03_kex/dh)) |

*Each ClientHello field and the value this book sets*

::: tip Fields with legacy
Three of the six fields have the `legacy_` prefix. All three were used in TLS 1.2 and earlier for version negotiation, session resumption, and choosing a compression method. They no longer have a role in TLS 1.3, but the fields themselves remain so that the ClientHello byte string keeps the same shape as in TLS 1.2 and devices on the network path do not treat it as abnormal data. Their values are fixed, and all real negotiation happens in `extensions`.
:::

## Implementation

### Add Constants

Before writing the struct, add the constant that is the type of `cipher_suites` to `common.go`. The numbers are managed in the [IANA registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml).
This book uses only `TLS_AES_128_GCM_SHA256`, so we define just one constant. `TLS_AES_128_GCM_SHA256` is the cipher suite that [RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1) makes mandatory to implement, and the AES-GCM and SHA-256 it needs are in Go's standard packages.

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4
type CipherSuite uint16

const TLS_AES_128_GCM_SHA256 CipherSuite = 0x1301
```

:::

### Map It to a Struct

We turn the structure defined in the RFC directly into a Go struct. `random` is a fixed length of 32 bytes, so we represent it with an array.

The `Extension` type is not defined yet, so the code does not compile at this point. We define it on the next page, so ignore errors about the undefined `Extension` for now and continue.

::: code-group

```go [client_hello.go]
package tls13

const clientRandomLength = 32

type ClientHello struct {
	ProtocolVersion          TLSVersion
	Random                   [clientRandomLength]byte
	LegacySessionID          []byte
	CipherSuites             []CipherSuite
	LegacyCompressionMethods []byte
	Extensions               []Extension
}

func NewClientHello(random [clientRandomLength]byte, exts []Extension) *ClientHello {
	return &ClientHello{
		ProtocolVersion:          TLS_VERSION_1_2,
		Random:                   random,
		LegacySessionID:          nil,
		CipherSuites:             []CipherSuite{TLS_AES_128_GCM_SHA256},
		LegacyCompressionMethods: []byte{0x00},
		Extensions:               exts,
	}
}
```

:::

### Prepare Helper Functions

There is a lot of work such as computing lengths and converting uint16 values to byte strings, so we prepare small helper functions first. Create `bytes.go`.

::: code-group

```go [bytes.go]
package tls13

// Split a uint16 into 2 bytes and append them to the end of b
func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// Return body prefixed with its length (1 byte)
func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

// Return body prefixed with its length (2 bytes)
func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}
```

:::

`withUint16Length` is a function that "builds the contents first, then puts their length in front." Instead of counting the length yourself, you pass the assembled byte string and `len` gives the length. Nesting can be expressed by nesting function calls.

### Turn It into Bytes

`Marshal` assembles the byte string in the order of the struct fields. For variable-length fields, it builds the contents first and then wraps them with `withUint8Length` or `withUint16Length`. Each field written like `<0..32>` in the RFC struct corresponds directly to one line.

::: code-group

```go [client_hello.go]
func (ch *ClientHello) Marshal() []byte {
	var cipherSuites []byte
	for _, cs := range ch.CipherSuites {
		cipherSuites = appendUint16(cipherSuites, uint16(cs))
	}

	var extensions []byte
	for _, ext := range ch.Extensions {
		extensions = append(extensions, ext.Marshal()...)
	}

	buf := appendUint16(nil, uint16(ch.ProtocolVersion))
	buf = append(buf, ch.Random[:]...)
	buf = append(buf, withUint8Length(ch.LegacySessionID)...)
	buf = append(buf, withUint16Length(cipherSuites)...)
	buf = append(buf, withUint8Length(ch.LegacyCompressionMethods)...)
	return append(buf, withUint16Length(extensions)...)
}
```

:::

## Code Written on This Page

::: code-group

```[tree]
.
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
└── client_hello.go
```

```go [common.go]
package tls13

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-5.1
type ContentType uint8

const (
	ContentTypeChangeCipherSpec ContentType = 20
	ContentTypeAlert            ContentType = 21
	ContentTypeHandshake        ContentType = 22
	ContentTypeApplicationData  ContentType = 23
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.2
type TLSVersion uint16

const (
	TLS_VERSION_1_2 TLSVersion = 0x0303
	TLS_VERSION_1_3 TLSVersion = 0x0304
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4
type HandshakeType uint8

const (
	TypeClientHello         HandshakeType = 1
	TypeServerHello         HandshakeType = 2
	TypeEncryptedExtensions HandshakeType = 8
	TypeCertificate         HandshakeType = 11
	TypeCertificateVerify   HandshakeType = 15
	TypeFinished            HandshakeType = 20
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4
type CipherSuite uint16

const TLS_AES_128_GCM_SHA256 CipherSuite = 0x1301

const maxPayloadLen = 1<<14 + 256
```

```go [bytes.go]
package tls13

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}
```

```go [client_hello.go]
package tls13

const clientRandomLength = 32

type ClientHello struct {
	ProtocolVersion          TLSVersion
	Random                   [clientRandomLength]byte
	LegacySessionID          []byte
	CipherSuites             []CipherSuite
	LegacyCompressionMethods []byte
	Extensions               []Extension
}

func NewClientHello(random [clientRandomLength]byte, exts []Extension) *ClientHello {
	return &ClientHello{
		ProtocolVersion:          TLS_VERSION_1_2,
		Random:                   random,
		LegacySessionID:          nil,
		CipherSuites:             []CipherSuite{TLS_AES_128_GCM_SHA256},
		LegacyCompressionMethods: []byte{0x00},
		Extensions:               exts,
	}
}

func (ch *ClientHello) Marshal() []byte {
	var cipherSuites []byte
	for _, cs := range ch.CipherSuites {
		cipherSuites = appendUint16(cipherSuites, uint16(cs))
	}

	var extensions []byte
	for _, ext := range ch.Extensions {
		extensions = append(extensions, ext.Marshal()...)
	}

	buf := appendUint16(nil, uint16(ch.ProtocolVersion))
	buf = append(buf, ch.Random[:]...)
	buf = append(buf, withUint8Length(ch.LegacySessionID)...)
	buf = append(buf, withUint16Length(cipherSuites)...)
	buf = append(buf, withUint8Length(ch.LegacyCompressionMethods)...)
	return append(buf, withUint16Length(extensions)...)
}
```

:::
