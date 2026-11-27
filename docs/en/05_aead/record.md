# Encrypted Records

On this page, we look at the structure of encrypted records and implement TLSInnerPlaintext, which represents the plaintext before encryption, as the `tlsInnerPlaintext` struct.

## Structure of an Encrypted Record

TLS records come in two forms: TLSPlaintext, which carries unencrypted data, and TLSCiphertext, which carries encrypted data. The structure of TLSCiphertext is as follows.

TLSCiphertext always sets the outer ContentType to 23 and puts the ciphertext and the authentication tag in `encrypted_record`. The data before encryption is represented in a format called TLSInnerPlaintext.

```
TLSCiphertext
├── opaque_type = 23, version, length       ← 5-byte header. Plaintext
└── encrypted_record                        ← encrypted
    └── TLSInnerPlaintext
        ├── content                         ← actual content
        ├── type                            ← actual type (1 byte)
        └── zeros                           ← padding (0 or more bytes)
```

![Structure of TLSCiphertext. encrypted_record consists of the encrypted TLSInnerPlaintext and the authentication tag, and decrypting it yields content, type, and zeros](./img/11.svg)


### TLSCiphertext

The RFC defines the structure of TLSCiphertext as follows.

> ```rust
> struct {
>     ContentType opaque_type = application_data; /* 23 */
>     ProtocolVersion legacy_record_version = 0x0303; /* TLS v1.2 */
>     uint16 length;
>     opaque encrypted_record[TLSCiphertext.length];
> } TLSCiphertext;
> ```
>
> Source: [RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSCiphertext differs from TLSPlaintext in its field names and meanings, but the order of header and payload is the same.

- `type` was 20 to 23 depending on the content, but `opaque_type` is always 23 (application_data). After encryption, whether the content is a handshake or an alert, the outside uniformly claims to be application_data, hiding the actual type from devices on the network path.
- `fragment` was plaintext, but `encrypted_record` is the ciphertext and the authentication tag.

Because the byte structure is the same, we can use `ReadRecord` and `TLSPlaintext`, implemented in Chapter 2, as they are. We do not create a `TLSCiphertext` type; it is enough to treat the encrypted bytes as a `TLSPlaintext` with `ContentTypeApplicationData`.

### TLSInnerPlaintext

The RFC defines the structure of TLSInnerPlaintext as follows. Because the outer `opaque_type` is always 23, the actual type of the data goes inside TLSInnerPlaintext.

> ```rust
> struct {
>     opaque content[TLSPlaintext.length];
>     ContentType type;
>     uint8 zeros[length_of_padding];
> } TLSInnerPlaintext;
> ```
>
> Source: [RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSInnerPlaintext is the plaintext with 1 byte for the actual type appended at the end, followed by 0 or more bytes of padding. After decryption, removing the padding and reading the 1 byte just before it reveals the type of the data.

`zeros` is padding that makes it harder to infer the contents from the length of a record. The sender can decide the amount of padding within the limit on record length. This book does not add padding, but the receiver must strip it.

## Implementation

### Build TLSInnerPlaintext

Add the struct and conversion to and from bytes to `record.go`. The sender just appends 1 byte for the type to the end of the content.

::: code-group

```go [record.go]
type tlsInnerPlaintext struct {
	content     []byte
	contentType ContentType
}

func (p *tlsInnerPlaintext) marshal() []byte {
	buf := make([]byte, 0, len(p.content)+1)
	buf = append(buf, p.content...)
	return append(buf, byte(p.contentType))
}
```

:::

The receiver takes the type from the end. However, `zeros` may be attached at the end, so the receiver skips zeros from the back and treats the first nonzero byte found as the type.

::: code-group

```go [record.go]
var errInnerPlaintextNoType = errors.New("tls13: inner plaintext missing content type")

func parseTLSInnerPlaintext(data []byte) (*tlsInnerPlaintext, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, errInnerPlaintextNoType
	}
	return &tlsInnerPlaintext{
		content:     data[:i],
		contentType: ContentType(data[i]),
	}, nil
}
```

:::

If every byte is zero, the type cannot be determined, so the function returns `errInnerPlaintextNoType`.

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

```go [record.go]
package tls13

import (
	"encoding/binary"
	"errors"
	"io"
)

var (
	errPayloadTooLarge      = errors.New("tls13: payload too large")
	errInnerPlaintextNoType = errors.New("tls13: inner plaintext missing content type")
)

type TLSPlaintext struct {
	Type    ContentType
	Version TLSVersion
	Length  uint16
	Payload []byte
}

func NewTLSPlaintext(contentType ContentType, fragment []byte) *TLSPlaintext {
	return &TLSPlaintext{
		Type:    contentType,
		Version: TLS_VERSION_1_2,
		Length:  uint16(len(fragment)),
		Payload: fragment,
	}
}

func (p *TLSPlaintext) Marshal() []byte {
	buf := make([]byte, 5, 5+len(p.Payload))
	buf[0] = byte(p.Type)
	binary.BigEndian.PutUint16(buf[1:], uint16(p.Version))
	binary.BigEndian.PutUint16(buf[3:], p.Length)
	return append(buf, p.Payload...)
}

func ReadRecord(r io.Reader) (*TLSPlaintext, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(hdr[3:])
	if int(length) > maxPayloadLen {
		return nil, errPayloadTooLarge
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return &TLSPlaintext{
		Type:    ContentType(hdr[0]),
		Version: TLSVersion(binary.BigEndian.Uint16(hdr[1:])),
		Length:  length,
		Payload: payload,
	}, nil
}

type tlsInnerPlaintext struct {
	content     []byte
	contentType ContentType
}

func (p *tlsInnerPlaintext) marshal() []byte {
	buf := make([]byte, 0, len(p.content)+1)
	buf = append(buf, p.content...)
	return append(buf, byte(p.contentType))
}

func parseTLSInnerPlaintext(data []byte) (*tlsInnerPlaintext, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, errInnerPlaintextNoType
	}
	return &tlsInnerPlaintext{
		content:     data[:i],
		contentType: ContentType(data[i]),
	}, nil
}
```

:::
