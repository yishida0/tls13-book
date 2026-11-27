# The Handshake Protocol

## Structure of Handshake Messages

Messages that belong to the handshake, such as ClientHello, ServerHello, and Certificate, are wrapped in a common header and placed in the record payload.

> ```rust
> struct {
>     HandshakeType msg_type;    /* handshake type */
>     uint24 length;             /* remaining bytes in message */
>     select (Handshake.msg_type) {
>         case client_hello:          ClientHello;
>         case server_hello:          ServerHello;
>         ...
>     };
> } Handshake;
>
> enum {
>     client_hello(1),
>     server_hello(2),
>     new_session_ticket(4),
>     end_of_early_data(5),
>     encrypted_extensions(8),
>     certificate(11),
>     certificate_request(13),
>     certificate_verify(15),
>     finished(20),
>     key_update(24),
>     message_hash(254),
>     (255)
> } HandshakeType;
> ```
>
> Source: [RFC 9846 §4 Handshake Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-4)

The first byte is the message type, and the next 3 bytes are the body length. It is simply the same "type + length + contents" shape as the record layer, nested inside, so no new concepts appear.

![Leading bytes of a record carrying ServerHello](./img/4.svg)

*Beginning of a record carrying ServerHello*

`02 00 00 56` means "msg_type = 2 (ServerHello), 86-byte body."

## Implementation

### Add the Constants

Add constants for the message types to `common.go`. We define the six types this book uses all at once.

::: code-group

```go [common.go]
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
```

:::

### Define the Handshake Struct

Create `handshake.go`. Go has no type corresponding to a 3-byte length (uint24), so we simply hold it as a `[3]byte`.
As with the record, implement a constructor, writing to a byte string, and reading.

::: code-group

```go [handshake.go]
package tls13

import "errors"

var errHandshakeTooShort = errors.New("tls13: handshake message too short")

type Handshake struct {
	HandshakeType HandshakeType
	Length        [3]byte
	Body          []byte
}

func NewHandshake(handshakeType HandshakeType, body []byte) *Handshake {
	length := len(body)
	return &Handshake{
		HandshakeType: handshakeType,
		Length:        [3]byte{byte(length >> 16), byte(length >> 8), byte(length)},
		Body:          body,
	}
}

func (h *Handshake) Marshal() []byte {
	buf := make([]byte, 4, 4+len(h.Body))
	buf[0] = byte(h.HandshakeType)
	copy(buf[1:], h.Length[:])
	return append(buf, h.Body...)
}

func UnmarshalHandshake(data []byte) (*Handshake, error) {
	if len(data) < 4 {
		return nil, errHandshakeTooShort
	}
	length := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) != 4+length {
		return nil, errors.New("tls13: handshake length mismatch")
	}
	return &Handshake{
		HandshakeType: HandshakeType(data[0]),
		Length:        [3]byte{data[1], data[2], data[3]},
		Body:          data[4:],
	}, nil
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
└── handshake.go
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

const maxPayloadLen = 1<<14 + 256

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
```

```go [handshake.go]
package tls13

import "errors"

var errHandshakeTooShort = errors.New("tls13: handshake message too short")

type Handshake struct {
	HandshakeType HandshakeType
	Length        [3]byte
	Body          []byte
}

func NewHandshake(handshakeType HandshakeType, body []byte) *Handshake {
	length := len(body)
	return &Handshake{
		HandshakeType: handshakeType,
		Length:        [3]byte{byte(length >> 16), byte(length >> 8), byte(length)},
		Body:          body,
	}
}

func (h *Handshake) Marshal() []byte {
	buf := make([]byte, 4, 4+len(h.Body))
	buf[0] = byte(h.HandshakeType)
	copy(buf[1:], h.Length[:])
	return append(buf, h.Body...)
}

func UnmarshalHandshake(data []byte) (*Handshake, error) {
	if len(data) < 4 {
		return nil, errHandshakeTooShort
	}
	length := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) != 4+length {
		return nil, errors.New("tls13: handshake length mismatch")
	}
	return &Handshake{
		HandshakeType: HandshakeType(data[0]),
		Length:        [3]byte{data[1], data[2], data[3]},
		Body:          data[4:],
	}, nil
}
```

:::
