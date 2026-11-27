# The Record Protocol

In [Chapter 1](/en/01_overview/intro), we looked at the overall picture of TLS 1.3 communication and the finished client we build in this book. In this chapter, we implement the record, the container shared by every TLS message, and the common header of handshake messages.

## Layered Structure of TLS Messages and Records

As Figure 1 shows, TLS is a protocol that sits between the transport layer and the application layer. The lower layer is TCP, and the upper layer is an application protocol such as HTTP or FTP. TLS encrypts data received from the upper layer and passes it to TCP, and decrypts data received from TCP and passes it to the upper layer.

![Layered structure of TLS](./img/1.svg)

*Layered structure of TLS*

The unit of data that TLS passes to TCP is the Record.
TLS has a container for the handshake, a container for application data, a container for error notifications, and so on, but every container is wrapped in a record before it is sent. That is why the record is the structure common to all TLS messages.

## Types of Records

Records have two names, depending on whether their contents are plaintext or ciphertext.

- TLSPlaintext: a record that wraps unencrypted data
- TLSCiphertext: a record that wraps encrypted data

The names differ, but the header layout and the way the length is determined are the same. The differences are whether the contents are plaintext or ciphertext, and how the type in the header is handled. As described in [RFC 9846 §5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2), in TLSCiphertext the type in the header is always application_data (23), and the real type goes inside the encrypted contents.
Viewed as a byte string, the structure is the same, so a single piece of reading and writing code can handle both.

On this page, we implement TLSPlaintext.

## TLSPlaintext

The RFC defines the structure of TLSPlaintext as follows.

> ```rust
> struct {
>     ContentType type;
>     ProtocolVersion legacy_record_version;
>     uint16 length;
>     opaque fragment[TLSPlaintext.length];
> } TLSPlaintext;
> 
> enum {
>     invalid(0),
>     change_cipher_spec(20),
>     alert(21),
>     handshake(22),
>     application_data(23),
>     (255)
> } ContentType;
> ```
>
> Source: [RFC 9846 §5.1 Record Layer](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)

Drawn as a diagram, it looks like Figure 2. The first 5 bytes, `type`, `legacy_record_version`, and `length`, are the header, followed by `fragment`, whose size in bytes is given by the length field.

In TLSPlaintext, `type` determines what `fragment` contains. There are four kinds: handshake, which carries handshake messages; alert, which notifies errors and disconnection; application_data, which carries upper-layer data such as HTTP; and change_cipher_spec. change_cipher_spec remains only for compatibility with TLS 1.2 and earlier, and its contents have no meaning in TLS 1.3.

A record is a container that does not care about its contents, and reading the header tells you "which protocol's data is inside, and how many bytes of it."

![Data structure of TLSPlaintext](./img/2.svg)

*Data structure of TLSPlaintext*

## Reading the Bytes

Once you can read the structure of TLSPlaintext, you can decode the beginning of the byte string the server returned in Chapter 1.

![Leading bytes of a record received from the server](./img/3.svg)

*Beginning of a record received from the server*

- `0x16` (22 in decimal) = handshake. It contains a handshake message
- `0x0303`. The TLS version is 1.2. We explain later why it claims to be TLS 1.2.
- `0x04ba` (1210 in decimal). 1,210 bytes of contents follow

In other words, reading a record takes two steps: "read the first 5 bytes → look at `length` → read that many bytes." This reading procedure is exactly the specification of the code we write next.

## Implementation

### Start with the Constants

Create `common.go` at the project root and define constants such as ContentType and ProtocolVersion used in the record header.

Note: Above each constant, we write the relevant part of the RFC with `// @see`. This lets you trace the basis for each value later, and we use the same format each time we add constants in later chapters.

::: code-group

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
```

:::

### Define the Struct

Reproduce the TLSPlaintext structure defined in the RFC above as a Go struct.

::: code-group

```go [record.go]
package tls13

type TLSPlaintext struct {
	Type    ContentType
	Version TLSVersion
	Length  uint16
	Payload []byte
}
```

:::

### Implement the Constructor

Implement the constructor. The constructor takes a `ContentType` and the byte string to put in Payload as arguments.
`Length` is determined by the length of `fragment`, so the caller does not need to pass it.

Version is fixed to TLS 1.2.

::: code-group

```go [record.go]
func NewTLSPlaintext(contentType ContentType, fragment []byte) *TLSPlaintext {
	return &TLSPlaintext{
		Type:    contentType,
		Version: TLS_VERSION_1_2,
		Length:  uint16(len(fragment)),
		Payload: fragment,
	}
}
```

:::

::: info Why put a TLS 1.2 value in TLS 1.3?
As the field name `legacy_record_version` suggests, this value remains only for compatibility and does not represent the actual version. Old devices on the network path (middleboxes) may treat an unfamiliar version number as abnormal data and discard the packet, so TLS 1.3 records generally claim the TLS 1.2 value `0x0303`. Only the record carrying the first ClientHello may also use `0x0301`. The real version negotiation happens in a ClientHello extension. RFC 9846 marks `legacy_record_version` as a deprecated field and requires the receiver to ignore it for all purposes.

> legacy_record_version:  MUST be set to 0x0303 for all records generated by a TLS 1.3 implementation other than an initial ClientHello (i.e., one not generated after a HelloRetryRequest), where it MAY also be 0x0301 for compatibility purposes.  This field is deprecated and MUST be ignored for all purposes.
>
> Source: [RFC 9846 §5.1 Record Layer](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)

:::

### Prepare a Function to Write Bytes

Sending and receiving requires a raw byte string, so implement a method that writes the record out.

::: code-group

```go [record.go]
func (p *TLSPlaintext) Marshal() []byte {
	buf := make([]byte, 5, 5+len(p.Payload))
	buf[0] = byte(p.Type)
	binary.BigEndian.PutUint16(buf[1:], uint16(p.Version))
	binary.BigEndian.PutUint16(buf[3:], p.Length)
	return append(buf, p.Payload...)
}
```

:::

### Prepare a Function to Read Records

We need it to receive responses from the server, so also implement a function that reads a record.

The `length` field in the header tells where one record ends. The header is always a fixed 5 bytes, so first read 5 bytes and extract `length`, then read that many bytes of body, and you get exactly one record. The function packs the values it read into a `TLSPlaintext` and returns it.

Go provides a handy function, `io.ReadFull`, that keeps reading until the requested number of bytes is available, so we use it.

::: code-group

```go [record.go]
var errPayloadTooLarge = errors.New("tls13: payload too large")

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
```

:::

## Code Written on This Page

::: code-group

```[tree]
.
├── go.mod
├── common.go
└── record.go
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
```

```go [record.go]
package tls13

import (
	"encoding/binary"
	"errors"
	"io"
)

var errPayloadTooLarge = errors.New("tls13: payload too large")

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
```

:::
