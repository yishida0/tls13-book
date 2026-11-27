# Implementing Alert

Our current client treats even a normal close notification from the server as an error. On this page, we implement Alert so that a normal close of the connection can be told apart from a TLS error. The `Read` method receives Alerts, and the `Close` method notifies the peer of the close.

## The Alert Protocol

Alert is the message TLS uses to tell the peer about an error or the end of a connection.

> ```rust
> enum { warning(1), fatal(2), (255) } AlertLevel;
>
> enum {
>     close_notify(0),
>     unexpected_message(10),
>     bad_record_mac(20),
>     /* (snip) */
>     decrypt_error(51),
>     /* (snip) */
>     (255)
> } AlertDescription;
>
> struct {
>     AlertLevel level;
>     AlertDescription description;
> } Alert;
> ```
>
> Source: [RFC 9846 §6 Alert Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-6)

An Alert is a 2-byte message, with 1 byte each for the level and the description. `level` remains for compatibility with TLS 1.2 and earlier; in TLS 1.3, how an alert is handled is decided by `description`. There are several descriptions, but here we handle them in two groups: `close_notify`, which signals a normal close, and all other error notifications.

`close_notify` is needed because a TCP connection simply being cut does not tell the receiver whether the peer finished sending properly.

> The client and the server must share knowledge that the connection is ending in order to avoid a truncation attack.
>
> Source: [RFC 9846 §6.1 Closure Alerts](https://datatracker.ietf.org/doc/html/rfc9846#section-6.1)

If an attacker on the network path cuts the TCP connection partway through, the receiver may not notice that more data existed and may wrongly conclude that the communication ended normally. An attack that cuts off data partway through like this is called a truncation attack. Because `close_notify` is protected by TLS, an attacker cannot forge a valid close notification. In TLS, the sender sends `close_notify` on a normal close so that the receiver can confirm that the connection ended normally.

## Implementation

### Implement Reading and Writing Alerts

Implement the `alert` struct, which represents an Alert, and functions that read and write it in `alert.go`, and add the description constants to `common.go`. The only description this book defines a constant for is `close_notify`.

::: code-group

```go [alert.go]
type alert struct {
	level       uint8
	description alertDescription
}

func (a *alert) Error() string {
	return fmt.Sprintf("tls13: received alert: level %d, description %d", a.level, a.description)
}

func (a *alert) marshal() []byte {
	return []byte{a.level, byte(a.description)}
}

func unmarshalAlert(payload []byte) (*alert, error) {
	if len(payload) != 2 {
		return nil, errors.New("tls13: malformed alert")
	}
	return &alert{level: payload[0], description: alertDescription(payload[1])}, nil
}
```

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-6
type alertDescription uint8

const closeNotify alertDescription = 0

const alertLevelWarning = 1
```

:::

We implement an `Error` method on the `alert` struct so that it satisfies the `error` interface. This lets us return a received alert to the caller as an error.

### Implement Receiving Alerts in Read

Add the handling of alert to the `switch` in the `Read` method. The `alertError` method converts the received alert into `io.EOF` or an error.

::: code-group

```go [conn.go]
func (c *Conn) Read(p []byte) (n int, err error) {
	for len(c.appDataBuf) == 0 {
		// ...
		switch rec.Type {
		case ContentTypeApplicationData:
			c.appDataBuf = rec.Payload
		case ContentTypeHandshake:
		case ContentTypeAlert: // [!code ++]
			return 0, c.alertError(rec.Payload) // [!code ++]
		default:
			return 0, fmt.Errorf("tls13: unexpected record type %d", rec.Type)
		}
	}
	// ...
}

func (c *Conn) alertError(payload []byte) error { // [!code ++]
	alert, err := unmarshalAlert(payload) // [!code ++]
	if err != nil { // [!code ++]
		return err // [!code ++]
	} // [!code ++]
	if alert.description == closeNotify { // [!code ++]
		return io.EOF // [!code ++]
	} // [!code ++]
	return alert // [!code ++]
} // [!code ++]
```

:::

`alertError` converts `close_notify` into `io.EOF`. A `close_notify` that arrives while application data is being exchanged indicates that the server will send no more data. `io.Reader` signals the end of data with `io.EOF`, so the `Read` method also treats it as a normal end. For any other alert, it returns the `*alert` as the error.

### Implement Sending close_notify in Close

Change the `Close` method so that it sends `close_notify` before closing the TCP connection.

::: code-group

```go [conn.go]
func (c *Conn) Close() error {
	if c.out != nil { // [!code ++]
		alert := &alert{level: alertLevelWarning, description: closeNotify} // [!code ++]
		c.writeRecord(NewTLSPlaintext(ContentTypeAlert, alert.marshal())) // [!code ++]
	} // [!code ++]
	return c.conn.Close()
}
```

:::

`writeRecord` encrypts the alert with the key set in the `out` field and sends it. If `out` is `nil`, no key for sending is set, so this book's `Close` method closes the TCP connection without sending an alert. With AES-128-GCM and no padding, the encrypted `close_notify` record is 24 bytes: a 5-byte header, a 2-byte alert, a 1-byte type, and a 16-byte authentication tag.

## Running It

Run it without changing `cmd/main.go`.

::: code-group

```sh [Terminal]
$ go run ./cmd https://example.com
HTTP/1.1 200 OK
Content-Type: text/html
...
<!doctype html><html lang="en"><head><title>Example Domain</title>...
```

:::

Because the HTTP request includes `Connection: close`, the server closes the connection once it has finished sending the response. When `close_notify` arrives from the server, the `Read` method returns `io.EOF`, and `io.Copy` finishes copying without returning an error. Finally, the `Close` method registered with `defer` sends the client's `close_notify` and closes the TCP connection.

We now have `tls13.Dial`, `Write`, `Read`, and `Close`, which we set as our goal in [Implementation Roadmap](/en/01_overview/roadmap). Our own TLS 1.3 client can now fetch HTML from a web server.

## Code Written on This Page

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── alert.go
├── bytes.go
├── certificate.go
├── client.go
├── client_hello.go
├── common.go
├── conn.go
├── extensions.go
├── handshake.go
├── handshake_client.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [conn.go]
package tls13

import (
	"fmt"
	"io"
	"net"
)

type Conn struct {
	conn         net.Conn
	config       *Config
	in, out      *recordProtection
	handshakeBuf []byte
	appDataBuf   []byte
}

func (c *Conn) Write(p []byte) (n int, err error) {
	for n < len(p) {
		end := min(n+maxPlaintextLen, len(p))
		if err := c.writeRecord(NewTLSPlaintext(ContentTypeApplicationData, p[n:end])); err != nil {
			return n, err
		}
		n = end
	}
	return n, nil
}

func (c *Conn) Close() error {
	if c.out != nil {
		alert := &alert{level: alertLevelWarning, description: closeNotify}
		c.writeRecord(NewTLSPlaintext(ContentTypeAlert, alert.marshal()))
	}
	return c.conn.Close()
}

func (c *Conn) Read(p []byte) (n int, err error) {
	for len(c.appDataBuf) == 0 {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return 0, err
		}
		switch rec.Type {
		case ContentTypeApplicationData:
			c.appDataBuf = rec.Payload
		case ContentTypeHandshake:
		case ContentTypeAlert:
			return 0, c.alertError(rec.Payload)
		default:
			return 0, fmt.Errorf("tls13: unexpected record type %d", rec.Type)
		}
	}
	n = copy(p, c.appDataBuf)
	c.appDataBuf = c.appDataBuf[n:]
	return n, nil
}

func (c *Conn) alertError(payload []byte) error {
	alert, err := unmarshalAlert(payload)
	if err != nil {
		return err
	}
	if alert.description == closeNotify {
		return io.EOF
	}
	return alert
}

func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}

func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}

func (c *Conn) writeRecord(rec *TLSPlaintext) (err error) {
	if c.out != nil {
		rec = NewTLSPlaintext(ContentTypeApplicationData, c.out.encrypt(rec.Type, rec.Payload))
	}
	_, err = c.conn.Write(rec.Marshal())
	return err
}
```

```go [alert.go]
package tls13

import (
	"errors"
	"fmt"
)

type alert struct {
	level       uint8
	description alertDescription
}

func (a *alert) Error() string {
	return fmt.Sprintf("tls13: received alert: level %d, description %d", a.level, a.description)
}

func (a *alert) marshal() []byte {
	return []byte{a.level, byte(a.description)}
}

func unmarshalAlert(payload []byte) (*alert, error) {
	if len(payload) != 2 {
		return nil, errors.New("tls13: malformed alert")
	}
	return &alert{level: payload[0], description: alertDescription(payload[1])}, nil
}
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

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3
type extensionType uint16

const (
	extServerName          extensionType = 0
	extSupportedGroups     extensionType = 10
	extSignatureAlgorithms extensionType = 13
	extSupportedVersions   extensionType = 43
	extKeyShare            extensionType = 51
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7
type NamedGroup uint16

const X25519 NamedGroup = 0x001d

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3
type SignatureScheme uint16

const (
	RSA_PKCS1_SHA256       SignatureScheme = 0x0401
	ECDSA_SECP256R1_SHA256 SignatureScheme = 0x0403
	ECDSA_SECP384R1_SHA384 SignatureScheme = 0x0503
	RSA_PSS_RSAE_SHA256    SignatureScheme = 0x0804
	RSA_PSS_RSAE_SHA384    SignatureScheme = 0x0805
	RSA_PSS_RSAE_SHA512    SignatureScheme = 0x0806
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-6
type alertDescription uint8

const closeNotify alertDescription = 0

const alertLevelWarning = 1

const maxPlaintextLen = 1 << 14

const maxPayloadLen = 1<<14 + 256
```

:::
