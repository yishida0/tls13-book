# 实现Alert

目前的客户端把服务器发来的正常结束通知也当作错误处理。本页实现Alert，以便区分连接的正常结束和TLS的错误。在`Read`方法中接收Alert，在`Close`方法中通知结束。

## Alert协议

Alert是TLS用来向对方传达错误或连接结束的消息。

> ```rust
> enum { warning(1), fatal(2), (255) } AlertLevel;
>
> enum {
>     close_notify(0),
>     unexpected_message(10),
>     bad_record_mac(20),
>     /* （中略） */
>     decrypt_error(51),
>     /* （中略） */
>     (255)
> } AlertDescription;
>
> struct {
>     AlertLevel level;
>     AlertDescription description;
> } Alert;
> ```
>
> 来源：[RFC 9846 §6 Alert Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-6)

Alert是用1字节表示级别、1字节表示种类，共2字节的消息。`level`是为了与TLS 1.2及更早版本兼容而保留的，TLS 1.3根据`description`判断如何处理告警。种类有多种，这里分为表示正常结束的`close_notify`和其他错误通知来处理。

之所以需要`close_notify`，是因为仅凭TCP连接断开，无法判断对方是否已经正确地发送完毕。

> The client and the server must share knowledge that the connection is ending in order to avoid a truncation attack.
> <br><br>
> 译）为了避免截断攻击，客户端和服务器必须共同知晓连接即将结束。
>
> 来源：[RFC 9846 §6.1 Closure Alerts](https://datatracker.ietf.org/doc/html/rfc9846#section-6.1)

如果通信路径上的攻击者在中途切断TCP连接，接收方可能察觉不到还有剩余的数据，从而误以为通信已经正常结束。像这样在中途截断数据的攻击称为截断攻击。`close_notify`受TLS保护，因此攻击者无法伪造正确的结束通知。在TLS中，正常结束时由发送方发送`close_notify`，让接收方能够确认是正常结束。

## 实现

### 实现读写Alert的处理

在`alert.go`中实现表示Alert的`alert`结构体以及读写它的函数，并在`common.go`中添加种类的常量。本书只为`close_notify`这一种类定义常量。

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

为`alert`结构体实现`Error`方法，使其满足`error`接口。这样就可以把收到的告警作为错误返回给调用方。

### 实现在Read中接收告警的处理

在`Read`方法的`switch`中添加alert的处理。收到的告警由`alertError`方法转换为`io.EOF`或错误。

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

`alertError`把`close_notify`转换为`io.EOF`。在收发应用数据期间到达的`close_notify`表示服务器不会再发送数据。`io.Reader`用`io.EOF`表示数据的结束，因此`Read`方法也将其作为正常结束处理。其他告警则把`*alert`作为错误返回。

### 实现在Close中发送close_notify的处理

修改`Close`方法，使其在发送`close_notify`之后再关闭TCP连接。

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

`writeRecord`用`out`字段中设置的密钥加密告警后发送。`out`为`nil`时尚未设置发送用的密钥，因此本书的`Close`方法不发送告警，直接关闭TCP连接。使用AES-128-GCM且不加填充时，加密后的`close_notify`记录由5字节的头部、2字节的告警、1字节的类型和16字节的认证标签组成，共24字节。

## 运行

不修改`cmd/main.go`，直接运行。

::: code-group

```sh [终端]
$ go run ./cmd https://example.com
HTTP/1.1 200 OK
Content-Type: text/html
...
<!doctype html><html lang="en"><head><title>Example Domain</title>...
```

:::

HTTP请求中带有`Connection: close`，因此服务器发送完响应后会关闭连接。服务器发来`close_notify`时，`Read`方法返回`io.EOF`，`io.Copy`不返回错误，正常结束复制。最后，用`defer`注册的`Close`方法发送客户端的`close_notify`，并关闭TCP连接。

在[实现流程](/zh-cn/01_overview/roadmap)中作为目标的`tls13.Dial`以及`Write`、`Read`、`Close`都已齐备。现在可以使用自制的TLS 1.3客户端从Web服务器获取HTML了。

## 本页编写的代码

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
