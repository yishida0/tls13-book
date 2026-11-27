# Alert 구현하기

현재의 클라이언트는 서버에서 도착하는 정상적인 종료 통지도 오류로 처리합니다. 이 페이지에서는 연결의 정상 종료와 TLS의 오류를 구별할 수 있도록 Alert를 구현합니다. `Read` 메서드로 Alert를 받고, `Close` 메서드로 종료를 통지합니다.

## Alert 프로토콜

Alert는 TLS가 오류나 연결의 종료를 상대에게 전달하기 위한 메시지입니다.

> ```rust
> enum { warning(1), fatal(2), (255) } AlertLevel;
>
> enum {
>     close_notify(0),
>     unexpected_message(10),
>     bad_record_mac(20),
>     /* (중략) */
>     decrypt_error(51),
>     /* (중략) */
>     (255)
> } AlertDescription;
>
> struct {
>     AlertLevel level;
>     AlertDescription description;
> } Alert;
> ```
>
> 출처: [RFC 9846 §6 Alert Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-6)

Alert는 레벨과 종류를 각각 1바이트로 나타내는, 합계 2바이트의 메시지입니다. `level`은 TLS 1.2 이전과의 호환성을 위해 남아 있으며, TLS 1.3에서는 알림의 처리를 `description`으로 판단합니다. 종류는 여러 가지가 있지만, 여기서는 정상 종료를 전달하는 `close_notify`와 그 밖의 오류 통지로 나누어 다룹니다.

`close_notify`가 필요한 이유는, TCP 연결이 끊긴 것만으로는 상대가 송신을 올바르게 마쳤는지 판단할 수 없기 때문입니다.

> The client and the server must share knowledge that the connection is ending in order to avoid a truncation attack.
> <br><br>
> 번역) 트렁케이션 공격을 피하기 위해, 클라이언트와 서버는 연결이 종료된다는 것을 서로 알고 있어야 한다.
>
> 출처: [RFC 9846 §6.1 Closure Alerts](https://datatracker.ietf.org/doc/html/rfc9846#section-6.1)

통신 경로상의 공격자가 TCP 연결을 도중에 끊으면, 수신 측은 나머지 데이터가 존재했다는 것을 알아차리지 못하고 통신이 정상적으로 끝났다고 오해할 가능성이 있습니다. 이처럼 데이터를 도중에 잘라 버리는 공격을 트렁케이션 공격이라고 부릅니다. `close_notify`는 TLS로 보호되므로, 공격자는 올바른 종료 통지를 위조할 수 없습니다. TLS에서는 통상적인 종료 시에 송신 측이 `close_notify`를 보내, 수신 측이 정상 종료를 확인할 수 있게 하고 있습니다.

## 구현

### Alert를 읽고 쓰는 처리 구현하기

`alert.go`에 Alert를 나타내는 `alert` 구조체와 읽고 쓰는 함수를 구현하고, `common.go`에 종류의 상수를 추가합니다. 이 책에서 상수를 정의하는 종류는 `close_notify`뿐입니다.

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

`alert` 구조체에 `Error` 메서드를 구현하여 `error` 인터페이스를 만족하게 합니다. 이렇게 하면 수신한 알림을 호출한 쪽에 오류로 반환할 수 있습니다.

### Read에서 알림을 받는 처리 구현하기

`Read` 메서드의 `switch`에 alert 처리를 추가합니다. 받은 알림은 `alertError` 메서드로 `io.EOF`나 오류로 변환합니다.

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

`alertError`는 `close_notify`를 `io.EOF`로 변환합니다. 애플리케이션 데이터를 송수신하는 중에 도착하는 `close_notify`는 서버가 더 이상 데이터를 보내지 않음을 나타냅니다. `io.Reader`에서는 데이터의 끝을 `io.EOF`로 나타내므로, `Read` 메서드도 정상 종료로 처리합니다. 그 밖의 알림은 `*alert`를 오류로 반환합니다.

### Close에서 close_notify를 보내는 처리 구현하기

`Close` 메서드를 변경하여, `close_notify`를 보낸 다음 TCP 연결을 닫도록 합니다.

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

`writeRecord`는 `out` 필드에 설정된 키로 알림을 암호화하여 보냅니다. `out`이 `nil`인 경우에는 송신용 키가 설정되어 있지 않으므로, 이 책의 `Close` 메서드는 알림을 보내지 않고 TCP 연결을 닫습니다. AES-128-GCM을 사용하고 패딩을 붙이지 않는 경우, 암호화한 `close_notify` 레코드는 5바이트의 헤더, 2바이트의 알림, 1바이트의 종류, 16바이트의 인증 태그를 합친 24바이트입니다.

## 실행하기

`cmd/main.go`는 바꾸지 않고 실행합니다.

::: code-group

```sh [터미널]
$ go run ./cmd https://example.com
HTTP/1.1 200 OK
Content-Type: text/html
...
<!doctype html><html lang="en"><head><title>Example Domain</title>...
```

:::

HTTP 요청에는 `Connection: close`를 붙였으므로, 서버는 응답을 다 보내면 연결을 닫습니다. 서버에서 `close_notify`가 도착한 경우, `Read` 메서드는 `io.EOF`를 반환하고 `io.Copy`는 오류를 반환하지 않고 복사를 마칩니다. 마지막으로 `defer`로 등록한 `Close` 메서드가 클라이언트의 `close_notify`를 보내고 TCP 연결을 닫습니다.

[구현의 흐름](/ko/01_overview/roadmap)에서 목표로 삼은 `tls13.Dial`과 `Write`, `Read`, `Close`가 갖추어졌습니다. 직접 만든 TLS 1.3 클라이언트를 사용하여 웹 서버에서 HTML을 가져올 수 있게 되었습니다.

## 이 페이지에서 작성한 코드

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
