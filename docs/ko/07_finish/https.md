# 애플리케이션 데이터 송수신하기

## 핸드셰이크 후에 흐르는 것

핸드셰이크가 완료된 후에는 애플리케이션 키로 보호된 레코드를 송수신합니다. 암호화된 레코드의 바깥쪽 종류는 application_data이지만, 복호화하면 TLSInnerPlaintext에서 본래의 종류를 꺼낼 수 있습니다. 이 책의 클라이언트가 받는 메시지는 주로 표 1의 3가지입니다.

| 안쪽 종류 | 내용 | 이 책에서의 처리 |
|---|---|---|
| application_data | HTTP 등 상위 계층의 데이터 | 호출한 쪽에 반환한다 |
| alert | 오류나 연결 종료의 알림 | 오류로 반환한다 |
| handshake | NewSessionTicket 등 핸드셰이크 후의 메시지 | 읽고 버린다 |

*핸드셰이크 후에 도착하는 레코드의 내용*

NewSessionTicket은 서버가 이후의 연결에서 세션을 재개할 수 있도록 보내는 메시지입니다([RFC 9846 §4.7.1 New Session Ticket Message](https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.1)). 이 책에서는 세션 재개를 구현하지 않으므로, 도착해도 읽고 버립니다.

## net.Conn과 같은 방식으로 다룰 수 있게 하기

Go에서는 TCP 연결을 `net` 패키지의 `net.Conn` 인터페이스로 다룰 수 있습니다. `net.Conn`을 사용하는 프로그램은 `Write`로 데이터를 보내고, `Read`로 받고, `Close`로 연결을 닫습니다.

```go
type Conn interface {
	Read(b []byte) (n int, err error)
	Write(b []byte) (n int, err error)
	Close() error
	// ...
}
```

표준 라이브러리 `crypto/tls`의 `tls.Conn`도 `net.Conn`과 같은 메서드를 가지고 있습니다. 암호화와 복호화는 `tls.Conn` 내부에서 이루어지므로, 사용자는 TCP 연결과 같은 방식으로 `Write`와 `Read`를 호출하여 TLS로 통신할 수 있습니다.

이 책의 `Conn`에도 `Write`, `Read`, `Close`를 구현합니다. 또한 `tls13.Dial`로 TLS 연결을 수립할 수 있게 하여, 호출한 쪽이 암호화나 복호화를 의식하지 않고 통신할 수 있는 형태로 만듭니다.

## 구현

### 평문 길이의 상한을 나타내는 상수 추가하기

`common.go`에 하나의 레코드에 넣을 수 있는 평문의 최대 길이를 나타내는 `maxPlaintextLen`을 추가합니다.

::: code-group

```go [common.go]
const maxPlaintextLen = 1 << 14
```

:::

TLS에서는 하나의 레코드에 넣을 수 있는 평문이 2<sup>14</sup>바이트, 즉 16,384바이트까지로 정해져 있습니다.

> length:  The length (in bytes) of the following TLSPlaintext.fragment.  The length MUST NOT exceed 2^14 bytes.
> <br><br>
> 번역) length: 뒤에 이어지는 TLSPlaintext.fragment의 길이(바이트 단위). 길이는 2<sup>14</sup>바이트를 넘어서는 안 된다.
>
> 출처: [RFC 9846 §5.1 Record Layer](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)

암호화하는 레코드에서도 원래 평문 데이터의 상한은 2<sup>14</sup>바이트입니다. 암호화하기 전의 TLSInnerPlaintext에는 종류를 나타내는 1바이트도 더해지므로, [RFC 9846 §5.4 Record Padding](https://datatracker.ietf.org/doc/html/rfc9846#section-5.4)에서는 패딩을 포함한 TLSInnerPlaintext 전체의 길이를 2<sup>14</sup> + 1바이트까지로 하고 있습니다.

### Write

`Write` 메서드는 전달받은 바이트열을 애플리케이션 데이터로 보냅니다.

::: code-group

```go [conn.go]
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
```

:::

`Write` 메서드는 전달받은 바이트열을 `maxPlaintextLen` 이하로 분할하고, `writeRecord`로 레코드마다 송신합니다. `writeRecord`는 `out` 필드의 애플리케이션 키로 암호화하고, 바깥쪽 종류를 application_data로 하여 씁니다.

`Write` 메서드가 반환하는 `n`은 정상적으로 쓴 바이트 수입니다. 도중에 쓰기에 실패한 경우에는 그때까지 쓴 만큼의 바이트 수와 오류를 반환합니다.

### Conn에 읽고 남은 데이터의 버퍼 추가하기

`conn.go`의 `Conn`에 `appDataBuf` 필드를 추가합니다.

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	in, out      *recordProtection
	handshakeBuf []byte
	appDataBuf   []byte // [!code ++]
}
```

:::

`appDataBuf` 필드는 복호화한 애플리케이션 데이터 중 아직 호출한 쪽에 넘기지 않은 바이트열을 모아 두는 버퍼입니다.

### Read

`Read` 메서드는 받은 애플리케이션 데이터를 호출한 쪽의 버퍼 `p`에 씁니다.

::: code-group

```go [conn.go]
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
		default:
			return 0, fmt.Errorf("tls13: unexpected record type %d", rec.Type)
		}
	}
	n = copy(p, c.appDataBuf)
	c.appDataBuf = c.appDataBuf[n:]
	return n, nil
}
```

:::

레코드의 수신과 복호화는 이미 구현한 `readAndDecryptRecord`가 수행합니다. 이 메서드는 `change_cipher_spec`을 건너뛰고, `in` 필드의 애플리케이션 키로 복호화한 다음, 안쪽 종류와 데이터를 가진 `TLSPlaintext`를 반환합니다. 키가 설정된 상태에서 평문 레코드를 수신한 경우에는 오류를 반환합니다.

`Read` 메서드의 `switch`에서는 application_data를 받은 경우 내용을 `appDataBuf`에 저장하고, handshake라면 읽고 버린 뒤 다음 레코드로 진행합니다. 이 단계에서는 NewSessionTicket 등 핸드셰이크 후의 메시지는 처리하지 않습니다. alert를 포함한 그 밖의 종류는 오류로 합니다.

`io.Reader`의 `Read`는 레코드 전체를 한 번에 반환할 필요가 없으며, 호출한 쪽의 버퍼 `p`에 들어가는 만큼의 데이터를 반환할 수 있습니다. 그래서 `appDataBuf`에서 `p`에 들어가는 만큼을 복사하고, 나머지는 다음 호출까지 보관합니다. `appDataBuf`에 읽고 남은 데이터가 있는 동안에는 새 레코드를 읽지 않습니다. 이렇게 하여 레코드의 경계와 `Read`가 반환하는 데이터의 경계의 차이를 흡수합니다.

### Close

`Close` 메서드는 TCP 연결을 닫습니다.

::: code-group

```go [conn.go]
func (c *Conn) Close() error {
	return c.conn.Close()
}
```

:::

### 연결 설정을 나타내는 구조체 구현하기

`client.go`를 만들고, 연결 설정을 나타내는 `Config` 구조체를 정의합니다.

::: code-group

```go [client.go]
type Config struct {
	ServerName string
	RootCAs    *x509.CertPool
}
```

:::

`ServerName`에는 서버 이름을 지정하며, SNI의 송신과 인증서의 호스트 이름 검증에 사용합니다. `RootCAs`에는 신뢰할 루트 인증서를 지정합니다. `RootCAs`가 `nil`인 경우에는 OS의 트러스트 스토어를 사용합니다.

### 상태 기계를 Conn에 다시 연결하기

`conn.go`의 `Conn`에 연결 설정을 가지는 `config` 필드를 추가합니다.

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	config       *Config // [!code ++]
	in, out      *recordProtection
	handshakeBuf []byte
	appDataBuf   []byte
}
```

:::

`ClientHandshakeState`가 가지고 있던 `serverName`과 `roots`는 `Conn`의 `config` 필드로 옮깁니다. `NewClientHandshakeState`와 `Handshake`는 `Conn`의 `handshake` 메서드로 대체합니다.

::: code-group

```go [handshake_client.go]
type ClientHandshakeState struct {
	c          *Conn
	serverName string // [!code --]
	roots      *x509.CertPool // [!code --]

	transcript *transcript

	// ...
}

func NewClientHandshakeState(conn net.Conn, serverName string, roots *x509.CertPool) *ClientHandshakeState { // [!code --]
	return &ClientHandshakeState{ // [!code --]
		c:          &Conn{conn: conn}, // [!code --]
		serverName: serverName, // [!code --]
		roots:      roots, // [!code --]
		transcript: newTranscript(), // [!code --]
	} // [!code --]
} // [!code --]

func (hs *ClientHandshakeState) Handshake() error { // [!code --]
func (c *Conn) handshake() error { // [!code ++]
	hs := &ClientHandshakeState{ // [!code ++]
		c:          c, // [!code ++]
		transcript: newTranscript(), // [!code ++]
	} // [!code ++]
	if err := hs.GenerateKeyPair(); err != nil {
		return err
	}
	// ...
}
```

:::

`handshake` 메서드는 처음에 상태 기계를 조립한 다음, `Handshake` 메서드와 같은 순서로 각 절차를 호출합니다.

`serverName`과 `roots`를 사용하던 `SendClientHello`와 `VerifyCertificate`는 `Conn`의 `config` 필드에서 값을 읽도록 바꿉니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) SendClientHello() error {
	// ...
	ch := NewClientHello(random, []Extension{
		SupportedVersionsExtension(),
		ServerNameExtension(hs.serverName), // [!code --]
		ServerNameExtension(hs.c.config.ServerName), // [!code ++]
		SignatureAlgorithmsExtension(),
		SupportedGroupsExtension(),
		KeyShareExtension(hs.privateKey.PublicKey().Bytes()),
	})
	// ...
}

// ...

func (hs *ClientHandshakeState) VerifyCertificate() error {
	certs := hs.PeerCertificates
	opts := x509.VerifyOptions{
		DNSName:       hs.serverName, // [!code --]
		Roots:         hs.roots, // [!code --]
		DNSName:       hs.c.config.ServerName, // [!code ++]
		Roots:         hs.c.config.RootCAs, // [!code ++]
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// ...
}
```

:::

### Dial

`client.go`에 TLS 연결을 수립하는 공개 함수 `Dial`을 추가합니다.

::: code-group

```go [client.go]
func Dial(network, addr string, config *Config) (*Conn, error) {
	raw, err := net.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	c := &Conn{conn: raw, config: config}
	if err := c.handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}
```

:::

`Dial`은 TCP 연결을 수립한 뒤 핸드셰이크를 실행하고, 성공한 경우에는 `Conn`을 반환합니다. 도중에 실패한 경우에는 TCP 연결을 닫고 오류를 반환합니다.

## 실행하기

`Dial`로 접속하고, `fmt.Fprintf`로 HTTP 요청을 쓰고, `io.Copy`로 응답을 표준 출력에 복사하는 명령을 만듭니다.

::: code-group

```go [cmd/main.go]
package main

import (
	"fmt"
	"io"
	"net/url"
	"os"

	"tls13"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: tlsclient <https-url>")
		os.Exit(1)
	}
	u, err := url.Parse(os.Args[1])
	if err != nil || u.Scheme != "https" {
		fmt.Fprintln(os.Stderr, "error: https URL required")
		os.Exit(1)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	conn, err := tls13.Dial("tcp", u.Hostname()+":"+port, &tls13.Config{ServerName: u.Hostname()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer conn.Close()

	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.RequestURI(), u.Hostname()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if _, err := io.Copy(os.Stdout, conn); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
```

:::

::: code-group

```sh [터미널]
$ go run ./cmd https://example.com
HTTP/1.1 200 OK
Content-Type: text/html
...
<!doctype html><html lang="en"><head><title>Example Domain</title>...
error: tls13: unexpected record type 21
exit status 1
```

:::

서버의 HTTP 응답이 표시되어, 애플리케이션 데이터를 송수신할 수 있었음을 알 수 있습니다. 출력 마지막에 있는 `unexpected record type 21`은 `Read` 메서드가 종류 21의 alert를 수신하여 오류로 반환했음을 나타냅니다. HTTP 요청에 `Connection: close`를 붙였으므로, 서버는 응답을 보낸 뒤 연결을 닫습니다. 이 예에서는 그때 보내진 alert를 `Read`가 처리하지 못하여, `io.Copy`가 오류를 반환하고 프로그램이 종료됩니다.

## 이 페이지에서 작성한 코드

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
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
		default:
			return 0, fmt.Errorf("tls13: unexpected record type %d", rec.Type)
		}
	}
	n = copy(p, c.appDataBuf)
	c.appDataBuf = c.appDataBuf[n:]
	return n, nil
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

```go [client.go]
package tls13

import (
	"crypto/x509"
	"net"
)

type Config struct {
	ServerName string
	RootCAs    *x509.CertPool
}

func Dial(network, addr string, config *Config) (*Conn, error) {
	raw, err := net.Dial(network, addr)
	if err != nil {
		return nil, err
	}
	c := &Conn{conn: raw, config: config}
	if err := c.handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}
```

```go [handshake_client.go]
package tls13

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
)

type ClientHandshakeState struct {
	c *Conn

	transcript *transcript

	privateKey      *ecdh.PrivateKey
	serverPublicKey []byte
	sharedSecret    []byte

	clientHandshakeTrafficSecret []byte
	serverHandshakeTrafficSecret []byte
	handshakeSecret              []byte

	PeerCertificates                []*x509.Certificate
	VerifiedChains                  [][]*x509.Certificate
	PeerCertificateVerify           *CertificateVerify
	certificateVerifyTranscriptHash []byte
}

func (c *Conn) handshake() error {
	hs := &ClientHandshakeState{
		c:          c,
		transcript: newTranscript(),
	}
	if err := hs.GenerateKeyPair(); err != nil {
		return err
	}
	if err := hs.SendClientHello(); err != nil {
		return err
	}
	if err := hs.ReadServerHello(); err != nil {
		return err
	}
	if err := hs.ComputeSharedSecret(); err != nil {
		return err
	}
	hs.EstablishHandshakeKeys()
	if err := hs.ReadEncryptedExtensions(); err != nil {
		return err
	}
	if err := hs.ReadCertificate(); err != nil {
		return err
	}
	if err := hs.VerifyCertificate(); err != nil {
		return err
	}
	if err := hs.ReadCertificateVerify(); err != nil {
		return err
	}
	if err := hs.VerifyCertificateVerify(); err != nil {
		return err
	}
	if err := hs.ReadServerFinished(); err != nil {
		return err
	}
	if err := hs.WriteClientFinished(); err != nil {
		return err
	}
	hs.SwitchToApplicationKeys()
	return nil
}

func (hs *ClientHandshakeState) GenerateKeyPair() error {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hs.privateKey = privateKey
	return nil
}

func (hs *ClientHandshakeState) SendClientHello() error {
	var random [clientRandomLength]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}

	ch := NewClientHello(random, []Extension{
		SupportedVersionsExtension(),
		ServerNameExtension(hs.c.config.ServerName),
		SignatureAlgorithmsExtension(),
		SupportedGroupsExtension(),
		KeyShareExtension(hs.privateKey.PublicKey().Bytes()),
	})
	h := NewHandshake(TypeClientHello, ch.Marshal())
	raw := h.Marshal()
	if err := hs.c.writeRecord(NewTLSPlaintext(ContentTypeHandshake, raw)); err != nil {
		return err
	}
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) ReadServerHello() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeServerHello {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeServerHello, msg.HandshakeType)
	}
	sh, err := UnmarshalServerHello(msg.Body)
	if err != nil {
		return err
	}
	if sh.CipherSuite != TLS_AES_128_GCM_SHA256 {
		return fmt.Errorf("tls13: server selected unsupported cipher suite %#x", uint16(sh.CipherSuite))
	}
	if v, ok := sh.SelectedVersion(); !ok || v != TLS_VERSION_1_3 {
		return errors.New("tls13: server did not negotiate TLS 1.3")
	}
	group, serverPublicKey, ok := sh.KeyShare()
	if !ok {
		return errors.New("tls13: server did not send a key share")
	}
	if group != X25519 {
		return fmt.Errorf("tls13: server selected unsupported group %#x", uint16(group))
	}
	hs.serverPublicKey = serverPublicKey
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) ComputeSharedSecret() error {
	serverPub, err := ecdh.X25519().NewPublicKey(hs.serverPublicKey)
	if err != nil {
		return err
	}
	hs.sharedSecret, err = hs.privateKey.ECDH(serverPub)
	return err
}

func (hs *ClientHandshakeState) EstablishHandshakeKeys() {
	hs.handshakeSecret = deriveHandshakeSecret(hs.sharedSecret)
	transcriptHash := hs.transcript.sum()
	hs.clientHandshakeTrafficSecret = deriveSecret(hs.handshakeSecret, "c hs traffic", transcriptHash)
	hs.serverHandshakeTrafficSecret = deriveSecret(hs.handshakeSecret, "s hs traffic", transcriptHash)
	hs.c.in = newRecordProtection(hs.serverHandshakeTrafficSecret)
}

func (hs *ClientHandshakeState) ReadEncryptedExtensions() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeEncryptedExtensions {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeEncryptedExtensions, msg.HandshakeType)
	}
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) ReadCertificate() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeCertificate {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificate, msg.HandshakeType)
	}
	certificate, err := unmarshalCertificate(msg.Body)
	if err != nil {
		return err
	}
	if len(certificate.certificateList) == 0 {
		return errors.New("tls13: server sent no certificates")
	}
	certs := make([]*x509.Certificate, len(certificate.certificateList))
	for i, der := range certificate.certificateList {
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return err
		}
	}
	hs.PeerCertificates = certs
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) VerifyCertificate() error {
	certs := hs.PeerCertificates
	opts := x509.VerifyOptions{
		DNSName:       hs.c.config.ServerName,
		Roots:         hs.c.config.RootCAs,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return fmt.Errorf("tls13: certificate verification failed: %w", err)
	}
	hs.VerifiedChains = chains
	return nil
}

func (hs *ClientHandshakeState) ReadCertificateVerify() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeCertificateVerify {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificateVerify, msg.HandshakeType)
	}
	cv, err := UnmarshalCertificateVerify(msg.Body)
	if err != nil {
		return err
	}
	hs.PeerCertificateVerify = cv
	hs.certificateVerifyTranscriptHash = hs.transcript.sum()
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) VerifyCertificateVerify() error {
	return hs.PeerCertificateVerify.Verify(hs.PeerCertificates[0], hs.certificateVerifyTranscriptHash)
}

func (hs *ClientHandshakeState) ReadServerFinished() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeFinished {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeFinished, msg.HandshakeType)
	}
	want := finishedVerifyData(hs.serverHandshakeTrafficSecret, hs.transcript.sum())
	if !hmac.Equal(msg.Body, want) {
		return errors.New("tls13: invalid server Finished")
	}
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) WriteClientFinished() error {
	msg := NewHandshake(TypeFinished, finishedVerifyData(hs.clientHandshakeTrafficSecret, hs.transcript.sum()))
	hs.c.out = newRecordProtection(hs.clientHandshakeTrafficSecret)
	return hs.c.writeRecord(NewTLSPlaintext(ContentTypeHandshake, msg.Marshal()))
}

func (hs *ClientHandshakeState) SwitchToApplicationKeys() {
	mainSecret := deriveMainSecret(hs.handshakeSecret)
	transcriptHash := hs.transcript.sum()
	hs.c.in = newRecordProtection(deriveSecret(mainSecret, "s ap traffic", transcriptHash))
	hs.c.out = newRecordProtection(deriveSecret(mainSecret, "c ap traffic", transcriptHash))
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

const maxPlaintextLen = 1 << 14

const maxPayloadLen = 1<<14 + 256
```

```go [cmd/main.go]
package main

import (
	"fmt"
	"io"
	"net/url"
	"os"

	"tls13"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: tlsclient <https-url>")
		os.Exit(1)
	}
	u, err := url.Parse(os.Args[1])
	if err != nil || u.Scheme != "https" {
		fmt.Fprintln(os.Stderr, "error: https URL required")
		os.Exit(1)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}

	conn, err := tls13.Dial("tcp", u.Hostname()+":"+port, &tls13.Config{ServerName: u.Hostname()})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer conn.Close()

	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.RequestURI(), u.Hostname()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if _, err := io.Copy(os.Stdout, conn); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
```

:::
