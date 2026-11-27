# 收发应用数据

## 握手之后传输的内容

握手完成后，收发由应用密钥保护的记录。加密记录外层的类型是application_data，但解密后可以从TLSInnerPlaintext中取出原本的类型。本书的客户端收到的消息主要是表1中的3种。

| 内层的类型 | 内容 | 本书中的处理 |
|---|---|---|
| application_data | HTTP等上层的数据 | 返回给调用方 |
| alert | 错误或断开连接的通知 | 作为错误返回 |
| handshake | NewSessionTicket等握手之后的消息 | 读取后丢弃 |

*握手之后到达的记录的内容*

NewSessionTicket是服务器为了让之后的连接能够恢复会话而发送的消息（[RFC 9846 §4.7.1 New Session Ticket Message](https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.1)）。本书不实现会话恢复，因此即使收到也读取后丢弃。

## 让它能像net.Conn一样使用

在Go中，TCP连接可以通过`net`包的`net.Conn`接口来处理。使用`net.Conn`的程序用`Write`发送数据，用`Read`接收数据，用`Close`关闭连接。

```go
type Conn interface {
	Read(b []byte) (n int, err error)
	Write(b []byte) (n int, err error)
	Close() error
	// ...
}
```

标准库`crypto/tls`的`tls.Conn`也拥有与`net.Conn`相同的方法。加密和解密在`tls.Conn`内部进行，因此使用者只需像使用TCP连接一样调用`Write`和`Read`，就能通过TLS通信。

本书的`Conn`也实现`Write`、`Read`和`Close`。此外，让`tls13.Dial`能够建立TLS连接，使调用方无需关心加密和解密就能通信。

## 实现

### 添加表示明文长度上限的常量

在`common.go`中添加表示一条记录中可以放入的明文最大长度的`maxPlaintextLen`。

::: code-group

```go [common.go]
const maxPlaintextLen = 1 << 14
```

:::

TLS规定，一条记录中可以放入的明文最多为2<sup>14</sup>字节，即16,384字节。

> length:  The length (in bytes) of the following TLSPlaintext.fragment.  The length MUST NOT exceed 2^14 bytes.
> <br><br>
> 译）length：后面跟随的TLSPlaintext.fragment的长度（以字节为单位）。长度不得超过2<sup>14</sup>字节。
>
> 来源：[RFC 9846 §5.1 Record Layer](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)

对于要加密的记录，原始明文数据的上限也是2<sup>14</sup>字节。加密前的TLSInnerPlaintext还要加上1字节的类型，因此[RFC 9846 §5.4 Record Padding](https://datatracker.ietf.org/doc/html/rfc9846#section-5.4)规定，包含填充在内的整个TLSInnerPlaintext的长度最多为2<sup>14</sup> + 1字节。

### Write

`Write`方法把传入的字节序列作为应用数据发送。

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

`Write`方法把传入的字节序列分割成不超过`maxPlaintextLen`的片段，用`writeRecord`逐条记录发送。`writeRecord`用`out`字段中的应用密钥加密，把外层的类型设为application_data后写入。

`Write`方法返回的`n`是成功写入的字节数。如果中途写入失败，就返回到那时为止已写入的字节数和错误。

### 为Conn添加未读完数据的缓冲区

在`conn.go`的`Conn`中添加`appDataBuf`字段。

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

`appDataBuf`字段是一个缓冲区，用来积存解密后的应用数据中尚未交给调用方的字节序列。

### Read

`Read`方法把收到的应用数据写入调用方的缓冲区`p`。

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

记录的接收和解密由已经实现的`readAndDecryptRecord`完成。这个方法跳过`change_cipher_spec`，用`in`字段中的应用密钥解密后，返回带有内层类型和数据的`TLSPlaintext`。在已设置密钥的状态下收到明文记录时，返回错误。

在`Read`方法的`switch`中，收到application_data时把内容保存到`appDataBuf`，收到handshake时读取后丢弃并进入下一条记录。这一阶段不处理NewSessionTicket等握手之后的消息。包括alert在内的其他类型都作为错误处理。

`io.Reader`的`Read`不需要一次返回整条记录，可以只返回调用方缓冲区`p`能容纳的数据。因此，从`appDataBuf`中复制`p`能容纳的部分，其余部分保留到下一次调用。只要`appDataBuf`中还有未读完的数据，就不读取新的记录。这样就消除了记录的边界与`Read`返回数据的边界之间的差异。

### Close

`Close`方法关闭TCP连接。

::: code-group

```go [conn.go]
func (c *Conn) Close() error {
	return c.conn.Close()
}
```

:::

### 实现表示连接配置的结构体

创建`client.go`，定义表示连接配置的`Config`结构体。

::: code-group

```go [client.go]
type Config struct {
	ServerName string
	RootCAs    *x509.CertPool
}
```

:::

`ServerName`指定服务器名，用于发送SNI和验证证书的主机名。`RootCAs`指定信任的根证书。`RootCAs`为`nil`时，使用操作系统的信任存储。

### 把状态机改接到Conn上

在`conn.go`的`Conn`中添加持有连接配置的`config`字段。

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

`ClientHandshakeState`原先持有的`serverName`和`roots`移到`Conn`的`config`字段中。`NewClientHandshakeState`和`Handshake`替换为`Conn`的`handshake`方法。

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

`handshake`方法在开头组装状态机，然后按照与`Handshake`方法相同的顺序调用各个步骤。

原先使用`serverName`和`roots`的`SendClientHello`和`VerifyCertificate`，改为从`Conn`的`config`字段读取值。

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

在`client.go`中添加建立TLS连接的公开函数`Dial`。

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

`Dial`在建立TCP连接后执行握手，成功时返回`Conn`。如果中途失败，就关闭TCP连接并返回错误。

## 运行

编写一个命令：用`Dial`连接，用`fmt.Fprintf`写入HTTP请求，用`io.Copy`把响应复制到标准输出。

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

```sh [终端]
$ go run ./cmd https://example.com
HTTP/1.1 200 OK
Content-Type: text/html
...
<!doctype html><html lang="en"><head><title>Example Domain</title>...
error: tls13: unexpected record type 21
exit status 1
```

:::

屏幕上显示了来自服务器的HTTP响应，可见应用数据已经能够收发。输出最后的`unexpected record type 21`表示`Read`方法收到了类型为21的alert，并将其作为错误返回。HTTP请求中带有`Connection: close`，因此服务器在发送完响应后会关闭连接。在这个例子中，`Read`无法处理服务器此时发送的alert，`io.Copy`返回错误，程序随之结束。

## 本页编写的代码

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
