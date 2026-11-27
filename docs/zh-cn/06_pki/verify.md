# 实现证书链验证

本页读取服务器发来的Certificate消息，实现验证证书链的处理。

::: danger 本书进行的验证与不进行的验证

本书的客户端把证书链的验证交给Go的`crypto/x509`。`Verify`方法会进行基于[RFC 5280 §6](https://datatracker.ietf.org/doc/html/rfc5280#section-6)的认证路径验证、主机名匹配等。

不过，由于不进行下面2项检查，本书的客户端可能会接受已被吊销的证书，或者不满足TLS 1.3要求的证书。

- 检查证书是否已被吊销（[RFC 5280 §6.3](https://datatracker.ietf.org/doc/html/rfc5280#section-6.3)）
- 当服务器证书中存在`keyUsage`扩展时，检查是否设置了`digitalSignature`（[RFC 9846 §4.5.1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1.2)）

本书的目的是理解证书验证的基本流程。因此，不实现吊销检查和`keyUsage`扩展的检查，而把它们留作进一步学习的进阶课题。

:::

## Certificate消息的结构

用于发送证书链的Certificate消息的结构，在RFC 9846中定义如下。
> ```rust
> struct {
>     opaque certificate_request_context<0..2^8-1>;
>     CertificateEntry certificate_list<0..2^24-1>;
> } Certificate;
> ```
>
> 来源：[RFC 9846 §4.5.1 Certificate](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1)

`certificate_list`中以服务器证书为首，依次排列着DER格式的证书。各条目包含证书本体和扩展，但本书会跳过扩展。另外，在服务器发送的Certificate消息中，`certificate_request_context`为空。

## 实现解析Certificate的函数

创建`certificate.go`，实现解析Certificate消息主体的`unmarshalCertificate`。解析时使用`bytes.go`中准备好的辅助函数。

::: code-group

```go [certificate.go]
type certificate struct {
	certificateList [][]byte
}

func unmarshalCertificate(body []byte) (*certificate, error) {
	malformed := errors.New("tls13: malformed Certificate")

	_, rest, ok := readUint8Prefixed(body)
	if !ok {
		return nil, malformed
	}
	list, rest, ok := readUint24Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}

	cert := &certificate{}
	for len(list) > 0 {
		certData, r, ok := readUint24Prefixed(list)
		if !ok {
			return nil, malformed
		}
		_, r, ok = readUint16Prefixed(r)
		if !ok {
			return nil, malformed
		}
		cert.certificateList = append(cert.certificateList, append([]byte{}, certData...))
		list = r
	}
	return cert, nil
}
```

:::

`unmarshalCertificate`跳过`certificate_request_context`和各条目的扩展，从`certificate_list`中依次取出证书的字节序列。DER格式证书的解析交给`x509.ParseCertificate`，因此这里只进行按照长度前缀取出字节序列的处理。

## 将证书链验证纳入状态机

Certificate消息的处理分为读取收到的内容的处理和验证证书链的处理。用`ReadCertificate`读取证书，用`VerifyCertificate`进行验证。

### 向结构体添加字段

向`ClientHandshakeState`添加指定受信任根证书的`roots`，以及保存收到的证书和验证结果的2个字段。`roots`为`nil`时，使用操作系统中受信任的根证书。`PeerCertificates`和`VerifiedChains`设为公开字段，以便从`cmd/main.go`显示其内容。

::: code-group

```go [handshake_client.go]
type ClientHandshakeState struct {
	c          *Conn
	serverName string
	roots      *x509.CertPool // [!code ++]

	// ...

	PeerCertificates []*x509.Certificate // [!code ++]
	VerifiedChains   [][]*x509.Certificate // [!code ++]
}
```

:::

### 实现将EncryptedExtensions加入transcript的处理

本书不使用EncryptedExtensions的内容，因此从`ReadEncryptedExtensions`中删除显示处理，改为把收到的消息追加到transcript中。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) ReadEncryptedExtensions() error {
	// ...
	if msg.HandshakeType != TypeEncryptedExtensions {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeEncryptedExtensions, msg.HandshakeType)
	}
	fmt.Printf("EncryptedExtensions: %d bytes\n", len(msg.Body)) // [!code --]
	fmt.Print(hex.Dump(msg.Body)) // [!code --]
	hs.transcript.write(raw)
	return nil
}
```

:::

### 实现从Certificate中取出证书的处理

`ReadCertificate`解析Certificate消息，取出证书列表。用`x509.ParseCertificate`把各证书DER格式的字节序列转换为`x509.Certificate`，保存到`PeerCertificates`字段中。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) ReadCertificate() error {
	// ...
	if msg.HandshakeType != TypeCertificate {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificate, msg.HandshakeType)
	}
	fmt.Printf("Certificate: %d bytes\n", len(msg.Body)) // [!code --]
	fmt.Print(hex.Dump(msg.Body)) // [!code --]
	certificate, err := unmarshalCertificate(msg.Body) // [!code ++]
	if err != nil { // [!code ++]
		return err // [!code ++]
	} // [!code ++]
	if len(certificate.certificateList) == 0 { // [!code ++]
		return errors.New("tls13: server sent no certificates") // [!code ++]
	} // [!code ++]
	certs := make([]*x509.Certificate, len(certificate.certificateList)) // [!code ++]
	for i, der := range certificate.certificateList { // [!code ++]
		if certs[i], err = x509.ParseCertificate(der); err != nil { // [!code ++]
			return err // [!code ++]
		} // [!code ++]
	} // [!code ++]
	hs.PeerCertificates = certs // [!code ++]
	hs.transcript.write(raw)
	return nil
}
```

:::

### 实现验证证书链的方法

`VerifyCertificate`使用保存在`PeerCertificates`中的证书来验证证书链。

验证使用`crypto/x509`。在`x509.VerifyOptions`的`DNSName`中指定连接目标的主机名，在`Roots`中指定受信任根证书的集合。`Roots`为`nil`时，使用操作系统中受信任的根证书。服务器发来的第2张及以后的证书添加到`Intermediates`中。

在此基础上，调用作为第1张证书的服务器证书的`Verify`方法。`crypto/x509`会验证签名、有效期、主机名、证书的用途等。

`Verify`方法返回1条以上验证成功的证书链。每条链都从服务器证书开始，以受信任的证书结束。`VerifyCertificate`把返回的链保存到`VerifiedChains`字段中。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) VerifyCertificate() error {
	certs := hs.PeerCertificates
	opts := x509.VerifyOptions{
		DNSName:       hs.serverName,
		Roots:         hs.roots,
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
```

:::

::: info 不发送中间证书的服务器

如果服务器没有发送验证所需的中间证书，而客户端也没有持有该证书，就无法构建证书链，验证会失败。但是，浏览器和操作系统具有获取缺失的中间证书，或用本地保存的证书进行补全的机制。因此，即使是本书的客户端，在某些操作系统上验证也会成功。关于这些行为上的差异，笔者在文章“中間証明書に対する対応が各アプリケーションで異なる話”（中间证书的处理方式因应用程序而异）[^ishida2024-intermediate]和“macOS版cURLはcURLと証明書検証の仕様が異なる”（macOS版cURL的证书验证规格与cURL不同）[^ishida2024-macos-curl]中进行了说明。

:::

## 本页编写的代码

创建了`certificate.go`，并改写了`handshake_client.go`。

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── bytes.go
├── certificate.go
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

```go [certificate.go]
package tls13

import "errors"

type certificate struct {
	certificateList [][]byte
}

func unmarshalCertificate(body []byte) (*certificate, error) {
	malformed := errors.New("tls13: malformed Certificate")

	_, rest, ok := readUint8Prefixed(body)
	if !ok {
		return nil, malformed
	}
	list, rest, ok := readUint24Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}

	cert := &certificate{}
	for len(list) > 0 {
		certData, r, ok := readUint24Prefixed(list)
		if !ok {
			return nil, malformed
		}
		_, r, ok = readUint16Prefixed(r)
		if !ok {
			return nil, malformed
		}
		cert.certificateList = append(cert.certificateList, append([]byte{}, certData...))
		list = r
	}
	return cert, nil
}
```

```go [handshake_client.go]
package tls13

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
)

type ClientHandshakeState struct {
	c          *Conn
	serverName string
	roots      *x509.CertPool

	transcript *transcript

	privateKey      *ecdh.PrivateKey
	serverPublicKey []byte
	sharedSecret    []byte

	clientHandshakeTrafficSecret []byte
	serverHandshakeTrafficSecret []byte
	handshakeSecret              []byte

	PeerCertificates []*x509.Certificate
	VerifiedChains   [][]*x509.Certificate
}

func NewClientHandshakeState(conn net.Conn, serverName string) *ClientHandshakeState {
	return &ClientHandshakeState{
		c:          &Conn{conn: conn},
		serverName: serverName,
		transcript: newTranscript(),
	}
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
		ServerNameExtension(hs.serverName),
		SignatureAlgorithmsExtension(),
		SupportedGroupsExtension(),
		KeyShareExtension(hs.privateKey.PublicKey().Bytes()),
	})
	h := NewHandshake(TypeClientHello, ch.Marshal())
	raw := h.Marshal()
	if _, err := hs.c.conn.Write(NewTLSPlaintext(ContentTypeHandshake, raw).Marshal()); err != nil {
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
		DNSName:       hs.serverName,
		Roots:         hs.roots,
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
	fmt.Printf("CertificateVerify: %d bytes\n", len(msg.Body))
	fmt.Print(hex.Dump(msg.Body))
	hs.transcript.write(raw)
	return nil
}
```


:::

[^ishida2024-intermediate]: 石田優希, "中間証明書に対する対応が各アプリケーションで異なる話"（中间证书的处理方式因应用程序而异）, さくらのナレッジ, 2024. [Web](https://knowledge.sakura.ad.jp/38997/)

[^ishida2024-macos-curl]: 石田優希, "macOS版cURLはcURLと証明書検証の仕様が異なる"（macOS版cURL的证书验证规格与cURL不同）, さくらのナレッジ, 2024. [Web](https://knowledge.sakura.ad.jp/38985/)
