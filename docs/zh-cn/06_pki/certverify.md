# 实现CertificateVerify验证

本页读取服务器发送的CertificateVerify消息，实现验证签名的处理。通过验证签名，可以确认通信对方持有与服务器证书的公钥对应的私钥。

::: danger 本书进行的验证与不进行的验证

在上一页“[实现证书链验证](/zh-cn/06_pki/verify)”中，我们实现了验证证书链和主机名的处理。本页的CertificateVerify签名验证要与该处理结合进行。仅靠签名的验证，并不等于认证了连接目标的服务器。

本书讨论的是服务器认证，不支持客户端认证。接受的签名方式是RSA-PSS的3种和ECDSA的2种。

不过，本书省略了对ECDSA签名方式所指定的曲线与服务器证书公钥的曲线是否一致的检查。因此，本书的客户端可能会接受签名本身正确、但违反[RFC 9846 §4.3.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)所规定的曲线与签名方式组合的签名。

:::

## CertificateVerify消息的结构

CertificateVerify是用于发送数字签名的消息，该签名由与服务器证书公钥对应的私钥生成。

> ```rust
> struct {
>     SignatureScheme algorithm;
>     opaque signature<0..2^16-1>;
> } CertificateVerify;
> ```
>
> 来源：[RFC 9846 §4.5.2 Certificate Verify](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.2)

服务器签名的并不只是transcript的哈希。如图1所示，签名对象是把64字节的`0x20`、上下文字符串`"TLS 1.3, server CertificateVerify"`、作为分隔符的`0x00`、transcript的哈希依次连接起来的字节序列。添加上下文字符串，是为了防止为其他用途生成的签名被挪用为CertificateVerify的签名。

![服务器签名的字节序列：依次连接64字节的0x20、33字节的上下文字符串、1字节的0x00和transcript的哈希](./img/13.svg)

*CertificateVerify中服务器签名的字节序列*

## 实现解析CertificateVerify的函数

在`certificate.go`中编写解析CertificateVerify消息主体的`UnmarshalCertificateVerify`。

::: code-group

```go [certificate.go]
type CertificateVerify struct {
	Algorithm SignatureScheme
	Signature []byte
}

func UnmarshalCertificateVerify(body []byte) (*CertificateVerify, error) {
	malformed := errors.New("tls13: malformed CertificateVerify")

	algorithm, rest, ok := readUint16(body)
	if !ok {
		return nil, malformed
	}
	signature, rest, ok := readUint16Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}
	return &CertificateVerify{
		Algorithm: SignatureScheme(algorithm),
		Signature: append([]byte{}, signature...),
	}, nil
}
```

:::

`UnmarshalCertificateVerify`读取2字节的签名方式，以及带有2字节长度前缀的签名。

## 实现验证CertificateVerify签名的函数

在`certificate.go`中编写验证CertificateVerify签名的`Verify`方法。`Verify`方法组装签名对象，把签名方式对应到`crypto/x509`的签名算法，然后用服务器证书的公钥验证签名。

### 组装签名对象

签名对象是在64字节的`0x20`之后，接上上下文字符串`"TLS 1.3, server CertificateVerify"`、作为分隔符的`0x00`和transcript的哈希的字节序列（[RFC 9846 §4.5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.2)）。

::: code-group

```go [certificate.go]
func (cv *CertificateVerify) Verify(cert *x509.Certificate, transcriptHash []byte) error {
	content := make([]byte, 0, 64+34+len(transcriptHash))
	for range 64 {
		content = append(content, 0x20)
	}
	content = append(content, "TLS 1.3, server CertificateVerify"...)
	content = append(content, 0)
	content = append(content, transcriptHash...)
	// ...
}
```

:::

为`content`的容量指定的`64+34`，是64字节的`0x20`、33字节的上下文字符串、1字节的`0x00`合计的长度。

### 对应签名方式

签名的验证使用`crypto/x509`中`Certificate`类型的`CheckSignature`方法。`CheckSignature`方法以`x509.SignatureAlgorithm`类型接收签名算法。表示TLS签名方式的`SignatureScheme`与`x509.SignatureAlgorithm`是不同的类型，因此在`Verify`方法中转换为对应的值。

::: code-group

```go [certificate.go]
func (cv *CertificateVerify) Verify(cert *x509.Certificate, transcriptHash []byte) error {
	// ...
	var algorithm x509.SignatureAlgorithm
	switch cv.Algorithm {
	case RSA_PSS_RSAE_SHA256:
		algorithm = x509.SHA256WithRSAPSS
	case RSA_PSS_RSAE_SHA384:
		algorithm = x509.SHA384WithRSAPSS
	case RSA_PSS_RSAE_SHA512:
		algorithm = x509.SHA512WithRSAPSS
	case ECDSA_SECP256R1_SHA256:
		algorithm = x509.ECDSAWithSHA256
	case ECDSA_SECP384R1_SHA384:
		algorithm = x509.ECDSAWithSHA384
	default:
		return fmt.Errorf("tls13: unsupported signature scheme %#x", uint16(cv.Algorithm))
	}
	// ...
}
```

:::

支持的签名方式，是在ClientHello的`signature_algorithms`扩展中声明的6种里除`rsa_pkcs1_sha256`以外的5种。[RFC 9846 §4.3.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)规定`rsa_pkcs1_sha256`是仅用于证书中签名的方式，服务器不能将其用于CertificateVerify的签名。本书的客户端是为了证书中的签名而声明`rsa_pkcs1_sha256`的。收到这5种以外的签名方式时，返回错误。

### 用公钥验证签名

最后，用服务器证书的公钥验证签名。

::: code-group

```go [certificate.go]
func (cv *CertificateVerify) Verify(cert *x509.Certificate, transcriptHash []byte) error {
	// ...
	return cert.CheckSignature(algorithm, content, cv.Signature)
}
```

:::

向`CheckSignature`传入计算哈希之前的签名对象`content`。`CheckSignature`根据指定的签名算法计算哈希，并使用证书的公钥验证签名。对于RSA-PSS，还会按照TLS 1.3的要求，验证盐的长度等于哈希值的长度。

`CheckSignature`确认的是能否用证书的公钥验证签名。证书本身是否可信，要另外通过`VerifyCertificate`验证证书链来确认。

## 将签名验证纳入状态机

CertificateVerify也把消息的读取和签名的验证分成不同的处理。用`ReadCertificateVerify`读取消息，用`VerifyCertificateVerify`验证签名。

### 向结构体添加字段

向`ClientHandshakeState`添加保存CertificateVerify的`PeerCertificateVerify`，以及保存签名验证所用transcript哈希的`certificateVerifyTranscriptHash`。为了能从`cmd/main.go`显示签名方式等信息，把`PeerCertificateVerify`设为公开字段。同时，让`NewClientHandshakeState`能够通过参数`roots`接收受信任根证书的集合。

::: code-group

```go [handshake_client.go]
type ClientHandshakeState struct {
	// ...

	PeerCertificates                []*x509.Certificate
	VerifiedChains                  [][]*x509.Certificate
	PeerCertificateVerify           *CertificateVerify // [!code ++]
	certificateVerifyTranscriptHash []byte // [!code ++]
}

func NewClientHandshakeState(conn net.Conn, serverName string) *ClientHandshakeState { // [!code --]
func NewClientHandshakeState(conn net.Conn, serverName string, roots *x509.CertPool) *ClientHandshakeState { // [!code ++]
	return &ClientHandshakeState{
		c:          &Conn{conn: conn},
		serverName: serverName,
		roots:      roots, // [!code ++]
		transcript: newTranscript(),
	}
}
```

:::

### 实现保存CertificateVerify和签名对象哈希的处理

`ReadCertificateVerify`不再像之前那样显示消息主体，而是解析CertificateVerify并保存到`PeerCertificateVerify`字段中。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) ReadCertificateVerify() error {
	// ...
	if msg.HandshakeType != TypeCertificateVerify {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificateVerify, msg.HandshakeType)
	}
	fmt.Printf("CertificateVerify: %d bytes\n", len(msg.Body)) // [!code --]
	fmt.Print(hex.Dump(msg.Body)) // [!code --]
	cv, err := UnmarshalCertificateVerify(msg.Body) // [!code ++]
	if err != nil { // [!code ++]
		return err // [!code ++]
	} // [!code ++]
	hs.PeerCertificateVerify = cv // [!code ++]
	hs.certificateVerifyTranscriptHash = hs.transcript.sum() // [!code ++]
	hs.transcript.write(raw)
	return nil
}
```

:::

CertificateVerify签名所用的transcript哈希包含截至Certificate的握手消息。由于把CertificateVerify自身追加到transcript后哈希会改变，`ReadCertificateVerify`会把追加之前的哈希保存到`certificateVerifyTranscriptHash`字段中。

### 实现验证签名的方法

`VerifyCertificateVerify`用服务器证书的公钥验证保存在`PeerCertificateVerify`中的签名。验证时使用在`ReadCertificateVerify`中保存的transcript哈希。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) VerifyCertificateVerify() error {
	return hs.PeerCertificateVerify.Verify(hs.PeerCertificates[0], hs.certificateVerifyTranscriptHash)
}
```

:::

## 运行

在`cmd/main.go`中验证证书链和CertificateVerify，显示收到的证书、验证成功的证书链以及签名的验证结果。向`NewClientHandshakeState`传入`nil`作为`roots`，使用操作系统的信任存储。

::: code-group

```go [cmd/main.go]
package main

import (
	"bytes" // [!code ++]
	"fmt" // [!code ++]
	"net"
	"strings" // [!code ++]

	"tls13"
)

const (
	serverName = "example.com"
	addr       = "example.com:443"
)

var signatureSchemeNames = map[tls13.SignatureScheme]string{ // [!code ++]
	tls13.RSA_PKCS1_SHA256:       "rsa_pkcs1_sha256", // [!code ++]
	tls13.ECDSA_SECP256R1_SHA256: "ecdsa_secp256r1_sha256", // [!code ++]
	tls13.ECDSA_SECP384R1_SHA384: "ecdsa_secp384r1_sha384", // [!code ++]
	tls13.RSA_PSS_RSAE_SHA256:    "rsa_pss_rsae_sha256", // [!code ++]
	tls13.RSA_PSS_RSAE_SHA384:    "rsa_pss_rsae_sha384", // [!code ++]
	tls13.RSA_PSS_RSAE_SHA512:    "rsa_pss_rsae_sha512", // [!code ++]
} // [!code ++]

func main() {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	hs := tls13.NewClientHandshakeState(conn, serverName) // [!code --]
	hs := tls13.NewClientHandshakeState(conn, serverName, nil) // [!code ++]
	if err := hs.GenerateKeyPair(); err != nil {
		panic(err)
	}
	if err := hs.SendClientHello(); err != nil {
		panic(err)
	}
	if err := hs.ReadServerHello(); err != nil {
		panic(err)
	}
	if err := hs.ComputeSharedSecret(); err != nil {
		panic(err)
	}
	hs.EstablishHandshakeKeys()
	if err := hs.ReadEncryptedExtensions(); err != nil {
		panic(err)
	}
	if err := hs.ReadCertificate(); err != nil {
		panic(err)
	}
	if err := hs.VerifyCertificate(); err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]
	if err := hs.ReadCertificateVerify(); err != nil {
		panic(err)
	}
	if err := hs.VerifyCertificateVerify(); err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]

	fmt.Println("received certificates:") // [!code ++]
	for i, cert := range hs.PeerCertificates { // [!code ++]
		fmt.Printf("  [%d] subject=%s\n", i, cert.Subject) // [!code ++]
		fmt.Printf("      issuer=%s\n", cert.Issuer) // [!code ++]
		fmt.Printf("      valid=%s to %s\n", cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02")) // [!code ++]
		if len(cert.DNSNames) > 0 { // [!code ++]
			fmt.Printf("      SAN=%s\n", strings.Join(cert.DNSNames, ", ")) // [!code ++]
		} // [!code ++]
	} // [!code ++]

	fmt.Println("verified chain:") // [!code ++]
	for i, cert := range hs.VerifiedChains[0] { // [!code ++]
		from := "trust store" // [!code ++]
		for _, sent := range hs.PeerCertificates { // [!code ++]
			if bytes.Equal(sent.Raw, cert.Raw) { // [!code ++]
				from = "sent by server" // [!code ++]
			} // [!code ++]
		} // [!code ++]
		fmt.Printf("  [%d] %s (%s)\n", i, cert.Subject, from) // [!code ++]
	} // [!code ++]
	fmt.Printf("hostname %q matches the certificate\n", serverName) // [!code ++]

	cv := hs.PeerCertificateVerify // [!code ++]
	fmt.Printf("CertificateVerify: algorithm=%s (%#04x), signature=%d bytes, verified with the server public key\n", // [!code ++]
		signatureSchemeNames[cv.Algorithm], uint16(cv.Algorithm), len(cv.Signature)) // [!code ++]
}
```

:::

::: code-group

```sh [终端]
$ go run ./cmd
received certificates:
  [0] subject=CN=example.com
      issuer=CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
      valid=2026-09-26 to 2026-12-25
      SAN=example.com, *.example.com
  [1] subject=CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US
      issuer=CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US
      valid=2025-05-29 to 2035-05-27
  [2] subject=CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US
      issuer=CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US
      valid=2022-10-21 to 2037-10-17
  [3] subject=CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US
      issuer=CN=AAA Certificate Services,O=Comodo CA Limited,L=Salford,ST=Greater Manchester,C=GB
      valid=2025-08-01 to 2028-12-31
verified chain:
  [0] CN=example.com (sent by server)
  [1] CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US (sent by server)
  [2] CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US (sent by server)
  [3] CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US (trust store)
hostname "example.com" matches the certificate
CertificateVerify: algorithm=ecdsa_secp256r1_sha256 (0x0403), signature=72 bytes, verified with the server public key
```

:::

输出分为3部分。

`received certificates`是服务器用Certificate消息发来的证书。第1张是服务器证书，`Subject`为example.com，SAN中包含example.com和\*.example.com。第2张及以后是按照沿签发者向上追溯的顺序排列的证书，各证书的`Issuer`与下一张证书的`Subject`一致。

`verified chain`是通过`crypto/x509`验证成功的证书链。在这个例子中，链从服务器证书开始，以信任存储中的根证书结束。服务器发来的第4张证书是`SSL.com TLS ECC Root CA 2022`由`AAA Certificate Services`签发的证书，但没有用于验证。取而代之的是信任存储中`SSL.com TLS ECC Root CA 2022`的自签名证书。这是因为一旦到达可信的起点，就不需要再继续沿着链追溯了。

最后一行是CertificateVerify的验证结果。服务器使用`ecdsa_secp256r1_sha256`进行签名，并用服务器证书的公钥验证成功。由此确认了通信对方持有与证书公钥对应的私钥。由于ECDSA签名的长度不固定，显示的字节数每次运行可能会不同。

如果把`serverName`改为其他域名，在能从服务器收到证书的情况下，可能会在`VerifyCertificate`的主机名验证中失败。不过，由于`serverName`也用于SNI，根据服务器的不同，也可能在收到证书之前连接就被终止。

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

import (
	"crypto/x509"
	"errors"
	"fmt"
)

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

type CertificateVerify struct {
	Algorithm SignatureScheme
	Signature []byte
}

func UnmarshalCertificateVerify(body []byte) (*CertificateVerify, error) {
	malformed := errors.New("tls13: malformed CertificateVerify")

	algorithm, rest, ok := readUint16(body)
	if !ok {
		return nil, malformed
	}
	signature, rest, ok := readUint16Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}
	return &CertificateVerify{
		Algorithm: SignatureScheme(algorithm),
		Signature: append([]byte{}, signature...),
	}, nil
}

func (cv *CertificateVerify) Verify(cert *x509.Certificate, transcriptHash []byte) error {
	content := make([]byte, 0, 64+34+len(transcriptHash))
	for range 64 {
		content = append(content, 0x20)
	}
	content = append(content, "TLS 1.3, server CertificateVerify"...)
	content = append(content, 0)
	content = append(content, transcriptHash...)

	var algorithm x509.SignatureAlgorithm
	switch cv.Algorithm {
	case RSA_PSS_RSAE_SHA256:
		algorithm = x509.SHA256WithRSAPSS
	case RSA_PSS_RSAE_SHA384:
		algorithm = x509.SHA384WithRSAPSS
	case RSA_PSS_RSAE_SHA512:
		algorithm = x509.SHA512WithRSAPSS
	case ECDSA_SECP256R1_SHA256:
		algorithm = x509.ECDSAWithSHA256
	case ECDSA_SECP384R1_SHA384:
		algorithm = x509.ECDSAWithSHA384
	default:
		return fmt.Errorf("tls13: unsupported signature scheme %#x", uint16(cv.Algorithm))
	}
	return cert.CheckSignature(algorithm, content, cv.Signature)
}
```

```go [handshake_client.go]
package tls13

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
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

	PeerCertificates                []*x509.Certificate
	VerifiedChains                  [][]*x509.Certificate
	PeerCertificateVerify           *CertificateVerify
	certificateVerifyTranscriptHash []byte
}

func NewClientHandshakeState(conn net.Conn, serverName string, roots *x509.CertPool) *ClientHandshakeState {
	return &ClientHandshakeState{
		c:          &Conn{conn: conn},
		serverName: serverName,
		roots:      roots,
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
```

```go [cmd/main.go]
package main

import (
	"bytes"
	"fmt"
	"net"
	"strings"

	"tls13"
)

const (
	serverName = "example.com"
	addr       = "example.com:443"
)

var signatureSchemeNames = map[tls13.SignatureScheme]string{
	tls13.RSA_PKCS1_SHA256:       "rsa_pkcs1_sha256",
	tls13.ECDSA_SECP256R1_SHA256: "ecdsa_secp256r1_sha256",
	tls13.ECDSA_SECP384R1_SHA384: "ecdsa_secp384r1_sha384",
	tls13.RSA_PSS_RSAE_SHA256:    "rsa_pss_rsae_sha256",
	tls13.RSA_PSS_RSAE_SHA384:    "rsa_pss_rsae_sha384",
	tls13.RSA_PSS_RSAE_SHA512:    "rsa_pss_rsae_sha512",
}

func main() {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	hs := tls13.NewClientHandshakeState(conn, serverName, nil)
	if err := hs.GenerateKeyPair(); err != nil {
		panic(err)
	}
	if err := hs.SendClientHello(); err != nil {
		panic(err)
	}
	if err := hs.ReadServerHello(); err != nil {
		panic(err)
	}
	if err := hs.ComputeSharedSecret(); err != nil {
		panic(err)
	}
	hs.EstablishHandshakeKeys()
	if err := hs.ReadEncryptedExtensions(); err != nil {
		panic(err)
	}
	if err := hs.ReadCertificate(); err != nil {
		panic(err)
	}
	if err := hs.VerifyCertificate(); err != nil {
		panic(err)
	}
	if err := hs.ReadCertificateVerify(); err != nil {
		panic(err)
	}
	if err := hs.VerifyCertificateVerify(); err != nil {
		panic(err)
	}

	fmt.Println("received certificates:")
	for i, cert := range hs.PeerCertificates {
		fmt.Printf("  [%d] subject=%s\n", i, cert.Subject)
		fmt.Printf("      issuer=%s\n", cert.Issuer)
		fmt.Printf("      valid=%s to %s\n", cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
		if len(cert.DNSNames) > 0 {
			fmt.Printf("      SAN=%s\n", strings.Join(cert.DNSNames, ", "))
		}
	}

	fmt.Println("verified chain:")
	for i, cert := range hs.VerifiedChains[0] {
		from := "trust store"
		for _, sent := range hs.PeerCertificates {
			if bytes.Equal(sent.Raw, cert.Raw) {
				from = "sent by server"
			}
		}
		fmt.Printf("  [%d] %s (%s)\n", i, cert.Subject, from)
	}
	fmt.Printf("hostname %q matches the certificate\n", serverName)

	cv := hs.PeerCertificateVerify
	fmt.Printf("CertificateVerify: algorithm=%s (%#04x), signature=%d bytes, verified with the server public key\n",
		signatureSchemeNames[cv.Algorithm], uint16(cv.Algorithm), len(cv.Signature))
}
```

:::
