# 인증서 체인 검증 구현하기

이 페이지에서는 서버가 보내오는 Certificate 메시지를 읽고 인증서 체인을 검증하는 처리를 구현합니다.

::: danger 이 책이 수행하는 검증과 수행하지 않는 검증

이 책의 클라이언트에서는 인증서 체인의 검증을 Go의 `crypto/x509`에 맡깁니다. `Verify` 메서드는 [RFC 5280 §6](https://datatracker.ietf.org/doc/html/rfc5280#section-6)에 기반한 인증 경로 검증이나 호스트 이름 대조 등을 수행합니다.

다만 다음 2가지 확인은 수행하지 않으므로, 이 책의 클라이언트는 폐기된 인증서나 TLS 1.3의 요건을 충족하지 않는 인증서를 받아들일 가능성이 있습니다.

- 인증서가 폐기되지 않았는지의 확인([RFC 5280 §6.3](https://datatracker.ietf.org/doc/html/rfc5280#section-6.3))
- 서버 인증서에 `keyUsage` 확장이 존재하는 경우, `digitalSignature`가 설정되어 있는지의 확인([RFC 9846 §4.5.1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1.2))

이 책의 목적은 인증서 검증의 기본적인 흐름을 이해하는 것입니다. 따라서 폐기 확인과 `keyUsage` 확장 확인은 구현하지 않고, 학습을 더 진행하기 위한 심화 과제로 남겨 둡니다.

:::

## Certificate 메시지의 구조

인증서 체인을 보내는 Certificate 메시지의 구조는 RFC 9846에서 다음과 같이 정의되어 있습니다.
> ```rust
> struct {
>     opaque certificate_request_context<0..2^8-1>;
>     CertificateEntry certificate_list<0..2^24-1>;
> } Certificate;
> ```
>
> 출처: [RFC 9846 §4.5.1 Certificate](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1)

`certificate_list`에는 서버 인증서를 맨 앞으로 하여 DER 형식의 인증서가 나열됩니다. 각 엔트리에는 인증서 본체와 확장이 포함되지만, 이 책에서는 확장을 건너뜁니다. 또한 서버가 보내는 Certificate 메시지에서는 `certificate_request_context`가 비어 있습니다.

## Certificate를 파싱하는 함수 구현하기

`certificate.go`를 만들고, Certificate 메시지의 본체를 파싱하는 `unmarshalCertificate`를 구현합니다. 파싱에는 `bytes.go`에 준비한 보조 함수를 사용합니다.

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

`unmarshalCertificate`는 `certificate_request_context`와 각 엔트리의 확장을 건너뛰고, `certificate_list`에서 인증서의 바이트열을 차례로 꺼냅니다. DER 형식 인증서의 해석은 `x509.ParseCertificate`에 맡기므로, 여기서는 길이 프리픽스에 따라 바이트열을 꺼내는 처리만 수행합니다.

## 인증서 체인 검증을 상태 기계에 통합하기

Certificate 메시지의 처리는 수신한 내용을 읽는 처리와 인증서 체인을 검증하는 처리로 나눕니다. `ReadCertificate`로 인증서를 읽고, `VerifyCertificate`로 검증합니다.

### 구조체에 필드 추가하기

`ClientHandshakeState`에 신뢰하는 루트 인증서를 지정하는 `roots`와, 수신한 인증서나 검증 결과를 보관하는 2개의 필드를 추가합니다. `roots`가 `nil`일 때는 OS의 신뢰된 루트 인증서를 이용합니다. `PeerCertificates`와 `VerifiedChains`는 `cmd/main.go`에서 내용을 표시할 수 있도록 공개해 둡니다.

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

### EncryptedExtensions를 transcript에 쌓는 처리 구현하기

이 책에서는 EncryptedExtensions의 내용을 이용하지 않으므로, `ReadEncryptedExtensions`에서 표시 처리를 삭제하고 수신한 메시지를 transcript에 추가하도록 합니다.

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

### Certificate에서 인증서를 꺼내는 처리 구현하기

`ReadCertificate`에서는 Certificate 메시지를 파싱하여 인증서 목록을 꺼냅니다. 각 인증서의 DER 형식 바이트열을 `x509.ParseCertificate`로 `x509.Certificate`로 변환하고, `PeerCertificates` 필드에 저장합니다.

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

### 인증서 체인을 검증하는 메서드 구현하기

`VerifyCertificate`에서는 `PeerCertificates`에 저장한 인증서를 사용해 인증서 체인을 검증합니다.

검증에는 `crypto/x509`를 사용합니다. `x509.VerifyOptions`의 `DNSName`에 접속 대상의 호스트 이름, `Roots`에 신뢰하는 루트 인증서의 집합을 지정합니다. `Roots`가 `nil`인 경우에는 OS의 신뢰된 루트 인증서를 이용합니다. 서버가 보내온 2번째 이후의 인증서는 `Intermediates`에 추가합니다.

그런 다음 1번째 서버 인증서의 `Verify` 메서드를 호출합니다. `crypto/x509`는 서명이나 유효 기간, 호스트 이름, 인증서의 용도 등을 검증합니다.

`Verify` 메서드는 검증에 성공한 인증서 체인을 1개 이상 반환합니다. 각 체인은 서버 인증서에서 시작하여 신뢰하는 인증서로 끝납니다. `VerifyCertificate`는 반환된 체인을 `VerifiedChains` 필드에 저장합니다.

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

::: info 중간 인증서를 보내오지 않는 서버

서버가 검증에 필요한 중간 인증서를 보내오지 않고 클라이언트도 그 인증서를 가지고 있지 않은 경우, 인증서 체인을 구축할 수 없어 검증에 실패합니다. 하지만 브라우저나 OS에는 부족한 중간 인증서를 가져오거나, 로컬에 저장된 인증서로 보완하는 구조가 있습니다. 그래서 이 책의 클라이언트에서도 OS에 따라서는 검증이 성공합니다. 이러한 동작의 차이는 필자의 글 "중간 인증서에 대한 대응이 애플리케이션마다 다른 이야기"[^ishida2024-intermediate]와 "macOS판 cURL은 cURL과 인증서 검증 사양이 다르다"[^ishida2024-macos-curl](모두 일본어)에서 설명하고 있습니다.

:::

## 이 페이지에서 작성한 코드

`certificate.go`를 만들고 `handshake_client.go`를 수정했습니다.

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

[^ishida2024-intermediate]: Y. Ishida, "中間証明書に対する対応が各アプリケーションで異なる話" (중간 인증서에 대한 대응이 애플리케이션마다 다른 이야기), Sakura Knowledge, 2024. [Web](https://knowledge.sakura.ad.jp/38997/)

[^ishida2024-macos-curl]: Y. Ishida, "macOS版cURLはcURLと証明書検証の仕様が異なる" (macOS판 cURL은 cURL과 인증서 검증 사양이 다르다), Sakura Knowledge, 2024. [Web](https://knowledge.sakura.ad.jp/38985/)
