# CertificateVerify 검증 구현하기

이 페이지에서는 서버가 보내는 CertificateVerify 메시지를 읽고 서명을 검증하는 처리를 구현합니다. 서명을 검증함으로써 통신 상대가 서버 인증서의 공개키에 대응하는 개인키를 가지고 있음을 확인할 수 있습니다.

::: danger 이 책이 수행하는 검증과 수행하지 않는 검증

이전 페이지 "[인증서 체인 검증 구현하기](/ko/06_pki/verify)"에서는 인증서 체인과 호스트 이름을 검증하는 처리를 구현했습니다. 이 페이지의 CertificateVerify 서명 검증은 그 처리와 조합하여 수행합니다. 서명 검증만으로는 접속 대상 서버를 인증한 것이 되지 않습니다.

이 책에서 다루는 것은 서버 인증이며, 클라이언트 인증에는 대응하지 않습니다. 받아들이는 서명 방식은 RSA-PSS의 3종류와 ECDSA의 2종류입니다.

다만 ECDSA 서명 방식에서 지정된 곡선과 서버 인증서의 공개키의 곡선이 일치하는지의 확인은 생략했습니다. 따라서 이 책의 클라이언트는 서명 자체는 올바르더라도 [RFC 9846 §4.3.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)에서 정한 곡선과 서명 방식의 조합에 어긋나는 서명을 받아들일 가능성이 있습니다.

:::

## CertificateVerify 메시지의 구조

CertificateVerify는 서버 인증서의 공개키에 대응하는 개인키로 작성한 디지털 서명을 보내는 메시지입니다.

> ```rust
> struct {
>     SignatureScheme algorithm;
>     opaque signature<0..2^16-1>;
> } CertificateVerify;
> ```
>
> 출처: [RFC 9846 §4.5.2 Certificate Verify](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.2)

서버가 서명하는 것은 transcript의 해시만이 아닙니다. 그림 1과 같이 `0x20`을 64바이트 나열한 것, 컨텍스트 문자열 `"TLS 1.3, server CertificateVerify"`, 구분자 `0x00`, transcript의 해시를 차례로 연결한 바이트열입니다. 컨텍스트 문자열은 다른 용도로 작성된 서명이 CertificateVerify의 서명으로 재사용되는 것을 막기 위해 붙입니다.

![0x20 64바이트, 33바이트의 컨텍스트 문자열, 1바이트의 0x00, transcript의 해시를 차례로 연결한, 서버가 서명하는 바이트열](./img/13.svg)

*CertificateVerify에서 서버가 서명하는 바이트열*

## CertificateVerify를 파싱하는 함수 구현하기

CertificateVerify 메시지의 본체를 파싱하는 `UnmarshalCertificateVerify`를 `certificate.go`에 작성합니다.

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

`UnmarshalCertificateVerify`는 2바이트의 서명 방식과, 2바이트의 길이 프리픽스가 붙은 서명을 읽어 냅니다.

## CertificateVerify의 서명을 검증하는 함수 구현하기

CertificateVerify의 서명을 검증하는 `Verify` 메서드를 `certificate.go`에 작성합니다. `Verify` 메서드는 서명 대상을 조립하고, 서명 방식을 `crypto/x509`의 서명 알고리즘에 대응시킨 뒤, 서버 인증서의 공개키로 서명을 검증합니다.

### 서명 대상 조립하기

서명 대상은 `0x20`을 64바이트 나열한 뒤에 컨텍스트 문자열 `"TLS 1.3, server CertificateVerify"`, 구분자 `0x00`, transcript의 해시를 이어 붙인 바이트열입니다([RFC 9846 §4.5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.2)).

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

`content`의 용량으로 지정한 `64+34`는 64바이트의 `0x20`, 33바이트의 컨텍스트 문자열, 1바이트의 `0x00`을 합계한 길이입니다.

### 서명 방식 대응시키기

서명 검증에는 `crypto/x509`의 `Certificate` 타입의 `CheckSignature` 메서드를 사용합니다. `CheckSignature` 메서드는 서명 알고리즘을 `x509.SignatureAlgorithm` 타입으로 받습니다. TLS의 서명 방식을 나타내는 `SignatureScheme`과 `x509.SignatureAlgorithm`은 별개의 타입이므로, `Verify` 메서드에서 대응하는 값으로 변환합니다.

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

대응하는 서명 방식은 ClientHello의 `signature_algorithms` 확장에서 신고한 6개 중 `rsa_pkcs1_sha256`을 제외한 5개입니다. [RFC 9846 §4.3.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)은 `rsa_pkcs1_sha256`을 인증서 안의 서명에만 사용하는 방식으로 정하고 있어, 서버는 CertificateVerify의 서명에 사용할 수 없습니다. 이 책의 클라이언트는 인증서 안의 서명을 위해 `rsa_pkcs1_sha256`을 신고하고 있습니다. 5개 이외의 서명 방식이 도착했을 때는 오류를 반환합니다.

### 공개키로 서명 검증하기

마지막으로 서버 인증서의 공개키로 서명을 검증합니다.

::: code-group

```go [certificate.go]
func (cv *CertificateVerify) Verify(cert *x509.Certificate, transcriptHash []byte) error {
	// ...
	return cert.CheckSignature(algorithm, content, cv.Signature)
}
```

:::

`CheckSignature`에는 해시를 계산하기 전의 서명 대상인 `content`를 넘깁니다. `CheckSignature`는 지정된 서명 알고리즘에 따라 해시를 계산하고, 인증서의 공개키를 사용해 서명을 검증합니다. RSA-PSS의 경우에는 TLS 1.3에서 요구하는 대로 솔트의 길이가 해시값의 길이와 같은지도 검증합니다.

`CheckSignature`가 확인하는 것은 인증서의 공개키로 서명을 검증할 수 있는지 여부입니다. 인증서 자체를 신뢰할 수 있는지는 별도로 `VerifyCertificate`에서 인증서 체인을 검증하여 확인합니다.

## 서명 검증을 상태 기계에 통합하기

CertificateVerify도 메시지 읽기와 서명 검증을 별개의 처리로 합니다. `ReadCertificateVerify`로 메시지를 읽고, `VerifyCertificateVerify`로 서명을 검증합니다.

### 구조체에 필드 추가하기

`ClientHandshakeState`에 CertificateVerify를 보관하는 `PeerCertificateVerify`와, 서명 검증에 사용하는 transcript의 해시를 보관하는 `certificateVerifyTranscriptHash`를 추가합니다. `cmd/main.go`에서 서명 방식 등을 표시할 수 있도록 `PeerCertificateVerify`는 공개 필드로 합니다. 아울러 `NewClientHandshakeState`가 인수 `roots`로 신뢰하는 루트 인증서의 집합을 받을 수 있도록 합니다.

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

### CertificateVerify와 서명 대상의 해시를 저장하는 처리 구현하기

`ReadCertificateVerify`는 지금까지 하던 메시지 본체의 표시를 그만두고, CertificateVerify를 파싱하여 `PeerCertificateVerify` 필드에 저장합니다.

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

CertificateVerify의 서명에 사용하는 transcript의 해시에는 Certificate까지의 핸드셰이크 메시지를 포함합니다. CertificateVerify 자신을 transcript에 추가하면 해시가 바뀌므로, `ReadCertificateVerify`에서는 추가하기 전의 해시를 `certificateVerifyTranscriptHash` 필드에 저장합니다.

### 서명을 검증하는 메서드 구현하기

`VerifyCertificateVerify`는 `PeerCertificateVerify`에 저장한 서명을 서버 인증서의 공개키로 검증합니다. 검증에는 `ReadCertificateVerify`에서 저장한 transcript의 해시를 사용합니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) VerifyCertificateVerify() error {
	return hs.PeerCertificateVerify.Verify(hs.PeerCertificates[0], hs.certificateVerifyTranscriptHash)
}
```

:::

## 실행하기

`cmd/main.go`에서 인증서 체인과 CertificateVerify를 검증하고, 받은 인증서, 검증에 성공한 인증서 체인, 서명 검증 결과를 표시합니다. `NewClientHandshakeState`에는 `roots`로 `nil`을 넘겨 OS의 트러스트 스토어를 이용합니다.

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

```sh [터미널]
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

출력은 3개의 부분으로 나뉩니다.

`received certificates`는 서버가 Certificate 메시지로 보내온 인증서입니다. 맨 앞이 서버 인증서이며, `Subject`가 example.com, SAN에는 example.com과 \*.example.com이 들어 있습니다. 2번째 이후는 발급자를 거슬러 올라가는 순서로 나열된 인증서이며, 각 인증서의 `Issuer`가 다음 인증서의 `Subject`와 일치합니다.

`verified chain`은 `crypto/x509`에 의한 검증에 성공한 인증서 체인입니다. 이 예에서는 서버 인증서에서 시작하여 트러스트 스토어에 있는 루트 인증서로 끝납니다. 서버가 보내온 4번째 인증서는 `SSL.com TLS ECC Root CA 2022`가 `AAA Certificate Services`로부터 발급받은 인증서이지만, 검증에는 사용되지 않았습니다. 대신 트러스트 스토어에 있는 `SSL.com TLS ECC Root CA 2022`의 자체 서명 인증서가 사용되었습니다. 신뢰할 수 있는 기점에 도달한 시점에서 더 이상 체인을 따라갈 필요가 없기 때문입니다.

마지막 줄은 CertificateVerify의 검증 결과입니다. 서버는 `ecdsa_secp256r1_sha256`으로 서명했으며, 서버 인증서의 공개키로 검증에 성공했습니다. 이로써 통신 상대가 인증서의 공개키에 대응하는 개인키를 가지고 있음을 확인했습니다. ECDSA 서명은 길이가 일정하지 않으므로, 표시되는 바이트 수는 실행할 때마다 바뀔 수 있습니다.

`serverName`을 다른 도메인으로 바꾸면, 서버로부터 인증서를 받을 수 있었던 경우에는 `VerifyCertificate`의 호스트 이름 검증에서 실패할 수 있습니다. 다만 `serverName`은 SNI에도 사용하므로, 서버에 따라서는 인증서를 받기 전에 연결이 종료되는 경우도 있습니다.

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
