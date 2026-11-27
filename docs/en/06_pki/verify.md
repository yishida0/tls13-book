# Implementing Certificate Chain Verification

On this page, we read the Certificate message the server sends and implement verification of the certificate chain.

::: danger What this book verifies and what it does not

The client in this book leaves certificate chain verification to Go's `crypto/x509`. The `Verify` method performs certification path validation based on [RFC 5280 §6](https://datatracker.ietf.org/doc/html/rfc5280#section-6), host name matching, and more.

However, it does not perform the following two checks, so the client in this book may accept revoked certificates or certificates that do not meet the requirements of TLS 1.3.

- Checking whether the certificate has been revoked ([RFC 5280 §6.3](https://datatracker.ietf.org/doc/html/rfc5280#section-6.3))
- Checking that `digitalSignature` is set when the server certificate has a `keyUsage` extension ([RFC 9846 §4.5.1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1.2))

The goal of this book is to understand the basic flow of certificate verification. For that reason, we do not implement the revocation check or the `keyUsage` extension check, and leave them as advanced exercises for further study.

:::

## Structure of the Certificate Message

RFC 9846 defines the structure of the Certificate message, which carries the certificate chain, as follows.
> ```rust
> struct {
>     opaque certificate_request_context<0..2^8-1>;
>     CertificateEntry certificate_list<0..2^24-1>;
> } Certificate;
> ```
>
> Source: [RFC 9846 §4.5.1 Certificate](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1)

`certificate_list` contains DER-encoded certificates, starting with the server certificate. Each entry contains the certificate itself and extensions, but this book skips the extensions. Also, in the Certificate message the server sends, `certificate_request_context` is empty.

## Implement a Function to Parse Certificate

Create `certificate.go` and implement `unmarshalCertificate`, which parses the body of the Certificate message. For parsing, we use the helper functions we prepared in `bytes.go`.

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

`unmarshalCertificate` skips `certificate_request_context` and each entry's extensions, and takes the certificate bytes out of `certificate_list` one by one. Parsing the DER-encoded certificates is left to `x509.ParseCertificate`, so here we only extract the bytes according to the length prefixes.

## Add Certificate Chain Verification to the State Machine

We split the processing of the Certificate message into reading what was received and verifying the certificate chain. `ReadCertificate` reads the certificates, and `VerifyCertificate` verifies them.

### Add Fields to the Struct

Add to `ClientHandshakeState` the field `roots`, which specifies the trusted root certificates, and two fields that hold the received certificates and the verification result. When `roots` is `nil`, the OS's trusted root certificates are used. `PeerCertificates` and `VerifiedChains` are exported so that `cmd/main.go` can print their contents.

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

### Implement Adding EncryptedExtensions to the Transcript

This book does not use the contents of EncryptedExtensions, so remove the printing from `ReadEncryptedExtensions` and have it add the received message to the transcript.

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

### Implement Extracting Certificates from Certificate

`ReadCertificate` parses the Certificate message and extracts the list of certificates. It converts each certificate's DER-encoded bytes into an `x509.Certificate` with `x509.ParseCertificate` and stores them in the `PeerCertificates` field.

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

### Implement a Method to Verify the Certificate Chain

`VerifyCertificate` verifies the certificate chain using the certificates stored in `PeerCertificates`.

We use `crypto/x509` for verification. In `x509.VerifyOptions`, set `DNSName` to the host name being connected to and `Roots` to the set of trusted root certificates. If `Roots` is `nil`, the OS's trusted root certificates are used. The second and subsequent certificates the server sent are added to `Intermediates`.

Then we call the `Verify` method of the first certificate, the server certificate. `crypto/x509` verifies the signatures, validity period, host name, certificate usage, and more.

The `Verify` method returns one or more certificate chains that passed verification. Each chain starts with the server certificate and ends with a trusted certificate. `VerifyCertificate` stores the returned chains in the `VerifiedChains` field.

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

::: info Servers that do not send intermediate certificates

If the server does not send an intermediate certificate needed for verification and the client does not have it either, the certificate chain cannot be built and verification fails. However, browsers and OSes have mechanisms to fetch missing intermediate certificates or fill them in with certificates stored locally. For this reason, verification may succeed even with the client in this book, depending on the OS. The author explains these differences in behavior in the articles "Intermediate Certificate Handling Differs Across Applications"[^ishida2024-intermediate] and "cURL on macOS Verifies Certificates Differently from cURL"[^ishida2024-macos-curl] (both in Japanese).

:::

## Code Written on This Page

We created `certificate.go` and rewrote `handshake_client.go`.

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

[^ishida2024-intermediate]: Y. Ishida, "中間証明書に対する対応が各アプリケーションで異なる話" (Intermediate Certificate Handling Differs Across Applications), Sakura Knowledge, 2024. [Web](https://knowledge.sakura.ad.jp/38997/)

[^ishida2024-macos-curl]: Y. Ishida, "macOS版cURLはcURLと証明書検証の仕様が異なる" (cURL on macOS Verifies Certificates Differently from cURL), Sakura Knowledge, 2024. [Web](https://knowledge.sakura.ad.jp/38985/)
