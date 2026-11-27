# Implementing CertificateVerify Verification

On this page, we read the CertificateVerify message the server sends and implement verification of its signature. Verifying the signature confirms that the peer holds the private key that matches the public key in the server certificate.

::: danger What this book verifies and what it does not

On the previous page, "[Implementing Certificate Chain Verification](/en/06_pki/verify)," we implemented verification of the certificate chain and the host name. The CertificateVerify signature verification on this page is performed together with that verification. Verifying the signature alone does not authenticate the server we are connecting to.

This book deals with server authentication and does not support client authentication. The accepted signature schemes are three RSA-PSS schemes and two ECDSA schemes.

However, we skip checking whether the curve specified by the ECDSA signature scheme matches the curve of the public key in the server certificate. As a result, the client in this book may accept a signature that is itself correct but violates the combinations of curves and signature schemes defined in [RFC 9846 §4.3.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3).

:::

## Structure of the CertificateVerify Message

CertificateVerify is a message that carries a digital signature created with the private key that matches the public key in the server certificate.

> ```rust
> struct {
>     SignatureScheme algorithm;
>     opaque signature<0..2^16-1>;
> } CertificateVerify;
> ```
>
> Source: [RFC 9846 §4.5.2 Certificate Verify](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.2)

What the server signs is not just the transcript hash. As Figure 1 shows, it is the concatenation of 64 bytes of `0x20`, the context string `"TLS 1.3, server CertificateVerify"`, a `0x00` separator, and the transcript hash, in that order. The context string is added to prevent a signature created for some other purpose from being reused as a CertificateVerify signature.

![The bytes the server signs: 64 bytes of 0x20, a 33-byte context string, one 0x00 byte, and the transcript hash, concatenated in that order](./img/13.svg)

*The bytes the server signs in CertificateVerify*

## Implement a Function to Parse CertificateVerify

Write `UnmarshalCertificateVerify`, which parses the body of the CertificateVerify message, in `certificate.go`.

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

`UnmarshalCertificateVerify` reads a 2-byte signature scheme and a signature with a 2-byte length prefix.

## Implement a Function to Verify the CertificateVerify Signature

Write the `Verify` method, which verifies the CertificateVerify signature, in `certificate.go`. The `Verify` method builds the signed content, maps the signature scheme to a `crypto/x509` signature algorithm, and verifies the signature with the public key in the server certificate.

### Build the Signed Content

The signed content is 64 bytes of `0x20`, followed by the context string `"TLS 1.3, server CertificateVerify"`, a `0x00` separator, and the transcript hash ([RFC 9846 §4.5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.2)).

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

The `64+34` given as the capacity of `content` is the total length of the 64 bytes of `0x20`, the 33-byte context string, and the 1-byte `0x00`.

### Map the Signature Scheme

To verify the signature, we use the `CheckSignature` method of the `Certificate` type in `crypto/x509`. The `CheckSignature` method takes the signature algorithm as an `x509.SignatureAlgorithm`. `SignatureScheme`, which represents a TLS signature scheme, and `x509.SignatureAlgorithm` are different types, so the `Verify` method converts the value to the corresponding one.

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

The supported signature schemes are five of the six advertised in the `signature_algorithms` extension of ClientHello, excluding `rsa_pkcs1_sha256`. [RFC 9846 §4.3.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3) defines `rsa_pkcs1_sha256` as a scheme used only for signatures in certificates, so the server cannot use it for the CertificateVerify signature. The client in this book advertises `rsa_pkcs1_sha256` for the signatures in certificates. If a signature scheme other than those five arrives, it returns an error.

### Verify the Signature with the Public Key

Finally, verify the signature with the public key in the server certificate.

::: code-group

```go [certificate.go]
func (cv *CertificateVerify) Verify(cert *x509.Certificate, transcriptHash []byte) error {
	// ...
	return cert.CheckSignature(algorithm, content, cv.Signature)
}
```

:::

We pass `content`, the signed content before hashing, to `CheckSignature`. `CheckSignature` computes the hash according to the specified signature algorithm and verifies the signature using the certificate's public key. For RSA-PSS, it also checks that the salt length equals the hash length, as TLS 1.3 requires.

What `CheckSignature` confirms is whether the signature can be verified with the certificate's public key. Whether the certificate itself can be trusted is confirmed separately, by verifying the certificate chain in `VerifyCertificate`.

## Add Signature Verification to the State Machine

For CertificateVerify, too, we separate reading the message from verifying the signature. `ReadCertificateVerify` reads the message, and `VerifyCertificateVerify` verifies the signature.

### Add Fields to the Struct

Add to `ClientHandshakeState` the field `PeerCertificateVerify`, which holds the CertificateVerify, and `certificateVerifyTranscriptHash`, which holds the transcript hash used to verify the signature. `PeerCertificateVerify` is exported so that `cmd/main.go` can print the signature scheme and other details. Also make `NewClientHandshakeState` accept the set of trusted root certificates through the argument `roots`.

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

### Implement Storing CertificateVerify and the Hash of the Signed Content

`ReadCertificateVerify` stops printing the message body as it did before, parses CertificateVerify, and stores it in the `PeerCertificateVerify` field.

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

The transcript hash used for the CertificateVerify signature covers the handshake messages up to Certificate. Adding CertificateVerify itself to the transcript changes the hash, so `ReadCertificateVerify` stores the hash from before adding it in the `certificateVerifyTranscriptHash` field.

### Implement a Method to Verify the Signature

`VerifyCertificateVerify` verifies the signature stored in `PeerCertificateVerify` with the public key in the server certificate. It uses the transcript hash saved by `ReadCertificateVerify`.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) VerifyCertificateVerify() error {
	return hs.PeerCertificateVerify.Verify(hs.PeerCertificates[0], hs.certificateVerifyTranscriptHash)
}
```

:::

## Running It

In `cmd/main.go`, verify the certificate chain and CertificateVerify, then print the received certificates, the certificate chain that passed verification, and the signature verification result. Pass `nil` as `roots` to `NewClientHandshakeState` to use the OS trust store.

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

```sh [Terminal]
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

The output has three parts.

`received certificates` lists the certificates the server sent in the Certificate message. The first is the server certificate, whose `Subject` is example.com, and its SAN contains example.com and \*.example.com. The second and later certificates are in the order of tracing back through issuers, and each certificate's `Issuer` matches the next certificate's `Subject`.

`verified chain` is the certificate chain that passed verification by `crypto/x509`. In this example, it starts with the server certificate and ends with a root certificate in the trust store. The fourth certificate the server sent is a certificate for `SSL.com TLS ECC Root CA 2022` issued by `AAA Certificate Services`, but it is not used for verification. Instead, the self-signed `SSL.com TLS ECC Root CA 2022` certificate in the trust store is used. This is because there is no need to follow the chain any further once a trusted starting point is reached.

The last line is the result of CertificateVerify verification. The server signed with `ecdsa_secp256r1_sha256`, and verification with the public key in the server certificate succeeded. This confirms that the peer holds the private key that matches the public key in the certificate. ECDSA signatures do not have a fixed length, so the number of bytes shown may change from run to run.

If you change `serverName` to a different domain and the client receives a certificate from the server, verification may fail at the host name check in `VerifyCertificate`. However, `serverName` is also used for SNI, so depending on the server, the connection may be closed before the certificate is received.

## Code Written on This Page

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
