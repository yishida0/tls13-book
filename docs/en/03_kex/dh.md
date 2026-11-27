# The Key Distribution Problem and Key Exchange

## Roles of the key_share and supported_groups Extensions

`supported_groups` and `key_share`, which we left for later on the previous page, are both extensions for key exchange.

This page explains key exchange. If you already know it, feel free to skip ahead to [Implementation](#implementation).

## The Key Distribution Problem

First, TLS uses symmetric encryption to encrypt communication.

![Messages and the underlying technologies](./img/1.svg)

To encrypt with symmetric encryption, both sides need to hold the same key. But how do you share that key with the other side? There are two problems here.

- TLS communication often starts with the two sides meeting for the first time, so it is hard to share a key in advance
- The communication channel is not secure, so simply sending the key as is will not work

We want to encrypt because the path for sending the key is not secure, yet to encrypt we have to send the key. This chicken-and-egg problem is called the key distribution problem.

![An eavesdropper snooping on a key sent in plaintext](./img/5.svg)

## Key Exchange

The mechanism that solves the key distribution problem is key exchange. Key exchange is a mechanism that lets both sides hold a secret value known only to them, even when the only available channel may be eavesdropped on.

::: info Shared secret and symmetric key
In this book, we call the secret value shared through key exchange the shared secret, and the key used to encrypt communication the symmetric key. The shared secret is the material for the symmetric key and corresponds to the shared secret in [RFC 9846 §7.4](https://datatracker.ietf.org/doc/html/rfc9846#section-7.4).
:::

This section explains two methods of key exchange. The first is to encrypt the shared secret and send it. Up to TLS 1.2, RSA key exchange, which is this kind of method, was used. The second is for both sides to derive the shared secret by computation without sending it, and TLS 1.3 uses this method.

### Encrypting and Sending the Shared Secret

The typical way to send a shared secret with public-key cryptography is RSA key exchange, which was widely used up to TLS 1.2. As Figure 1 shows, the server first sends its public key to the client. The client creates a value to be the shared secret, encrypts it with the server's public key, and sends it back. The server decrypts the shared secret with the private key that only it holds. A shared secret encrypted with a public key can only be decrypted with the corresponding private key, so an eavesdropper on the network path cannot learn the shared secret.

![Flow of RSA key exchange](./img/4.svg)

*Flow of RSA key exchange*

TLS 1.3 removed RSA key exchange.

> Static RSA and Diffie-Hellman cipher suites have been removed; all public-key based key exchange mechanisms now provide forward secrecy.
>
> Source: [RFC 9846 §1.3 Major Differences from TLS 1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-1.3)

Forward secrecy is the property that even if a long-term private key leaks in the future, an attacker cannot decrypt past communication. RSA key exchange does not have forward secrecy. In RSA key exchange, the shared secret travels over the network in a form that can be decrypted with the server's long-term private key, so an attacker who recorded the communication can decrypt all past communication after obtaining the server's private key later.

Forward secrecy is summarized in [Column: Forward Secrecy](/en/09_column/forward-secrecy).

### Deriving the Shared Secret by Computation

Key exchange in TLS 1.3 is built on Diffie-Hellman key agreement. Here we explain the original Diffie-Hellman key agreement, and we explain the method TLS 1.3 actually uses in [the next section](#elliptic-curve-dh-and-ecdhe).

DH (Diffie-Hellman) key agreement is a method in which the two sides send each other only values that may be made public, and each derives the same shared secret by computation on its own side. The idea of holding the same shared secret as the other side without sending the shared secret itself was presented in 1976 by Whitfield Diffie and Martin Hellman in the paper "New Directions in Cryptography"[^dh1976].

As Figure 2 shows, the client and the server each create a private key and a public key. The client sends the public values used for the computation and its own public key to the server, and the server sends its own public key to the client. Each side computes the same shared secret from the other side's public key it received and its own private key.

![Concept of Diffie-Hellman key agreement](./img/2.svg)

*Illustration of Diffie-Hellman key agreement*

Following the steps as formulas gives Figure 3. B<sup>a</sup> mod p computed by the client and A<sup>b</sup> mod p computed by the server are both equal to g<sup>ab</sup> mod p, so both sides obtain the same shared secret K.

![Steps of DH key agreement](./img/3.svg)

*Computation steps of Diffie-Hellman key agreement*

In DH key agreement, the shared secret itself never travels over the network, so an eavesdropper who sees all of the communication still does not learn the shared secret. Also, since both sides contribute values to derive the shared secret, it does not take the form of one side deciding a value and handing it to the other, as in RSA key exchange.

::: warning DH key agreement alone cannot confirm who you are talking to
DH key agreement alone cannot confirm that the received public key really belongs to the other party. TLS confirms whether the other party is genuine separately, with certificates and signatures.
:::

## Elliptic Curve DH and ECDHE

Elliptic curve DH (ECDH) applies the same idea as DH on the mathematics of elliptic curves. It achieves high strength with short keys, so modern TLS uses it.

ECDHE is ECDH in which the key pair is regenerated for every connection and then thrown away. The final E stands for ephemeral. When the key pair is discarded for every connection, the private key needed for decryption does not remain after the connection ends, so [forward secrecy](/en/09_column/forward-secrecy) is obtained. Obtaining forward secrecy is the reason TLS 1.3 kept only (EC)DHE, which uses ephemeral keys, as its public-key based key exchange.

In TLS 1.3, key exchange with ECDHE is the standard. The usable key exchange methods are called Named Groups and are defined as `NamedGroup` in [RFC 9846 §4.3.7](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7). They fall into two kinds: ECDHE, which uses elliptic curves, and DH over finite fields.

Some were added after the RFC was published, and the latest list is in the [IANA registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8). Hybrid methods such as X25519MLKEM768, which combine ECDHE with a post-quantum KEM, are listed there.

| Named Group | Kind | Notes |
|---|---|---|
| X25519 | Elliptic curve | The most common today |
| secp256r1 (P-256) | Elliptic curve | NIST standard curve |
| X448 | Elliptic curve | Stronger than X25519 but rarely used |
| ffdhe2048 to 8192 | Finite field DH | DH methods that are not ECDHE |
| X25519MLKEM768 and others | Hybrid | ECDHE + post-quantum KEM |

*Main Named Groups usable in TLS 1.3*

This book chooses X25519 from Table 1. X25519 is an elliptic curve supported by many TLS implementations, and it is marked `Y` in the Recommended column that [RFC 8447](https://datatracker.ietf.org/doc/html/rfc8447) added to the registry. X25519MLKEM768 in Table 1 is also a method that combines X25519 with ML-KEM.

## Implementation

To put the information needed for key exchange into ClientHello, we implement two extensions on this page: `supported_groups` and `key_share`. The client declares the methods it supports in the first extension and puts the public key for the chosen method in the second.

To compute the shared secret, the client needs to send ClientHello and then extract the server's public key from the returned ServerHello, so we do the derivation on a later page.

### The supported_groups Extension

`supported_groups` is an extension that declares to the server the key exchange methods the client supports. Of those in Table 1, this book supports only X25519, so we put just that one in.

First, add the `NamedGroup` constant to `common.go`.

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7
type NamedGroup uint16

const X25519 NamedGroup = 0x001d
```

:::

The RFC defines the contents of the extension as follows.

> ```rust
> struct {
>     NamedGroup named_group_list<2..2^16-1>;
> } NamedGroupList;
> ```
>
> Source: [RFC 9846 §4.3.7 Supported Groups](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)

We just list the `NamedGroup` values and wrap them with a 2-byte length.

::: code-group

```go [extensions.go]
func SupportedGroupsExtension() Extension {
	groups := appendUint16(nil, uint16(X25519))
	return Extension{Type: extSupportedGroups, Payload: withUint16Length(groups)}
}
```

:::

What we list here is only the list of "usable methods." Which of them we actually send a public key for is specified in the next extension, `key_share`.

### The key_share Extension

> ```rust
> struct {
>     NamedGroup group;
>     opaque key_exchange<1..2^16-1>;
> } KeyShareEntry;
> ```
>
> ```rust
> struct {
>     KeyShareEntry client_shares<0..2^16-1>;
> } KeyShareClientHello;
> ```
>
> Source: [RFC 9846 §4.3.8 Key Share](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.8)

`key_exchange` holds the 32-byte X25519 public key. The key pair is generated on the `main` side, which assembles ClientHello, so this function receives the public key as the argument `publicKey`. `KeyShareEntry` is "2-byte group + public key," and `KeyShareClientHello` is a sequence of those entries. That is why the length prefix is doubled: the inner `withUint16Length(publicKey)` is the length of the public key, and the outer one is the length of `client_shares`.

::: code-group

```go [extensions.go]
func KeyShareExtension(publicKey []byte) Extension {
	entry := appendUint16(nil, uint16(X25519))
	entry = append(entry, withUint16Length(publicKey)...)
	return Extension{Type: extKeyShare, Payload: withUint16Length(entry)}
}
```

:::

## Code Written on This Page

::: code-group

```[tree]
.
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
├── client_hello.go
└── extensions.go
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

const maxPayloadLen = 1<<14 + 256
```

```go [extensions.go]
package tls13

type Extension struct {
	Type    extensionType
	Payload []byte
}

func (e Extension) Marshal() []byte {
	buf := appendUint16(nil, uint16(e.Type))
	return append(buf, withUint16Length(e.Payload)...)
}

func SupportedVersionsExtension() Extension {
	versions := appendUint16(nil, uint16(TLS_VERSION_1_3))
	return Extension{Type: extSupportedVersions, Payload: withUint8Length(versions)}
}

func ServerNameExtension(name string) Extension {
	entry := append([]byte{0}, withUint16Length([]byte(name))...)
	return Extension{Type: extServerName, Payload: withUint16Length(entry)}
}

func SignatureAlgorithmsExtension() Extension {
	var algorithms []byte
	for _, a := range []SignatureScheme{
		ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384,
		RSA_PSS_RSAE_SHA256, RSA_PSS_RSAE_SHA384, RSA_PSS_RSAE_SHA512,
		RSA_PKCS1_SHA256,
	} {
		algorithms = appendUint16(algorithms, uint16(a))
	}
	return Extension{Type: extSignatureAlgorithms, Payload: withUint16Length(algorithms)}
}

func SupportedGroupsExtension() Extension {
	groups := appendUint16(nil, uint16(X25519))
	return Extension{Type: extSupportedGroups, Payload: withUint16Length(groups)}
}

func KeyShareExtension(publicKey []byte) Extension {
	entry := appendUint16(nil, uint16(X25519))
	entry = append(entry, withUint16Length(publicKey)...)
	return Extension{Type: extKeyShare, Payload: withUint16Length(entry)}
}
```

:::

[^dh1976]: W. Diffie and M. E. Hellman, "New Directions in Cryptography", IEEE Transactions on Information Theory, vol. 22, no. 6, 1976. [PDF](https://ee.stanford.edu/~hellman/publications/24.pdf)
