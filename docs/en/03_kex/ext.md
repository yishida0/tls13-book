# Implementing Extensions

## What Is an Extension

An extension is a mechanism for adding features to handshake messages later. It lets you add new features while leaving the fields of the messages defined in the RFC unchanged. In other words, TLS can be extended without revising the RFC. In TLS 1.3, both version negotiation and the delivery of key exchange material are done through extensions, so extensions are the core of the negotiation rather than optional features.

The set of extensions is not fixed by RFC 8446 either. Since RFC 8446 (August 2018) was published, extensions have kept being added, as Table 1 shows.

| Extension | Number | Added by | What it does |
|---|---|---|---|
| `compress_certificate` | 27 | [RFC 8879](https://datatracker.ietf.org/doc/html/rfc8879) (December 2020) | Compresses the certificate chain before sending it, reducing the size of the handshake in bytes |
| `quic_transport_parameters` | 57 | [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001) (May 2021) | Carries QUIC transport parameters in the TLS handshake to protect them from tampering |
| `delegated_credential` | 34 | [RFC 9345](https://datatracker.ietf.org/doc/html/rfc9345) (July 2023) | Delegates short-lived credentials to subordinate servers without handing over the certificate's private key |
| `encrypted_client_hello` | `0xfe0d` (65037 in decimal) | [RFC 9849](https://datatracker.ietf.org/doc/html/rfc9849) (March 2026) | Encrypts the whole ClientHello so that `server_name` is not visible on the network path |

*Examples of extensions added after RFC 8446*

## Data Structure of an Extension

The RFC defines the container for an extension as follows.

> A number of TLS messages contain tag-length-value encoded extensions structures.
>
> ```c
> struct {
>     ExtensionType extension_type;
>     opaque extension_data<0..2^16-1>;
> } Extension;
> ```
>
> Source: [RFC 9846 §4.3 Extensions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)

It is a structure that only holds a type and contents. `extension_data<0..2^16-1>` represents variable-length data prefixed with a 2-byte Length, so as a byte string it becomes "2-byte type + 2-byte Length + contents." `Marshal` assembles it exactly that way.

The structure of the contents of `extension_data` is defined per extension. Of the five extensions this book uses, `server_name` is defined by [RFC 6066 §3](https://datatracker.ietf.org/doc/html/rfc6066#section-3), and the other four are defined by the subsections of [RFC 9846 §4.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3). Figure 1 lays out the 20 bytes that go into ClientHello, using the `server_name` extension implemented on this page as an example. The first 4 bytes have the same shape for every extension, and the structure of the `server_name` extension goes inside `extension_data`. `extension_data` also contains length fields, so the wrapping with lengths is nested.

![The 20 bytes of the server_name extension and its three nested lengths](./img/6.svg)

*Byte string of the `server_name` extension*

## Implementation

### Add Constants

Add the extension types and the signature scheme numbers used by `signature_algorithms` to `common.go`.

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3
type extensionType uint16

const (
	extServerName          extensionType = 0
	extSupportedGroups     extensionType = 10
	extSignatureAlgorithms extensionType = 13
	extSupportedVersions   extensionType = 43
	extKeyShare            extensionType = 51
)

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
```

:::

### Implement the Struct

::: code-group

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
```

:::

This resolves the compile error from the previous page.

What remains are the functions that build the contents of `extension_data`. We write them while checking the role and definition of each extension one by one.

### supported_versions

`supported_versions` is an extension that tells the server which TLS versions the client supports. The supported versions are listed in order of preference.

Up to TLS 1.2, the client told the server the highest version it supported in the field corresponding to `legacy_version`. However, some servers dropped the connection when offered a new version they did not know, which hindered migration to new versions. So TLS 1.3 fixed `legacy_version` to `0x0303`, which means TLS 1.2, and moved version negotiation to the `supported_versions` extension. Servers that do not support TLS 1.3 ignore unknown extensions, so they can continue communicating with TLS 1.2 or earlier. A ClientHello without the `supported_versions` extension cannot negotiate TLS 1.3.

> ```c
> struct {
>     select (Handshake.msg_type) {
>         case client_hello:
>              ProtocolVersion versions<2..254>;
>
>         case server_hello: /* and HelloRetryRequest */
>              ProtocolVersion selected_version;
>     };
> } SupportedVersions;
> ```
>
> Source: [RFC 9846 §4.3.1 Supported Versions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.1)

In ClientHello, the contents are `versions<2..254>`. The ceiling is 254, so the length fits in 1 byte, and only here do we use `withUint8Length`. ServerHello returns a single `selected_version` without a length, but we read it on the ServerHello page.

::: code-group

```go [extensions.go]
func SupportedVersionsExtension() Extension {
	versions := appendUint16(nil, uint16(TLS_VERSION_1_3))
	return Extension{Type: extSupportedVersions, Payload: withUint8Length(versions)}
}
```

:::

### server_name

`server_name` is an extension that tells the server the host name of the destination. It is also called SNI (Server Name Indication).

When multiple websites are served from one IP address, the server needs to determine which site the connection is for.

HTTP has a `Host` header that conveys the destination host name, but the HTTP request is sent only after the TLS connection is established. Therefore, the `Host` header cannot be used during the TLS handshake.

So the client uses the `server_name` extension to tell the server the destination host name during the TLS handshake.

> ```c
> struct {
>     NameType name_type;
>     select (name_type) {
>         case host_name: HostName;
>     } name;
> } ServerName;
>
> enum {
>     host_name(0), (255)
> } NameType;
>
> opaque HostName<1..2^16-1>;
>
> struct {
>     ServerName server_name_list<1..2^16-1>
> } ServerNameList;
> ```
>
> Source: [RFC 6066 §3 Server Name Indication](https://datatracker.ietf.org/doc/html/rfc6066#section-3)

`ServerName` is "1-byte name type + host name." The only defined type is `host_name(0)`, so we write 0 directly. The assembled `ServerName` is wrapped with a 2-byte Length as `ServerNameList`.

::: code-group

```go [extensions.go]
func ServerNameExtension(name string) Extension {
	entry := append([]byte{0}, withUint16Length([]byte(name))...)
	return Extension{Type: extServerName, Payload: withUint16Length(entry)}
}
```

:::

### signature_algorithms

`signature_algorithms` is an extension that tells the server which digital signature schemes the client can verify.

Signatures and certificate verification are explained in Chapter 6. For now, think of it as a list of the signature schemes the client can use to verify digital signatures.

The structure is the same as `supported_groups`: it lists multiple supported signature schemes. Based on this information, the server selects the signature scheme to use in the handshake.

> ```c
> struct {
>     SignatureScheme supported_signature_algorithms<2..2^16-2>;
> } SignatureSchemeList;
> ```
>
> Source: [RFC 9846 §4.3.3 Signature Algorithms](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)

::: code-group

```go [extensions.go]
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
```

:::

The remaining two, `supported_groups` and `key_share`, are the declaration of the key exchange method and the public key itself. They go together with the questions of which curve to choose and what the public key is, so we implement them together on the next page.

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
```

:::
