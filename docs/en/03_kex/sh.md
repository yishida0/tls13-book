# ServerHello and the Shared Secret

On this page, we parse the ServerHello received from the server and check the selected cipher suite and key exchange method. Then we compute the shared secret using the server's public key and the client's private key.

## Data Structure of ServerHello

The RFC defines ServerHello as follows.

> ```rust
> struct {
>     ProtocolVersion legacy_version = 0x0303;    /* TLS v1.2 */
>     Random random;
>     opaque legacy_session_id_echo<0..32>;
>     CipherSuite cipher_suite;
>     uint8 legacy_compression_method = 0;
>     Extension extensions<6..2^16-1>;
> } ServerHello;
> ```
>
> Source: [RFC 9846 §4.2.3 Server Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.3)

![The 86 bytes of the received ServerHello and the contents of its extensions](./img/7.svg)

The order of the fields is almost the same as in ClientHello, but there are a few differences. In ClientHello, `cipher_suites` listed multiple candidates, but ServerHello's `cipher_suite` contains only the one cipher suite the server chose. Also, `legacy_compression_methods` becomes `legacy_compression_method`, a fixed 1-byte value without a length field.

The extensions differ as well. `supported_versions` contains the one selected TLS version, and `key_share` contains the server's one public key.

## Implementation

### Add Helpers for Reading

Add helpers for the reading side to `bytes.go`.
They read a value from a byte string and return the remaining bytes after the read.

::: code-group

```go [bytes.go]
func readUint8(b []byte) (value uint8, rest []byte, ok bool) {
	if len(b) < 1 {
		return 0, nil, false
	}
	return b[0], b[1:], true
}

func readUint16(b []byte) (value uint16, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, false
	}
	return uint16(b[0])<<8 | uint16(b[1]), b[2:], true
}

func readBytes(b []byte, n int) (value []byte, rest []byte, ok bool) {
	if len(b) < n {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

func readUint8Prefixed(b []byte) (value []byte, rest []byte, ok bool) {
	n, rest, ok := readUint8(b)
	if !ok {
		return nil, nil, false
	}
	return readBytes(rest, int(n))
}

func readUint16Prefixed(b []byte) (value []byte, rest []byte, ok bool) {
	n, rest, ok := readUint16(b)
	if !ok {
		return nil, nil, false
	}
	return readBytes(rest, int(n))
}

func readUint24Prefixed(b []byte) (value []byte, rest []byte, ok bool) {
	if len(b) < 3 {
		return nil, nil, false
	}
	n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	return readBytes(b[3:], n)
}
```

:::

### Implement the Struct and the Parser

First, add `UnmarshalExtensions`, which reads extensions, to `extensions.go`. An extension has the format "2-byte type + 2-byte length + contents," so we write a function that reads this repeatedly and turns the result into a slice of `Extension`.

::: code-group

```go [extensions.go]
func UnmarshalExtensions(data []byte) ([]Extension, bool) {
	var exts []Extension
	rest := data
	for len(rest) > 0 {
		extType, r, ok := readUint16(rest)
		if !ok {
			return nil, false
		}
		payload, r, ok := readUint16Prefixed(r)
		if !ok {
			return nil, false
		}
		exts = append(exts, Extension{
			Type:    extensionType(extType),
			Payload: append([]byte{}, payload...),
		})
		rest = r
	}
	return exts, true
}
```

:::

`Payload` stores a byte string copied with `append([]byte{}, payload...)`. This keeps the contents of the extracted extension from changing even if the original byte string is overwritten later.

Next, create `server_hello.go`. The `ServerHello` struct follows the fields defined in the RFC. The parser reads values from the beginning in order and passes the remaining bytes returned by each helper on to the next read.

::: code-group

```go [server_hello.go]
package tls13

import "errors"

type ServerHello struct {
	ProtocolVersion   TLSVersion
	Random            [32]byte
	LegacySessionID   []byte
	CipherSuite       CipherSuite
	CompressionMethod uint8
	Extensions        []Extension
}

func UnmarshalServerHello(body []byte) (*ServerHello, error) {
	malformed := errors.New("tls13: malformed ServerHello")

	version, rest, ok := readUint16(body)
	if !ok {
		return nil, malformed
	}
	random, rest, ok := readBytes(rest, 32)
	if !ok {
		return nil, malformed
	}
	sessionID, rest, ok := readUint8Prefixed(rest)
	if !ok {
		return nil, malformed
	}
	suite, rest, ok := readUint16(rest)
	if !ok {
		return nil, malformed
	}
	compressionMethod, rest, ok := readUint8(rest)
	if !ok {
		return nil, malformed
	}
	extensions, rest, ok := readUint16Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}

	exts, ok := UnmarshalExtensions(extensions)
	if !ok {
		return nil, errors.New("tls13: malformed ServerHello extensions")
	}

	sh := &ServerHello{
		ProtocolVersion:   TLSVersion(version),
		LegacySessionID:   append([]byte{}, sessionID...),
		CipherSuite:       CipherSuite(suite),
		CompressionMethod: compressionMethod,
		Extensions:        exts,
	}
	copy(sh.Random[:], random)
	return sh, nil
}
```

:::

`len(rest) != 0` checks that no extra data remains after the extensions' byte string has been cut out. This lets the parser return an error when the declared length does not match the actual boundary of the data.

### Extract Values from Extensions

Extensions are held in the common `Extension` type, so we provide methods that find the needed extension and extract its value. This time we read two: `supported_versions` and `key_share`.

::: code-group

```go [server_hello.go]
func (sh *ServerHello) SelectedVersion() (version TLSVersion, found bool) {
	for _, ext := range sh.Extensions {
		if ext.Type == extSupportedVersions {
			if v, _, ok := readUint16(ext.Payload); ok {
				return TLSVersion(v), true
			}
		}
	}
	return 0, false
}

func (sh *ServerHello) KeyShare() (group NamedGroup, publicKey []byte, found bool) {
	for _, ext := range sh.Extensions {
		if ext.Type == extKeyShare {
			g, rest, ok := readUint16(ext.Payload)
			if !ok {
				continue
			}
			key, _, ok := readUint16Prefixed(rest)
			if !ok {
				continue
			}
			return NamedGroup(g), key, true
		}
	}
	return 0, nil, false
}
```

:::

## Rewriting cmd/main.go

On the previous page, we implemented `cmd/main.go` up to sending ClientHello and dumping the received records. This time we parse that response as ServerHello and compute the shared secret. We keep the processing up to sending ClientHello as it is and rewrite the receiving part.

### Receive and Parse ServerHello

Delete the loop written on the previous page that prints received records with `hex.Dump`, and replace it with code that reads ServerHello. First, read one record with `ReadRecord` and extract the handshake message with `UnmarshalHandshake`. After confirming that the message type is ServerHello, parse the body with `UnmarshalServerHello`.

::: code-group

```go [cmd/main.go]
	defer conn.Close()

	out := rec.Marshal() // [!code --]
	fmt.Printf("--> send %d bytes\n%s\n", len(out), hex.Dump(out)) // [!code --]
	if _, err := conn.Write(out); err != nil { // [!code --]
	if _, err := conn.Write(rec.Marshal()); err != nil { // [!code ++]
		panic(err)
	}

	var raw bytes.Buffer // [!code --]
	r := io.TeeReader(conn, &raw) // [!code --]
	conn.SetReadDeadline(time.Now().Add(2 * time.Second)) // [!code --]
	for i := 1; ; i++ { // [!code --]
		if _, err := tls13.ReadRecord(r); err != nil { // [!code --]
			break // [!code --]
		} // [!code --]
		fmt.Printf("<-- record %d: %d bytes\n%s\n", i, raw.Len(), hex.Dump(raw.Bytes())) // [!code --]
		raw.Reset() // [!code --]
	} // [!code --]
	res, err := tls13.ReadRecord(conn) // [!code ++]
	if err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]
	msg, err := tls13.UnmarshalHandshake(res.Payload) // [!code ++]
	if err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]
	if msg.HandshakeType != tls13.TypeServerHello { // [!code ++]
		panic("tls13: expected ServerHello") // [!code ++]
	} // [!code ++]
	sh, err := tls13.UnmarshalServerHello(msg.Body) // [!code ++]
	if err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]
```

:::

### Validate the Server's Choices

Even if ServerHello parses successfully, we cannot use the values the server chose as they are. We check that the three values, the cipher suite, the TLS version, and the key exchange method, match the conditions the client offered.

If an unexpected value comes back, we abort. Here we use `panic` to keep the implementation simple, but a real TLS implementation sends an appropriate Alert and closes the connection.

::: code-group

```go [cmd/main.go]
	sh, err := tls13.UnmarshalServerHello(msg.Body)
	if err != nil {
		panic(err)
	}

	if sh.CipherSuite != tls13.TLS_AES_128_GCM_SHA256 { // [!code ++]
		panic("tls13: server selected an unsupported cipher suite") // [!code ++]
	} // [!code ++]
	version, ok := sh.SelectedVersion() // [!code ++]
	if !ok || version != tls13.TLS_VERSION_1_3 { // [!code ++]
		panic("tls13: server did not negotiate TLS 1.3") // [!code ++]
	} // [!code ++]
	group, keyExchange, ok := sh.KeyShare() // [!code ++]
	if !ok || group != tls13.X25519 { // [!code ++]
		panic("tls13: server did not send an X25519 key share") // [!code ++]
	} // [!code ++]

	fmt.Printf("cipher suite = %#04x\n", uint16(sh.CipherSuite)) // [!code ++]
	fmt.Printf("version      = %#04x\n", uint16(version)) // [!code ++]
	fmt.Printf("group        = %#04x\n", uint16(group)) // [!code ++]
	fmt.Printf("server key   = %x\n", keyExchange) // [!code ++]
```

:::

When validating `key_share`, we also receive the server's public key `keyExchange` at the same time.

::: danger About HelloRetryRequest

There is a message called HelloRetryRequest that arrives in the same shape as ServerHello but is not ServerHello. When one of the key exchange methods the client listed in `supported_groups` is usable but `key_share` does not contain a public key for that method, the server returns HelloRetryRequest and asks the client to send ClientHello again. The client in this book puts only X25519 in both extensions, so a server that cannot use X25519 returns an Alert instead of HelloRetryRequest and aborts the handshake. The conditions for choosing between HelloRetryRequest and Alert are specified in [RFC 9846 §4.2.1](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.1). The client in this book does not support HelloRetryRequest. The HelloRetryRequest mechanism is specified in [RFC 9846 §4.2.4](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.4).

:::

### Compute the Shared Secret

Finally, convert the received public key into an X25519 public key and combine it with the client's private key. `priv` is the key pair generated when assembling ClientHello, and `ECDH` returns the 32-byte shared secret.

::: code-group

```go [cmd/main.go]
	fmt.Printf("server key   = %x\n", keyExchange)

	serverPub, err := ecdh.X25519().NewPublicKey(keyExchange) // [!code ++]
	if err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]
	shared, err := priv.ECDH(serverPub) // [!code ++]
	if err != nil { // [!code ++]
		panic(err) // [!code ++]
	} // [!code ++]
	fmt.Printf("shared secret = %x\n", shared) // [!code ++]
}
```

:::

## Running It

::: code-group

```sh [Terminal]
$ go run ./cmd
cipher suite = 0x1301
version      = 0x0304
group        = 0x001d
server key   = a2ca19b41569c8f646b52126333e626e23b4039c110678d5590b54461b3b132f
shared secret = b74bae57936d2fb3860d5201aea180ce1f889bb51d221bee7362d6929fe9100b
```

:::

We can see the three values the server chose. `0x1301` represents `TLS_AES_128_GCM_SHA256`, `0x0304` represents TLS 1.3, and `0x001d` represents X25519.

The 32 bytes printed last are the shared secret. This value itself never travels over the network. Only the public keys were exchanged, and it is hard for a third party without either private key to compute the shared secret from the public keys alone.

The server also computes the same shared secret from the client's public key and its own private key. In Chapter 4, we use this shared secret to derive the encryption keys.

## Code Written on This Page

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
├── client_hello.go
├── extensions.go
└── server_hello.go
```

```go [server_hello.go]
package tls13

import "errors"

type ServerHello struct {
	ProtocolVersion   TLSVersion
	Random            [32]byte
	LegacySessionID   []byte
	CipherSuite       CipherSuite
	CompressionMethod uint8
	Extensions        []Extension
}

func UnmarshalServerHello(body []byte) (*ServerHello, error) {
	malformed := errors.New("tls13: malformed ServerHello")

	version, rest, ok := readUint16(body)
	if !ok {
		return nil, malformed
	}
	random, rest, ok := readBytes(rest, 32)
	if !ok {
		return nil, malformed
	}
	sessionID, rest, ok := readUint8Prefixed(rest)
	if !ok {
		return nil, malformed
	}
	suite, rest, ok := readUint16(rest)
	if !ok {
		return nil, malformed
	}
	compressionMethod, rest, ok := readUint8(rest)
	if !ok {
		return nil, malformed
	}
	extensions, rest, ok := readUint16Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}

	exts, ok := UnmarshalExtensions(extensions)
	if !ok {
		return nil, errors.New("tls13: malformed ServerHello extensions")
	}

	sh := &ServerHello{
		ProtocolVersion:   TLSVersion(version),
		LegacySessionID:   append([]byte{}, sessionID...),
		CipherSuite:       CipherSuite(suite),
		CompressionMethod: compressionMethod,
		Extensions:        exts,
	}
	copy(sh.Random[:], random)
	return sh, nil
}

func (sh *ServerHello) SelectedVersion() (version TLSVersion, found bool) {
	for _, ext := range sh.Extensions {
		if ext.Type == extSupportedVersions {
			if v, _, ok := readUint16(ext.Payload); ok {
				return TLSVersion(v), true
			}
		}
	}
	return 0, false
}

func (sh *ServerHello) KeyShare() (group NamedGroup, publicKey []byte, found bool) {
	for _, ext := range sh.Extensions {
		if ext.Type == extKeyShare {
			g, rest, ok := readUint16(ext.Payload)
			if !ok {
				continue
			}
			key, _, ok := readUint16Prefixed(rest)
			if !ok {
				continue
			}
			return NamedGroup(g), key, true
		}
	}
	return 0, nil, false
}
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

func UnmarshalExtensions(data []byte) ([]Extension, bool) {
	var exts []Extension
	rest := data
	for len(rest) > 0 {
		extType, r, ok := readUint16(rest)
		if !ok {
			return nil, false
		}
		payload, r, ok := readUint16Prefixed(r)
		if !ok {
			return nil, false
		}
		exts = append(exts, Extension{
			Type:    extensionType(extType),
			Payload: append([]byte{}, payload...),
		})
		rest = r
	}
	return exts, true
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

```go [bytes.go]
package tls13

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}

func readUint8(b []byte) (value uint8, rest []byte, ok bool) {
	if len(b) < 1 {
		return 0, nil, false
	}
	return b[0], b[1:], true
}

func readUint16(b []byte) (value uint16, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, false
	}
	return uint16(b[0])<<8 | uint16(b[1]), b[2:], true
}

func readBytes(b []byte, n int) (value []byte, rest []byte, ok bool) {
	if len(b) < n {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}

func readUint8Prefixed(b []byte) (value []byte, rest []byte, ok bool) {
	n, rest, ok := readUint8(b)
	if !ok {
		return nil, nil, false
	}
	return readBytes(rest, int(n))
}

func readUint16Prefixed(b []byte) (value []byte, rest []byte, ok bool) {
	n, rest, ok := readUint16(b)
	if !ok {
		return nil, nil, false
	}
	return readBytes(rest, int(n))
}

func readUint24Prefixed(b []byte) (value []byte, rest []byte, ok bool) {
	if len(b) < 3 {
		return nil, nil, false
	}
	n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	return readBytes(b[3:], n)
}
```

```go [cmd/main.go]
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net"

	"tls13"
)

const (
	serverName = "example.com"
	addr       = "example.com:443"
)

func main() {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var random [32]byte
	rand.Read(random[:])

	ch := tls13.NewClientHello(random, []tls13.Extension{
		tls13.SupportedVersionsExtension(),
		tls13.ServerNameExtension(serverName),
		tls13.SignatureAlgorithmsExtension(),
		tls13.SupportedGroupsExtension(),
		tls13.KeyShareExtension(priv.PublicKey().Bytes()),
	})
	h := tls13.NewHandshake(tls13.TypeClientHello, ch.Marshal())
	rec := tls13.NewTLSPlaintext(tls13.ContentTypeHandshake, h.Marshal())

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	if _, err := conn.Write(rec.Marshal()); err != nil {
		panic(err)
	}

	res, err := tls13.ReadRecord(conn)
	if err != nil {
		panic(err)
	}
	msg, err := tls13.UnmarshalHandshake(res.Payload)
	if err != nil {
		panic(err)
	}
	if msg.HandshakeType != tls13.TypeServerHello {
		panic("tls13: expected ServerHello")
	}
	sh, err := tls13.UnmarshalServerHello(msg.Body)
	if err != nil {
		panic(err)
	}

	if sh.CipherSuite != tls13.TLS_AES_128_GCM_SHA256 {
		panic("tls13: server selected an unsupported cipher suite")
	}
	version, ok := sh.SelectedVersion()
	if !ok || version != tls13.TLS_VERSION_1_3 {
		panic("tls13: server did not negotiate TLS 1.3")
	}
	group, keyExchange, ok := sh.KeyShare()
	if !ok || group != tls13.X25519 {
		panic("tls13: server did not send an X25519 key share")
	}

	fmt.Printf("cipher suite = %#04x\n", uint16(sh.CipherSuite))
	fmt.Printf("version      = %#04x\n", uint16(version))
	fmt.Printf("group        = %#04x\n", uint16(group))
	fmt.Printf("server key   = %x\n", keyExchange)

	serverPub, err := ecdh.X25519().NewPublicKey(keyExchange)
	if err != nil {
		panic(err)
	}
	shared, err := priv.ECDH(serverPub)
	if err != nil {
		panic(err)
	}
	fmt.Printf("shared secret = %x\n", shared)
}
```

:::
