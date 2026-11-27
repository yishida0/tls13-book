# ServerHello와 공유 비밀

이 페이지에서는 서버에서 받은 ServerHello를 파싱하고, 선택된 암호 스위트와 키 교환 방식을 확인합니다. 그리고 서버의 공개키와 클라이언트의 개인키를 사용해 공유 비밀을 계산합니다.

## ServerHello의 데이터 구조

ServerHello는 RFC에서 다음과 같이 정의되어 있습니다.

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
> 출처: [RFC 9846 §4.2.3 Server Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.3)

![수신한 ServerHello의 86바이트와 확장의 내용](./img/7.svg)

필드의 배열은 ClientHello와 거의 같지만 몇 가지 차이가 있습니다. ClientHello의 `cipher_suites`에는 후보를 여러 개 나열했지만, ServerHello의 `cipher_suite`에는 서버가 고른 암호 스위트가 하나만 들어갑니다. 또한 `legacy_compression_methods`는 `legacy_compression_method`가 되어, 길이 필드가 없는 1바이트 고정 값이 됩니다.

확장에도 차이가 있습니다. `supported_versions`에는 선택된 TLS 버전이 하나, `key_share`에는 서버의 공개키가 하나 들어갑니다.

## 구현

### 읽기용 헬퍼 추가하기

읽기 쪽 헬퍼를 `bytes.go`에 추가합니다.
바이트열에서 읽어 낸 값과, 읽어 낸 뒤 남은 바이트열을 반환하는 형태로 만듭니다.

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

### 구조체와 파서 구현하기

먼저 `extensions.go`에 확장을 읽는 `UnmarshalExtensions`를 추가합니다. 확장은 "2바이트의 종류 + 2바이트의 길이 + 내용"이라는 형식이므로, 이것을 반복해서 읽어 `Extension`의 슬라이스로 만드는 함수를 작성합니다.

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

`Payload`에는 `append([]byte{}, payload...)`로 복사한 바이트열을 저장합니다. 원래 바이트열이 나중에 바뀌더라도 꺼낸 확장의 내용이 변하지 않도록 하기 위해서입니다.

다음으로 `server_hello.go`를 작성합니다. `ServerHello` 구조체는 RFC에서 정의된 필드를 따라 준비합니다. 파싱 처리에서는 앞에서부터 차례로 값을 읽고, 헬퍼가 반환한 나머지 바이트열을 다음 읽기에 넘겨 나갑니다.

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

`len(rest) != 0`에서는 확장의 바이트열을 잘라 낸 뒤에 여분의 데이터가 남아 있지 않은지 확인하고 있습니다. 이를 통해 신고된 길이와 실제 데이터의 경계가 맞지 않는 경우에 오류를 반환할 수 있습니다.

### 확장에서 값 꺼내기

확장은 공통의 `Extension` 타입으로 보관하고 있으므로, 필요한 확장을 찾아 값을 꺼내는 메서드를 준비합니다. 이번에는 `supported_versions`와 `key_share` 두 가지를 읽습니다.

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

## cmd/main.go 수정하기

앞 페이지에서는 `cmd/main.go`에서 ClientHello를 전송하고, 수신한 레코드를 덤프하는 데까지 구현했습니다. 이번에는 그 응답을 ServerHello로 해석하고 공유 비밀을 계산합니다. ClientHello를 전송하기까지의 처리는 그대로 사용하고, 수신 처리를 수정합니다.

### ServerHello를 받아 파싱하기

앞 페이지에서 작성한, 수신 레코드를 `hex.Dump`로 출력하는 루프를 삭제하고 ServerHello를 읽는 처리로 바꿉니다. 먼저 `ReadRecord`로 레코드를 하나 읽고, `UnmarshalHandshake`로 핸드셰이크 메시지를 꺼냅니다. 메시지의 종류가 ServerHello인지 확인한 다음 `UnmarshalServerHello`로 본체를 파싱합니다.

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

### 서버의 선택 검증하기

ServerHello를 파싱할 수 있더라도, 서버가 고른 값을 그대로 쓸 수는 없습니다. 암호 스위트, TLS 버전, 키 교환 방식의 세 가지가 클라이언트가 제시한 조건에 맞는지 확인합니다.

예상하지 못한 값이 돌아온 경우에는 처리를 중단합니다. 여기서는 구현을 간단하게 하기 위해 `panic`을 사용하지만, 실제 TLS에서는 적절한 Alert를 전송하고 연결을 종료합니다.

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

`key_share` 검증에서는 동시에 서버의 공개키 `keyExchange`도 받고 있습니다.

::: danger HelloRetryRequest에 대하여

ServerHello와 같은 형태로 도착하지만 ServerHello가 아닌, HelloRetryRequest라는 메시지가 있습니다. 서버는 클라이언트가 `supported_groups`에 나열한 키 교환 방식 중에 사용할 수 있는 방식이 있는데도 그 방식의 공개키가 `key_share`에 들어 있지 않을 때, HelloRetryRequest를 돌려보내 ClientHello의 재전송을 요구합니다. 이 책의 클라이언트는 두 확장 모두에 X25519만 넣으므로, X25519를 사용할 수 없는 서버는 HelloRetryRequest가 아니라 Alert를 돌려보내 핸드셰이크를 중단합니다. HelloRetryRequest와 Alert를 구분해서 쓰는 조건은 [RFC 9846 §4.2.1](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.1)에 정해져 있습니다. 이 책의 클라이언트는 HelloRetryRequest를 지원하지 않습니다. HelloRetryRequest의 구조는 [RFC 9846 §4.2.4](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.4)에 정해져 있습니다.

:::

### 공유 비밀 계산하기

마지막으로 받은 공개키를 X25519 공개키로 변환하고 클라이언트의 개인키와 조합합니다. `priv`는 ClientHello를 조립할 때 생성한 키 쌍이며, `ECDH`가 32바이트의 공유 비밀을 반환합니다.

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

## 실행하기

::: code-group

```sh [터미널]
$ go run ./cmd
cipher suite = 0x1301
version      = 0x0304
group        = 0x001d
server key   = a2ca19b41569c8f646b52126333e626e23b4039c110678d5590b54461b3b132f
shared secret = b74bae57936d2fb3860d5201aea180ce1f889bb51d221bee7362d6929fe9100b
```

:::

서버가 고른 세 값을 확인할 수 있었습니다. `0x1301`은 `TLS_AES_128_GCM_SHA256`, `0x0304`는 TLS 1.3, `0x001d`는 X25519를 나타냅니다.

마지막에 출력된 32바이트가 공유 비밀입니다. 이 값 자체는 네트워크 위를 흐르지 않습니다. 교환한 것은 서로의 공개키뿐이지만, 각자의 개인키를 가지지 않은 제3자가 공개키만으로 공유 비밀을 계산하는 것은 어렵습니다.

서버도 클라이언트의 공개키와 자신의 개인키로부터 같은 공유 비밀을 계산합니다. 제4장에서는 이 공유 비밀을 사용해 암호 키를 유도합니다.

## 이 페이지에서 작성한 코드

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
