# ServerHello與共享秘密

本頁將剖析從伺服器收到的ServerHello，確認伺服器選擇的加密套件與金鑰交換方式。接著，使用伺服器的公開金鑰與用戶端的私密金鑰計算共享秘密。

## ServerHello的資料結構

ServerHello在RFC中定義如下。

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
> 來源：[RFC 9846 §4.2.3 Server Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.3)

![收到的ServerHello的86位元組與擴充的內容](./img/7.svg)

欄位的排列與ClientHello幾乎相同，但有幾處差異。ClientHello的`cipher_suites`中排列了多個候選，而ServerHello的`cipher_suite`中只放入伺服器選擇的1個加密套件。此外，`legacy_compression_methods`變成`legacy_compression_method`，成為沒有長度欄位、固定1位元組的值。

擴充也有差異。`supported_versions`中放入1個被選擇的TLS版本，`key_share`中放入1個伺服器的公開金鑰。

## 實作

### 新增讀取用的輔助函式

將讀取端的輔助函式加入`bytes.go`。
採用從位元組序列讀出值，並回傳讀出後剩餘位元組序列的形式。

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

### 實作結構體與剖析器

首先，在`extensions.go`中加入讀取擴充的`UnmarshalExtensions`。擴充是「2位元組的類型 + 2位元組的長度 + 內容」的形式，因此要製作一個反覆讀取這個形式、轉成`Extension`切片的函式。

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

`Payload`中存放以`append([]byte{}, payload...)`複製的位元組序列。這是為了讓原本的位元組序列即使之後被改寫，取出的擴充內容也不會改變。

接著建立`server_hello.go`。`ServerHello`結構體依照RFC定義的欄位準備。剖析處理會從開頭依序讀取值，並將輔助函式回傳的剩餘位元組序列交給下一次讀取。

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

`len(rest) != 0`用來確認切出擴充的位元組序列之後，沒有殘留多餘的資料。如此一來，當申報的長度與實際資料的邊界不一致時，就能回傳錯誤。

### 從擴充取出值

擴充以共用的`Extension`型別保存，因此要準備找出所需擴充並取出值的方法。這次讀取`supported_versions`與`key_share`這2個。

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

## 改寫cmd/main.go

前一頁在`cmd/main.go`中實作到傳送ClientHello、傾印收到的記錄為止。這次要將回應當作ServerHello解析，並計算共享秘密。傳送ClientHello為止的處理沿用原樣，改寫接收處理。

### 接收並剖析ServerHello

刪除前一頁所寫、以`hex.Dump`顯示收到記錄的迴圈，換成讀取ServerHello的處理。首先以`ReadRecord`讀取1筆記錄，再以`UnmarshalHandshake`取出交握訊息。確認訊息類型是ServerHello之後，以`UnmarshalServerHello`剖析本體。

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

### 驗證伺服器的選擇

即使成功剖析了ServerHello，也不能直接使用伺服器選擇的值。要確認加密套件、TLS的版本、金鑰交換方式這3項，是否符合用戶端提出的條件。

若回傳了預期之外的值，就中斷處理。這裡為了簡化實作而使用`panic`，但實際的TLS會傳送適當的Alert並結束連線。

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

在`key_share`的驗證中，同時也取得了伺服器的公開金鑰`keyExchange`。

::: danger 關於HelloRetryRequest

有一種名為HelloRetryRequest的訊息，以與ServerHello相同的形式送達，但並不是ServerHello。當用戶端在`supported_groups`中列出的金鑰交換方式裡有伺服器可用的方式，但`key_share`中沒有放入該方式的公開金鑰時，伺服器會回傳HelloRetryRequest，要求重新傳送ClientHello。本書的用戶端在這2個擴充中都只放入X25519，因此無法使用X25519的伺服器不會回傳HelloRetryRequest，而是回傳Alert並中斷交握。區分使用HelloRetryRequest與Alert的條件規定在[RFC 9846 §4.2.1](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.1)中。本書的用戶端不支援HelloRetryRequest。HelloRetryRequest的機制規定在[RFC 9846 §4.2.4](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.4)中。

:::

### 計算共享秘密

最後，將收到的公開金鑰轉換成X25519的公開金鑰，與用戶端的私密金鑰進行運算。`priv`是組裝ClientHello時產生的金鑰對，`ECDH`會回傳32位元組的共享秘密。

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

## 執行

::: code-group

```sh [終端機]
$ go run ./cmd
cipher suite = 0x1301
version      = 0x0304
group        = 0x001d
server key   = a2ca19b41569c8f646b52126333e626e23b4039c110678d5590b54461b3b132f
shared secret = b74bae57936d2fb3860d5201aea180ce1f889bb51d221bee7362d6929fe9100b
```

:::

確認了伺服器選擇的3個值。`0x1301`代表`TLS_AES_128_GCM_SHA256`，`0x0304`代表TLS 1.3，`0x001d`代表X25519。

最後顯示的32位元組就是共享秘密。這個值本身不會在網路上傳輸。雙方交換的只有彼此的公開金鑰，而沒有各自私密金鑰的第三者，很難只從公開金鑰計算出共享秘密。

伺服器也會從用戶端的公開金鑰與自己的私密金鑰，計算出相同的共享秘密。第4章將使用這個共享秘密衍生加密金鑰。

## 本頁撰寫的程式碼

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
