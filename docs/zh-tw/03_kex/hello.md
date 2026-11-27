# ClientHello與ServerHello的作用

在[第2章](/zh-tw/02_record/record)中，我們製作了TLS訊息共用的容器。本章要製作放入其中的訊息。
要處理的是TLS通訊一開始交換的ClientHello與ServerHello。讓我們使用前一章製作的容器，讓這兩者能夠收發吧。

## TLS通訊從「初次見面」開始

TLS通訊有時是從用戶端與伺服器彼此一無所知的狀態開始的。例如與第一次造訪的網站的伺服器通訊的情況。
要使用哪種加密方式、加密用的金鑰都還沒有決定。以一次往返決定加密方式與金鑰的，就是ClientHello與ServerHello的交換。

這次交換要決定的事情有兩件。

1. 協議要使用的工具: TLS的版本、加密套件、金鑰交換方式、簽章演算法。用戶端列出自己支援的項目，由伺服器從中選擇
2. 交換金鑰的材料: 雙方互相傳送公開金鑰，各自在手邊計算出相同的共享秘密

[第5章](/zh-tw/05_aead/aead)會詳細說明，TLS使用對稱加密來交換資料。
要以對稱加密交換資料，用戶端與伺服器必須持有相同的金鑰。
為了產生這把金鑰，ClientHello與ServerHello的交換中會交換公開金鑰，由雙方計算出相同的共享秘密。

## ClientHello的資料結構

馬上從ClientHello的結構開始看起吧。RFC中ClientHello的定義如下。

> ```rust
> struct {
>     ProtocolVersion legacy_version = 0x0303;    /* TLS v1.2 */
>     Random random;
>     opaque legacy_session_id<0..32>;
>     CipherSuite cipher_suites<2..2^16-2>;
>     opaque legacy_compression_methods<1..2^8-1>;
>     Extension extensions<7..2^16-1>;
> } ClientHello;
> ```
>
> 來源：[RFC 9846 §4.2.2 Client Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.2)

![ClientHello的欄位與長度的排列](./img/8.svg)

::: tip 判斷是否需要長度欄位的方法
ClientHello的struct中一個長度欄位都沒有寫，但實際的位元組序列中會放入長度。可以從型別名稱後面的記法來判斷。

如果附有`<下限..上限>`，就是可變長度，內容前面會放入長度。長度的寬度是表示上限所需的位元組數。

> Variable-length vectors are defined by specifying a subrange of legal lengths, inclusively, using the notation `<floor..ceiling>`. When these are encoded, the actual length precedes the vector's contents in the byte stream. The length will be in the form of a number consuming as many bytes as required to hold the vector's specified maximum (ceiling) length.
> <br><br>
> 譯）可變長度向量是使用`<floor..ceiling>`記法，以包含上下限的方式指定合法長度的範圍來定義。對其進行編碼時，實際的長度會在位元組串流中置於向量內容之前。長度採用數值的形式，所佔用的位元組數為保存該向量所指定的最大長度（上限）所需的位元組數。
>
> 來源：[RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

若是`<0..32>`，上限32可以放進1位元組，因此長度為1位元組；若是`<2..2^16-2>`則為2位元組。下限是決定內容最小長度的限制，與寬度無關。

附有`[n]`的項目，以及像`uint16`這樣的型別本身是固定長度，不會放入長度。

> The length of the vector is not included in the encoded stream.
> <br><br>
> 譯）向量的長度不包含在編碼後的串流中。
>
> 來源：[RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

套用到ClientHello的6個欄位，會放入長度的是`legacy_session_id`（1位元組）、`cipher_suites`（2位元組）、`legacy_compression_methods`（1位元組）、`extensions`（2位元組）這4個。`legacy_version`與`random`則不會放入。
:::

## ClientHello各欄位的意義與要放入的值

| 欄位 | 作用 | 本書放入的值 |
|---|---|---|
| `legacy_version` | 用於TLS 1.2以前的版本協商。為了避免碰上拒絕較高版本號碼的伺服器，放入固定值。真正的版本協商由`supported_versions`擴充負責 | `0x0303`（TLS 1.2） |
| `random` | 每次連線都會改變的32位元組亂數。透過Transcript Hash納入金鑰衍生與簽章的對象，防止重複利用過去的交換內容 | 以`crypto/rand`產生 |
| `legacy_session_id` | TLS 1.2中用於工作階段恢復的識別碼。TLS 1.3將恢復功能整合到PSK中，這個欄位已經沒有作用 | 長度0（不使用相容模式） |
| `cipher_suites` | 依優先順序由高到低排列記錄保護的演算法，以及HKDF使用的雜湊函式 | 僅`TLS_AES_128_GCM_SHA256` |
| `legacy_compression_methods` | TLS 1.2以前的壓縮方式清單。TLS 1.3廢除了壓縮本身 | `{0}`（null壓縮） |
| `extensions` | 實質的協商全都在這裡。除了申報版本、金鑰交換方式、簽章方式之外，公開金鑰與連線目標也在這裡傳送 | 5個擴充（[實作Extension（擴充）](/zh-tw/03_kex/ext)、[金鑰分配問題與金鑰交換](/zh-tw/03_kex/dh)） |

*ClientHello的各欄位與本書放入的值*

::: tip 帶有legacy的欄位
6個欄位中有3個帶有`legacy_`。這3個都是在TLS 1.2以前用於版本協商、工作階段恢復、壓縮方式選擇的欄位。它們在TLS 1.3中已經功成身退，但為了讓ClientHello的位元組序列保持與TLS 1.2相同的形式，避免被路徑上的設備當成異常資料處理，欄位本身仍然保留。放入的值是固定的，實質的協商全都在`extensions`中進行。
:::

## 實作

### 新增常數

在撰寫結構體之前，先將作為`cipher_suites`型別的常數加入`common.go`。編號由[IANA的註冊表](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)管理。
本書只使用`TLS_AES_128_GCM_SHA256`，因此常數也只定義1個。`TLS_AES_128_GCM_SHA256`是[RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1)規定必須實作的加密套件，所需的AES-GCM與SHA-256在Go的標準套件中都有提供。

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4
type CipherSuite uint16

const TLS_AES_128_GCM_SHA256 CipherSuite = 0x1301
```

:::

### 對應到結構體

將RFC中定義的結構直接寫成Go的結構體。`random`是32位元組的固定長度，因此以陣列表示。

`Extension`型別還沒有定義，因此目前還無法通過編譯。下一頁會定義它，這裡請先忽略與未定義的`Extension`相關的錯誤，繼續進行。

::: code-group

```go [client_hello.go]
package tls13

const clientRandomLength = 32

type ClientHello struct {
	ProtocolVersion          TLSVersion
	Random                   [clientRandomLength]byte
	LegacySessionID          []byte
	CipherSuites             []CipherSuite
	LegacyCompressionMethods []byte
	Extensions               []Extension
}

func NewClientHello(random [clientRandomLength]byte, exts []Extension) *ClientHello {
	return &ClientHello{
		ProtocolVersion:          TLS_VERSION_1_2,
		Random:                   random,
		LegacySessionID:          nil,
		CipherSuites:             []CipherSuite{TLS_AES_128_GCM_SHA256},
		LegacyCompressionMethods: []byte{0x00},
		Extensions:               exts,
	}
}
```

:::

### 準備輔助函式

計算Length、將uint16轉換為位元組序列等處理會變多，因此先準備幾個小的輔助函式。建立`bytes.go`。

::: code-group

```go [bytes.go]
package tls13

// 將uint16拆成2位元組，附加到b的末尾
func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// 在body前面加上其長度(1位元組)後回傳
func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

// 在body前面加上其長度(2位元組)後回傳
func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}
```

:::

`withUint16Length`是「先組好內容，再在前面加上其長度」的函式。不必自己計算長度，只要傳入組好的位元組序列，`len`就是長度。巢狀結構可以用函式的巢狀呼叫來表現。

### 轉成位元組序列

`Marshal`依照struct的欄位順序組出位元組序列。可變長度的欄位先做出內容，再用`withUint8Length`或`withUint16Length`包起來。RFC的struct中寫成`<0..32>`這種形式的欄位，會直接對應到一行程式碼。

::: code-group

```go [client_hello.go]
func (ch *ClientHello) Marshal() []byte {
	var cipherSuites []byte
	for _, cs := range ch.CipherSuites {
		cipherSuites = appendUint16(cipherSuites, uint16(cs))
	}

	var extensions []byte
	for _, ext := range ch.Extensions {
		extensions = append(extensions, ext.Marshal()...)
	}

	buf := appendUint16(nil, uint16(ch.ProtocolVersion))
	buf = append(buf, ch.Random[:]...)
	buf = append(buf, withUint8Length(ch.LegacySessionID)...)
	buf = append(buf, withUint16Length(cipherSuites)...)
	buf = append(buf, withUint8Length(ch.LegacyCompressionMethods)...)
	return append(buf, withUint16Length(extensions)...)
}
```

:::

## 本頁撰寫的程式碼

::: code-group

```[tree]
.
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
└── client_hello.go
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

const maxPayloadLen = 1<<14 + 256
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
```

```go [client_hello.go]
package tls13

const clientRandomLength = 32

type ClientHello struct {
	ProtocolVersion          TLSVersion
	Random                   [clientRandomLength]byte
	LegacySessionID          []byte
	CipherSuites             []CipherSuite
	LegacyCompressionMethods []byte
	Extensions               []Extension
}

func NewClientHello(random [clientRandomLength]byte, exts []Extension) *ClientHello {
	return &ClientHello{
		ProtocolVersion:          TLS_VERSION_1_2,
		Random:                   random,
		LegacySessionID:          nil,
		CipherSuites:             []CipherSuite{TLS_AES_128_GCM_SHA256},
		LegacyCompressionMethods: []byte{0x00},
		Extensions:               exts,
	}
}

func (ch *ClientHello) Marshal() []byte {
	var cipherSuites []byte
	for _, cs := range ch.CipherSuites {
		cipherSuites = appendUint16(cipherSuites, uint16(cs))
	}

	var extensions []byte
	for _, ext := range ch.Extensions {
		extensions = append(extensions, ext.Marshal()...)
	}

	buf := appendUint16(nil, uint16(ch.ProtocolVersion))
	buf = append(buf, ch.Random[:]...)
	buf = append(buf, withUint8Length(ch.LegacySessionID)...)
	buf = append(buf, withUint16Length(cipherSuites)...)
	buf = append(buf, withUint8Length(ch.LegacyCompressionMethods)...)
	return append(buf, withUint16Length(extensions)...)
}
```

:::
