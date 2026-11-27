# 實作Extension（擴充）

## 什麼是擴充

擴充是在交握訊息中事後追加功能的機制。可以在不改動RFC所定義訊息欄位的情況下加入新功能。也就是說，不必修訂RFC就能擴展TLS的功能。在TLS 1.3中，版本的協商與金鑰交換材料的傳遞都是透過擴充進行，因此擴充與其說是追加功能，不如說已經成為協商的主體。

擴充的種類也並非由RFC 8446固定下來。RFC 8446（2018年8月）問世之後，仍如表1所示持續有新的擴充加入。

| 擴充 | 編號 | 新增的RFC | 用途 |
|---|---|---|---|
| `compress_certificate` | 27 | [RFC 8879](https://datatracker.ietf.org/doc/html/rfc8879)（2020年12月） | 壓縮憑證鏈後再傳送，減少交握的位元組數 |
| `quic_transport_parameters` | 57 | [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001)（2021年5月） | 將QUIC的傳輸參數放進TLS交握，保護其不被竄改 |
| `delegated_credential` | 34 | [RFC 9345](https://datatracker.ietf.org/doc/html/rfc9345)（2023年7月） | 在不交出憑證私密金鑰的情況下，將短期有效的認證資訊委派給底下的伺服器 |
| `encrypted_client_hello` | `0xfe0d`（十進位為65037） | [RFC 9849](https://datatracker.ietf.org/doc/html/rfc9849)（2026年3月） | 將整個ClientHello加密，讓`server_name`無法從路徑上看見 |

*RFC 8446之後新增的擴充範例*

## 擴充的資料結構

擴充的容器在RFC中定義如下。

> A number of TLS messages contain tag-length-value encoded extensions structures.
>
> ```c
> struct {
>     ExtensionType extension_type;
>     opaque extension_data<0..2^16-1>;
> } Extension;
> ```
>
> 來源：[RFC 9846 §4.3 Extensions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)

這是只有種別與內容的結構。`extension_data<0..2^16-1>`表示以2位元組Length作為前綴的可變長度資料，因此轉成位元組序列後就是「種別2位元組 + Length2位元組 + 內容」。`Marshal`就照這個形式組裝。

`extension_data`內容的結構依每個擴充而定。本書使用的5個擴充中，`server_name`由[RFC 6066 §3](https://datatracker.ietf.org/doc/html/rfc6066#section-3)定義，其餘4個由[RFC 9846 §4.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)的各節定義。圖1以本頁要實作的`server_name`擴充為例，排出放進ClientHello的20位元組。開頭的4位元組在任何擴充中都是相同的形式，`extension_data`中則放入`server_name`擴充的結構。`extension_data`中也有長度欄位，以長度包裝的形式形成了巢狀。

![server_name擴充的20位元組與3層長度的巢狀](./img/6.svg)

*`server_name`擴充的位元組序列*

## 實作

### 新增常數

將擴充的種別，以及`signature_algorithms`中使用的簽章方式編號加入`common.go`。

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

### 實作結構體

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

這樣一來，前一頁的編譯錯誤就解決了。

剩下的是產生`extension_data`內容的函式。我們一邊逐一確認擴充的作用與定義，一邊撰寫。

### supported_versions

`supported_versions`是將用戶端支援的TLS版本告知伺服器的擴充。依優先順序由高到低排列所支援的版本。

到TLS 1.2為止，用戶端是以相當於`legacy_version`的欄位傳達所支援的最高版本。然而，有些伺服器在收到不認識的新版本時會切斷連線，阻礙了向新版本的移轉。因此TLS 1.3將`legacy_version`固定為代表TLS 1.2的`0x0303`，並將版本協商移到`supported_versions`擴充。不支援TLS 1.3的伺服器會忽略未知的擴充，因此可以繼續以TLS 1.2以前的版本通訊。沒有`supported_versions`擴充的ClientHello無法協商TLS 1.3。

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
> 來源：[RFC 9846 §4.3.1 Supported Versions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.1)

放進ClientHello時是`versions<2..254>`。上限是254，因此長度可以放進1位元組，只有這裡使用`withUint8Length`。ServerHello中會回傳1個沒有長度的`selected_version`，它的讀取會在ServerHello的頁面處理。

::: code-group

```go [extensions.go]
func SupportedVersionsExtension() Extension {
	versions := appendUint16(nil, uint16(TLS_VERSION_1_3))
	return Extension{Type: extSupportedVersions, Payload: withUint8Length(versions)}
}
```

:::

### server_name

`server_name`是將連線目標的主機名稱告知伺服器的擴充，也稱為SNI（Server Name Indication）。

以1個IP位址提供多個網站時，伺服器必須判斷這個連線是要連到哪個網站。

HTTP有傳達連線目標主機名稱的`Host`標頭，但HTTP請求要在TLS連線建立之後才會送出。因此，在TLS交握期間無法利用`Host`標頭。

於是，用戶端使用`server_name`擴充，在TLS交握的階段就將連線目標的主機名稱告知伺服器。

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
> 來源：[RFC 6066 §3 Server Name Indication](https://datatracker.ietf.org/doc/html/rfc6066#section-3)

`ServerName`是「名稱種別1位元組 + 主機名稱」。種別只定義了`host_name(0)`，因此直接寫入0。將組好的`ServerName`作為`ServerNameList`，以2位元組的Length包起來。

::: code-group

```go [extensions.go]
func ServerNameExtension(name string) Extension {
	entry := append([]byte{0}, withUint16Length([]byte(name))...)
	return Extension{Type: extServerName, Payload: withUint16Length(entry)}
}
```

:::

### signature_algorithms

`signature_algorithms`是將用戶端能夠驗證的數位簽章方式告知伺服器的擴充。

簽章與憑證的驗證會在第6章說明。這裡請把它想成是：用戶端將自己可用於驗證數位簽章的簽章方式列成清單後傳送出去。

結構與`supported_groups`相同，排列多個支援的簽章方式。伺服器根據這項資訊，選擇交握中要使用的簽章方式。

> ```c
> struct {
>     SignatureScheme supported_signature_algorithms<2..2^16-2>;
> } SignatureSchemeList;
> ```
>
> 來源：[RFC 9846 §4.3.3 Signature Algorithms](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)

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

剩下的2個，`supported_groups`與`key_share`，分別是金鑰交換的申報與公開金鑰本身。它們與要選擇哪條曲線、公開金鑰是什麼的話題密不可分，因此會在下一頁一併實作。

## 本頁撰寫的程式碼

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
