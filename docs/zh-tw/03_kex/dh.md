# 金鑰分配問題與金鑰交換

## key_share擴充與supported_groups擴充的作用

前一頁留下的`supported_groups`與`key_share`，都是用於金鑰交換的擴充。

本頁將解說金鑰交換。已經了解的讀者可以直接跳到[實作](#實作)。

## 金鑰分配問題

首先，TLS使用對稱加密方式來加密通訊。

![訊息與基礎技術的對應](./img/1.svg)

要以對稱加密方式加密，雙方必須持有相同的金鑰。但是，要怎麼與對方共享這把金鑰呢？這裡有兩個問題。

- TLS通訊中雙方多半是從「初次見面」的狀態開始，很難事先共享金鑰
- 通訊路徑並不安全，直接傳送金鑰這種單純的共享方式行不通

因為傳送金鑰的路徑不安全所以想要加密，但要加密就必須傳送金鑰。這個雞生蛋、蛋生雞的問題稱為金鑰分配問題。

![竊聽者偷看以明文傳送的金鑰的情形](./img/5.svg)

## 金鑰交換

解決金鑰分配問題的機制就是金鑰交換。金鑰交換是即使只有可能被竊聽的通訊路徑，也能讓雙方持有只有彼此知道的秘密值的機制。

::: info 共享秘密與對稱金鑰
本書將金鑰交換中共享的秘密值稱為共享秘密，將用於加密通訊的金鑰稱為對稱金鑰，兩者區分使用。共享秘密是作為對稱金鑰材料的值，相當於[RFC 9846 §7.4](https://datatracker.ietf.org/doc/html/rfc9846#section-7.4)中的shared secret。
:::

本節說明兩種金鑰交換的方法。第一種是將共享秘密加密後傳送的方法。到TLS 1.2為止，使用的是屬於這種方法的RSA金鑰交換。第二種是不傳送共享秘密，由雙方透過計算衍生出共享秘密的方法，TLS 1.3使用的就是這種方法。

### 將共享秘密加密後傳送的方法

以公開金鑰加密傳送共享秘密的代表性方法，是到TLS 1.2為止廣泛使用的RSA金鑰交換。如圖1所示，伺服器首先將自己的公開金鑰傳送給用戶端。用戶端產生要作為共享秘密的值，以伺服器的公開金鑰加密後回傳。伺服器以只有自己持有的私密金鑰解密出共享秘密。以公開金鑰加密的共享秘密只能以對應的私密金鑰解密，因此路徑上的竊聽者無法得知共享秘密。

![RSA金鑰交換的流程](./img/4.svg)

*RSA金鑰交換的流程*

TLS 1.3廢除了RSA金鑰交換。

> Static RSA and Diffie-Hellman cipher suites have been removed; all public-key based key exchange mechanisms now provide forward secrecy.
> <br><br>
> 譯）靜態RSA與靜態迪菲-赫爾曼的加密套件已被移除。所有基於公開金鑰的金鑰交換方式，現在都提供前向保密。
>
> 來源：[RFC 9846 §1.3 Major Differences from TLS 1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-1.3)

前向保密是指即使長期持續使用的私密金鑰在將來外洩，攻擊者也無法解密過去通訊的性質。RSA金鑰交換不具備前向保密。在RSA金鑰交換中，共享秘密是以能用伺服器的長期私密金鑰解密的形式在路徑上傳輸，因此事先記錄下通訊內容的攻擊者，只要之後取得伺服器的私密金鑰，就能解密過去所有的通訊。

前向保密整理在[專欄：前向保密](/zh-tw/09_column/forward-secrecy)中。

### 透過計算衍生共享秘密的方法

TLS 1.3的金鑰交換以迪菲-赫爾曼金鑰共享為基礎。這裡先說明其原型，也就是迪菲-赫爾曼金鑰共享，TLS 1.3實際使用的方式則在[下一節](#橢圓曲線dh與ecdhe)說明。

DH（Diffie-Hellman：迪菲-赫爾曼）金鑰共享是雙方只互相傳送可以公開的值，再各自在手邊計算出相同共享秘密的方式。不傳送共享秘密本身，卻能與對方持有相同共享秘密的這個想法，是1976年由惠特菲爾德·迪菲與馬丁·赫爾曼在論文〈New Directions in Cryptography〉[^dh1976]中提出的。

如圖2所示，用戶端與伺服器各自產生私密金鑰與公開金鑰。用戶端將計算用的公開值與自己的公開金鑰傳送給伺服器，伺服器將自己的公開金鑰傳送給用戶端。雙方再以收到的對方公開金鑰與自己的私密金鑰，計算出相同的共享秘密。

![迪菲-赫爾曼金鑰共享的概念](./img/2.svg)

*迪菲-赫爾曼金鑰共享的示意圖*

以數學式追蹤步驟即如圖3所示。用戶端計算的B<sup>a</sup> mod p與伺服器計算的A<sup>b</sup> mod p都等於g<sup>ab</sup> mod p，因此雙方能得到相同的共享秘密K。

![DH金鑰共享的步驟](./img/3.svg)

*迪菲-赫爾曼金鑰共享的計算步驟*

在DH金鑰共享中，共享秘密本身不會在路徑上傳輸，因此竊聽者即使看到所有通訊內容，也無法得知共享秘密。此外，雙方是各自提供值來衍生共享秘密，因此不會像RSA金鑰交換那樣，由一方決定的值交給對方。

::: warning 僅靠DH金鑰共享無法確認通訊對象
僅靠DH金鑰共享，無法確認收到的公開金鑰是否真的屬於通訊對象。TLS會另外以憑證與簽章確認通訊對象是否為真。
:::

## 橢圓曲線DH與ECDHE

在名為橢圓曲線的數學結構上執行與DH相同概念的，就是橢圓曲線DH（ECDH）。它能以較短的金鑰達到較高的強度，因此現代的TLS使用的是這種方式。

在ECDH中，每次連線都重新產生金鑰對並用完即丟的就是ECDHE。結尾的E是ephemeral（暫時的）的意思。每次連線都丟棄金鑰對的話，解密所需的私密金鑰在連線結束後就不會留下，因此能得到[前向保密](/zh-tw/09_column/forward-secrecy)。能得到前向保密，正是TLS 1.3在基於公開金鑰的金鑰交換中，只保留使用暫時金鑰的(EC)DHE的理由。

TLS 1.3中以ECDHE進行金鑰交換是標準做法。可使用的金鑰交換方式稱為Named Group，定義在[RFC 9846 §4.3.7](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)的`NamedGroup`中。分為使用橢圓曲線的ECDHE，以及有限體上的DH兩種。

也有在RFC發行後才新增的項目，最新的清單在[IANA的註冊表](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)中。結合ECDHE與抗量子KEM的X25519MLKEM768這類混合方式，就列在那裡。

| Named Group | 種類 | 備註 |
|---|---|---|
| X25519 | 橢圓曲線 | 目前最普遍 |
| secp256r1（P-256） | 橢圓曲線 | NIST標準曲線 |
| X448 | 橢圓曲線 | 強度比X25519高，但使用案例較少 |
| ffdhe2048〜8192 | 有限體DH | 不是ECDHE的DH方式 |
| X25519MLKEM768等 | 混合 | ECDHE + 抗量子KEM |

*TLS 1.3可使用的主要Named Group*

本書從表1中選擇X25519。X25519是許多TLS實作都支援的橢圓曲線，在[RFC 8447](https://datatracker.ietf.org/doc/html/rfc8447)為註冊表新增的Recommended欄中也標有`Y`。表1中的X25519MLKEM768，也是將X25519與ML-KEM組合起來的方式。

## 實作

為了將金鑰交換所需的資訊放進ClientHello，本頁要實作`supported_groups`與`key_share`這2個擴充。用戶端以第1個擴充申報所支援的方式，並在第2個擴充中放入所選方式的公開金鑰。

要計算共享秘密，必須在傳送ClientHello之後，從回傳的ServerHello中取出伺服器的公開金鑰，因此衍生會在下一頁之後進行。

### supported_groups擴充

`supported_groups`是向伺服器申報所支援的金鑰交換方式的擴充。表1中本書只支援X25519，因此只放入這1個。

首先將`NamedGroup`的常數加入`common.go`。

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7
type NamedGroup uint16

const X25519 NamedGroup = 0x001d
```

:::

擴充的內容在RFC中定義如下。

> ```rust
> struct {
>     NamedGroup named_group_list<2..2^16-1>;
> } NamedGroupList;
> ```
>
> 來源：[RFC 9846 §4.3.7 Supported Groups](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)

只要排列`NamedGroup`，再以2位元組的長度包起來即可。

::: code-group

```go [extensions.go]
func SupportedGroupsExtension() Extension {
	groups := appendUint16(nil, uint16(X25519))
	return Extension{Type: extSupportedGroups, Payload: withUint16Length(groups)}
}
```

:::

這裡列出的終究只是「可使用的方式」的清單。實際要傳送其中哪一種方式的公開金鑰，由接下來的`key_share`指定。

### key_share擴充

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
> 來源：[RFC 9846 §4.3.8 Key Share](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.8)

放進`key_exchange`的是32位元組的X25519公開金鑰。金鑰對的產生由組裝ClientHello的`main`那一側進行，因此這個函式以引數`publicKey`接收公開金鑰。`KeyShareEntry`是「群組2位元組 + 公開金鑰」，`KeyShareClientHello`則是這些項目的排列。長度前綴之所以有2層就是這個緣故，內側的`withUint16Length(publicKey)`是公開金鑰的長度，外側則是`client_shares`的長度。

::: code-group

```go [extensions.go]
func KeyShareExtension(publicKey []byte) Extension {
	entry := appendUint16(nil, uint16(X25519))
	entry = append(entry, withUint16Length(publicKey)...)
	return Extension{Type: extKeyShare, Payload: withUint16Length(entry)}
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
