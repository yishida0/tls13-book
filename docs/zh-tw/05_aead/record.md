# 加密記錄

本頁將確認加密記錄的結構，並將表示加密前明文的TLSInnerPlaintext實作為`tlsInnerPlaintext`結構體。

## 加密記錄的結構

TLS的記錄有存放未加密資料的TLSPlaintext，以及存放加密資料的TLSCiphertext。TLSCiphertext的結構如下。

TLSCiphertext的外層ContentType固定為23，並將密文與認證標籤放入`encrypted_record`。加密前的資料，以稱為TLSInnerPlaintext的格式表示。

```
TLSCiphertext
├── opaque_type = 23, version, length       ← 5位元組的標頭。明文
└── encrypted_record                        ← 已加密
    └── TLSInnerPlaintext
        ├── content                         ← 真正的內容
        ├── type                            ← 真正的類型（1位元組）
        └── zeros                           ← 填充（0位元組以上）
```

![TLSCiphertext的結構。encrypted_record由加密後的TLSInnerPlaintext與認證標籤組成，解密後會得到content、type與zeros](./img/11.svg)


### TLSCiphertext

TLSCiphertext的結構在RFC中定義如下。

> ```rust
> struct {
>     ContentType opaque_type = application_data; /* 23 */
>     ProtocolVersion legacy_record_version = 0x0303; /* TLS v1.2 */
>     uint16 length;
>     opaque encrypted_record[TLSCiphertext.length];
> } TLSCiphertext;
> ```
>
> 來源：[RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSCiphertext與TLSPlaintext的欄位名稱與意義不同，但標頭與酬載的排列相同。

- `type`原本依內容為20～23，而`opaque_type`固定為23（application_data）。加密後，無論內容是交握還是警示，外層一律自稱application_data，對路徑上的設備隱藏真正的類型。
- `fragment`原本是明文，而`encrypted_record`是密文與認證標籤。

由於位元組序列的結構相同，可以直接使用第2章實作的`ReadRecord`與`TLSPlaintext`。不必建立`TLSCiphertext`型別，只要將加密後的位元組序列當作帶有`ContentTypeApplicationData`的`TLSPlaintext`處理即可。

### TLSInnerPlaintext

TLSInnerPlaintext的結構在RFC中定義如下。由於外層的`opaque_type`固定為23，實際資料的類型放在TLSInnerPlaintext之中。

> ```rust
> struct {
>     opaque content[TLSPlaintext.length];
>     ContentType type;
>     uint8 zeros[length_of_padding];
> } TLSInnerPlaintext;
> ```
>
> 來源：[RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSInnerPlaintext是在明文末尾附上1位元組的實際類型，再加上0位元組以上的填充而成。解密後去除填充，讀取其前方的1位元組，就能得知資料的類型。

`zeros`是讓人較難從記錄長度推測內容的填充。傳送者可以在記錄長度的上限內決定填充的量。本書不會加上填充，但接收者必須將其去除。

## 實作

### 組裝TLSInnerPlaintext

在`record.go`中加入結構體，以及與位元組序列互相轉換的處理。傳送者只需在內容末尾附上1位元組的類型。

::: code-group

```go [record.go]
type tlsInnerPlaintext struct {
	content     []byte
	contentType ContentType
}

func (p *tlsInnerPlaintext) marshal() []byte {
	buf := make([]byte, 0, len(p.content)+1)
	buf = append(buf, p.content...)
	return append(buf, byte(p.contentType))
}
```

:::

接收者從末尾取出類型。不過，末尾可能附有`zeros`，因此要從後方跳過零，將最先找到的非零位元組當作類型。

::: code-group

```go [record.go]
var errInnerPlaintextNoType = errors.New("tls13: inner plaintext missing content type")

func parseTLSInnerPlaintext(data []byte) (*tlsInnerPlaintext, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, errInnerPlaintextNoType
	}
	return &tlsInnerPlaintext{
		content:     data[:i],
		contentType: ContentType(data[i]),
	}, nil
}
```

:::

若全部都是零，就無法確定類型，因此回傳`errInnerPlaintextNoType`。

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
├── server_hello.go
└── key_schedule.go
```

```go [record.go]
package tls13

import (
	"encoding/binary"
	"errors"
	"io"
)

var (
	errPayloadTooLarge      = errors.New("tls13: payload too large")
	errInnerPlaintextNoType = errors.New("tls13: inner plaintext missing content type")
)

type TLSPlaintext struct {
	Type    ContentType
	Version TLSVersion
	Length  uint16
	Payload []byte
}

func NewTLSPlaintext(contentType ContentType, fragment []byte) *TLSPlaintext {
	return &TLSPlaintext{
		Type:    contentType,
		Version: TLS_VERSION_1_2,
		Length:  uint16(len(fragment)),
		Payload: fragment,
	}
}

func (p *TLSPlaintext) Marshal() []byte {
	buf := make([]byte, 5, 5+len(p.Payload))
	buf[0] = byte(p.Type)
	binary.BigEndian.PutUint16(buf[1:], uint16(p.Version))
	binary.BigEndian.PutUint16(buf[3:], p.Length)
	return append(buf, p.Payload...)
}

func ReadRecord(r io.Reader) (*TLSPlaintext, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(hdr[3:])
	if int(length) > maxPayloadLen {
		return nil, errPayloadTooLarge
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return &TLSPlaintext{
		Type:    ContentType(hdr[0]),
		Version: TLSVersion(binary.BigEndian.Uint16(hdr[1:])),
		Length:  length,
		Payload: payload,
	}, nil
}

type tlsInnerPlaintext struct {
	content     []byte
	contentType ContentType
}

func (p *tlsInnerPlaintext) marshal() []byte {
	buf := make([]byte, 0, len(p.content)+1)
	buf = append(buf, p.content...)
	return append(buf, byte(p.contentType))
}

func parseTLSInnerPlaintext(data []byte) (*tlsInnerPlaintext, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, errInnerPlaintextNoType
	}
	return &tlsInnerPlaintext{
		content:     data[:i],
		contentType: ContentType(data[i]),
	}, nil
}
```

:::
