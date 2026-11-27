# Handshake協定

## Handshake訊息的結構

ClientHello、ServerHello、Certificate等屬於交握的訊息，會包裝在共用的標頭中，放入記錄的酬載。

> ```rust
> struct {
>     HandshakeType msg_type;    /* handshake type */
>     uint24 length;             /* remaining bytes in message */
>     select (Handshake.msg_type) {
>         case client_hello:          ClientHello;
>         case server_hello:          ServerHello;
>         ...
>     };
> } Handshake;
>
> enum {
>     client_hello(1),
>     server_hello(2),
>     new_session_ticket(4),
>     end_of_early_data(5),
>     encrypted_extensions(8),
>     certificate(11),
>     certificate_request(13),
>     certificate_verify(15),
>     finished(20),
>     key_update(24),
>     message_hash(254),
>     (255)
> } HandshakeType;
> ```
>
> 來源：[RFC 9846 §4 Handshake Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-4)

開頭1位元組是訊息的種類，接下來3位元組是本體的長度。這只是與記錄層相同的「類型＋長度＋內容」形式形成巢狀，並沒有出現新的概念。

![承載ServerHello的記錄開頭的位元組序列](./img/4.svg)

*承載ServerHello的記錄的開頭*

`02 00 00 56`的意思是「msg_type = 2（ServerHello），本體86位元組」。

## 實作

### 新增常數

在`common.go`中加入類型的常數。一次定義本書會處理的6種。

::: code-group

```go [common.go]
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
```

:::

### 定義handshake的結構體

建立`handshake.go`。3位元組長度（uint24）在Go中沒有對應的型別，因此直接以`[3]byte`保存。
與記錄相同，實作建構函式、輸出為位元組序列，以及讀取。

::: code-group

```go [handshake.go]
package tls13

import "errors"

var errHandshakeTooShort = errors.New("tls13: handshake message too short")

type Handshake struct {
	HandshakeType HandshakeType
	Length        [3]byte
	Body          []byte
}

func NewHandshake(handshakeType HandshakeType, body []byte) *Handshake {
	length := len(body)
	return &Handshake{
		HandshakeType: handshakeType,
		Length:        [3]byte{byte(length >> 16), byte(length >> 8), byte(length)},
		Body:          body,
	}
}

func (h *Handshake) Marshal() []byte {
	buf := make([]byte, 4, 4+len(h.Body))
	buf[0] = byte(h.HandshakeType)
	copy(buf[1:], h.Length[:])
	return append(buf, h.Body...)
}

func UnmarshalHandshake(data []byte) (*Handshake, error) {
	if len(data) < 4 {
		return nil, errHandshakeTooShort
	}
	length := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) != 4+length {
		return nil, errors.New("tls13: handshake length mismatch")
	}
	return &Handshake{
		HandshakeType: HandshakeType(data[0]),
		Length:        [3]byte{data[1], data[2], data[3]},
		Body:          data[4:],
	}, nil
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
└── handshake.go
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

const maxPayloadLen = 1<<14 + 256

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
```

```go [handshake.go]
package tls13

import "errors"

var errHandshakeTooShort = errors.New("tls13: handshake message too short")

type Handshake struct {
	HandshakeType HandshakeType
	Length        [3]byte
	Body          []byte
}

func NewHandshake(handshakeType HandshakeType, body []byte) *Handshake {
	length := len(body)
	return &Handshake{
		HandshakeType: handshakeType,
		Length:        [3]byte{byte(length >> 16), byte(length >> 8), byte(length)},
		Body:          body,
	}
}

func (h *Handshake) Marshal() []byte {
	buf := make([]byte, 4, 4+len(h.Body))
	buf[0] = byte(h.HandshakeType)
	copy(buf[1:], h.Length[:])
	return append(buf, h.Body...)
}

func UnmarshalHandshake(data []byte) (*Handshake, error) {
	if len(data) < 4 {
		return nil, errHandshakeTooShort
	}
	length := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) != 4+length {
		return nil, errors.New("tls13: handshake length mismatch")
	}
	return &Handshake{
		HandshakeType: HandshakeType(data[0]),
		Length:        [3]byte{data[1], data[2], data[3]},
		Body:          data[4:],
	}, nil
}
```

:::
