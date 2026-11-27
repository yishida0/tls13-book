# Handshake 프로토콜

## Handshake 메시지의 구조

ClientHello, ServerHello, Certificate 등 핸드셰이크에 속하는 메시지는 공통 헤더에 감싸져 레코드의 페이로드에 들어갑니다.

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
> 출처: [RFC 9846 §4 Handshake Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-4)

앞의 1바이트가 메시지의 종류, 이어지는 3바이트가 본체의 길이입니다. 레코드 계층과 같은 "타입 + 길이 + 내용" 형태가 중첩되어 있을 뿐이며, 새로운 개념은 등장하지 않습니다.

![ServerHello를 운반하는 레코드 앞부분의 바이트열](./img/4.svg)

*ServerHello를 운반하는 레코드의 앞부분*

`02 00 00 56`은 "msg_type = 2(ServerHello), 본체 86바이트"라는 의미입니다.

## 구현

### 상수 추가

`common.go`에 종류를 나타내는 상수를 추가합니다. 이 책에서 다루는 6가지를 한꺼번에 정의해 둡니다.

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

### handshake 구조체 정의하기

`handshake.go`를 만듭니다. 3바이트 길이(uint24)는 Go에 대응하는 타입이 없으므로 `[3]byte`로 그대로 가집니다.
레코드와 마찬가지로 생성자와, 바이트열로의 직렬화, 읽기를 구현합니다.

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

## 이 페이지에서 작성한 코드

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
