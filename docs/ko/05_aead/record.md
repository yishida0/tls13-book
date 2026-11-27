# 암호화된 레코드

이 페이지에서는 암호화된 레코드의 구조를 확인하고, 암호화되기 전의 평문을 나타내는 TLSInnerPlaintext를 `tlsInnerPlaintext` 구조체로 구현합니다.

## 암호화된 레코드의 구조

TLS의 레코드에는 암호화되지 않은 데이터를 담는 TLSPlaintext와, 암호화된 데이터를 담는 TLSCiphertext가 있습니다. TLSCiphertext의 구조는 다음과 같습니다.

TLSCiphertext는 바깥쪽 ContentType을 항상 23으로 하고, 암호문과 인증 태그를 `encrypted_record`에 넣습니다. 암호화하기 전의 데이터는 TLSInnerPlaintext라는 형식으로 나타냅니다.

```
TLSCiphertext
├── opaque_type = 23, version, length       ← 5바이트 헤더. 평문
└── encrypted_record                        ← 암호화되어 있음
    └── TLSInnerPlaintext
        ├── content                         ← 실제 내용
        ├── type                            ← 실제 종류(1바이트)
        └── zeros                           ← 패딩(0바이트 이상)
```

![TLSCiphertext의 구조. encrypted_record는 암호화한 TLSInnerPlaintext와 인증 태그로 이루어지며, 복호화하면 content와 type과 zeros가 나온다](./img/11.svg)


### TLSCiphertext

TLSCiphertext의 구조는 RFC에서 다음과 같이 정의되어 있습니다.

> ```rust
> struct {
>     ContentType opaque_type = application_data; /* 23 */
>     ProtocolVersion legacy_record_version = 0x0303; /* TLS v1.2 */
>     uint16 length;
>     opaque encrypted_record[TLSCiphertext.length];
> } TLSCiphertext;
> ```
>
> 출처: [RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSCiphertext는 TLSPlaintext와 필드의 이름이나 의미가 다르지만, 헤더와 페이로드의 배치는 같습니다.

- `type`은 내용에 따라 20~23이었지만, `opaque_type`은 항상 23(application_data)입니다. 암호화한 뒤에는 내용이 핸드셰이크이든 알림이든 바깥쪽은 일률적으로 application_data를 표시해, 실제 종류를 경로상의 기기로부터 숨깁니다.
- `fragment`는 평문이었지만, `encrypted_record`는 암호문과 인증 태그입니다.

바이트열의 구조가 같으므로, 제2장에서 구현한 `ReadRecord`와 `TLSPlaintext`를 그대로 사용할 수 있습니다. `TLSCiphertext` 타입은 만들지 않고, 암호화한 바이트열을 `ContentTypeApplicationData`가 붙은 `TLSPlaintext`로 다루면 됩니다.

### TLSInnerPlaintext

TLSInnerPlaintext의 구조는 RFC에서 다음과 같이 정의되어 있습니다. 바깥쪽 `opaque_type`은 항상 23이므로, 실제 데이터의 종류는 TLSInnerPlaintext 안에 넣습니다.

> ```rust
> struct {
>     opaque content[TLSPlaintext.length];
>     ContentType type;
>     uint8 zeros[length_of_padding];
> } TLSInnerPlaintext;
> ```
>
> 출처: [RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSInnerPlaintext는 평문의 끝에 실제 종류를 1바이트 붙이고, 0바이트 이상의 패딩을 더한 것입니다. 복호화한 뒤 패딩을 제거하고 그 바로 앞의 1바이트를 읽으면 데이터의 종류를 알 수 있습니다.

`zeros`는 레코드의 길이로부터 내용을 추측하기 어렵게 하기 위한 패딩입니다. 송신자는 레코드 길이의 상한 안에서 패딩의 양을 정할 수 있습니다. 이 책에서는 붙이지 않지만, 수신자는 패딩을 제거해야 합니다.

## 구현

### TLSInnerPlaintext 조립하기

`record.go`에 구조체와, 바이트열과의 상호 변환을 추가합니다. 송신자는 내용의 끝에 종류를 1바이트 붙이기만 하면 됩니다.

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

수신자는 끝에서 종류를 꺼냅니다. 다만 끝에 `zeros`가 붙어 있는 경우가 있으므로, 뒤에서부터 0을 건너뛰고 처음 발견한 0이 아닌 바이트를 종류로 다룹니다.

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

모두 0이었던 경우에는 종류를 특정할 수 없으므로 `errInnerPlaintextNoType`을 반환합니다.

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
