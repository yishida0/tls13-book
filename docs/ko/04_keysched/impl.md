# Key Schedule 구현하기

이 페이지에서는 HKDF-Expand-Label과 Key Schedule을 `key_schedule.go`에 구현합니다.

## HKDF-Expand-Label 구현하기

RFC 9846은 HKDF-Expand-Label을 다음과 같이 정의하고 있습니다.

> ```c
> HKDF-Expand-Label(Secret, Label, Context, Length) =
>     HKDF-Expand(Secret, HkdfLabel, Length)
>
> Where HkdfLabel is specified as:
>
> struct {
>     uint16 length = Length;
>     opaque label<7..255> = "tls13 " + Label;
>     opaque context<0..255> = Context;
> } HkdfLabel;
> ```
>
> 출처: [RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label은 `HkdfLabel`을 바이트열로 만들어 info로서 HKDF-Expand에 넘기는 함수입니다. `hkdfLabel` 구조체, `hkdfExpandLabel` 함수의 순서로 구현합니다.

### HkdfLabel 구현하기

RFC의 `HkdfLabel`을 그대로 Go의 `hkdfLabel` 구조체로 만듭니다. TLS 1.3의 레이블에는 모두 앞에 `"tls13 "`이 붙으므로, 생성자인 `newHkdfLabel`에서 붙입니다. `label`과 `context`는 최대 255바이트의 가변 길이 필드이므로, `marshal` 메서드에서는 `withUint8Length`로 앞에 1바이트의 길이를 붙입니다.

::: code-group

```go [key_schedule.go]
package tls13

type hkdfLabel struct {
	length  uint16
	label   string
	context []byte
}

func newHkdfLabel(label string, context []byte, length int) *hkdfLabel {
	return &hkdfLabel{
		length:  uint16(length),
		label:   "tls13 " + label,
		context: context,
	}
}

func (l *hkdfLabel) marshal() []byte {
	b := appendUint16(nil, l.length)
	b = append(b, withUint8Length([]byte(l.label))...)
	return append(b, withUint8Length(l.context)...)
}
```

:::

### hkdfExpandLabel 구현하기

`hkdfExpandLabel`은 `newHkdfLabel`로 만든 `hkdfLabel` 구조체를 `marshal` 메서드로 바이트열로 만들고, 그 바이트열을 `info`로서 `hkdf.Expand`에 넘깁니다. `hkdf.Expand`는 `info`를 `string` 타입으로 받지만, Go의 `string`에는 임의의 바이트열을 넣을 수 있으므로 변환해도 내용은 바뀌지 않습니다.

::: code-group

```go [key_schedule.go]
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := newHkdfLabel(label, context, length)
	out, err := hkdf.Expand(sha256.New, secret, string(hkdfLabel.marshal()), length)
	if err != nil {
		panic(err)
	}
	return out
}
```

:::

## Key Schedule 구성하기

Key Schedule의 그림을 위에서부터 차례로 Go의 함수로 만듭니다.

### Transcript Hash 계산하기

`transcript`는 송수신한 핸드셰이크 메시지를 `write`로 덧붙이고, `sum`으로 그 시점의 해시를 반환합니다. `hash.Hash`의 `Sum`은 상태를 바꾸지 않으므로, `sum`을 호출한 뒤에도 `write`를 계속할 수 있습니다.

Transcript Hash는 핸드셰이크 도중에 여러 번 필요합니다. 핸드셰이크 키를 유도할 때는 ServerHello까지, 서버의 Finished를 검증할 때는 CertificateVerify까지와 같이, 같은 메시지열의 처음부터 중간까지의 해시를 시점을 바꿔 가며 사용합니다. 메시지를 모아 두었다가 매번 한꺼번에 해시해도 같은 값이 되지만, SHA-256은 데이터를 여러 번에 나누어 입력해도 한꺼번에 입력했을 때와 같은 해시값을 반환합니다. 그래서 메시지를 도착한 순서대로 `Write`로 해시 함수에 입력해 나가면, 메시지 전체를 계속 보관하지 않아도 되고 처음부터 다시 계산할 필요도 없습니다. Go의 `crypto/tls`도 같은 방식입니다.

::: code-group

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/sha256"
	"hash"
)

type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	return &transcript{h: sha256.New()}
}

func (t *transcript) write(msg []byte) {
	t.h.Write(msg)
}

func (t *transcript) sum() []byte {
	return t.h.Sum(nil)
}
```

:::

### HKDF-Extract와 Derive-Secret 구현하기

`hkdfExtract`는 `hkdf.Extract`의 인자를 RFC의 `HKDF-Extract(salt, IKM)`과 같은 순서로 다시 배열한 함수입니다. Go의 `hkdf.Extract`는 `IKM`을 먼저 받으므로, RFC의 식과 같은 순서로 쓸 수 있도록 해 둡니다. `deriveSecret`은 RFC의 Derive-Secret이며, 해시 길이인 32바이트를 꺼냅니다.

::: code-group

```go [key_schedule.go]
func hkdfExtract(salt, ikm []byte) []byte {
	secret, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return secret
}

func deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return hkdfExpandLabel(secret, label, transcriptHash, sha256.Size)
}
```

:::

### 각 단계의 비밀 유도하기

`deriveEarlySecret`, `deriveHandshakeSecret`, `deriveMainSecret`은 [Key Schedule의 그림](/ko/04_keysched/schedule#유도-트리의-전체-모습)의 Early Secret, Handshake Secret, Main Secret 단계에 대응합니다. Handshake Secret과 Main Secret은 위 단계의 비밀로부터 `"derived"`로 만든 값을 salt로 하여 Extract합니다. `"derived"`의 `Messages`는 비어 있으므로, `context`에는 빈 바이트열의 SHA-256을 넘깁니다.

::: code-group

```go [key_schedule.go]
func deriveEarlySecret() []byte {
	zeros := make([]byte, sha256.Size)
	return hkdfExtract(zeros, zeros)
}

func deriveHandshakeSecret(sharedSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(deriveEarlySecret(), "derived", emptyHash[:])
	return hkdfExtract(salt, sharedSecret)
}

func deriveMainSecret(handshakeSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(handshakeSecret, "derived", emptyHash[:])
	return hkdfExtract(salt, make([]byte, sha256.Size))
}
```

:::

이 책은 PSK를 사용하지 않으므로, Early Secret은 32바이트의 0으로부터 계산하는 정해진 값입니다. 단, Handshake Secret의 salt를 만드는 데 필요하므로 생략할 수는 없습니다.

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

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/sha256"
	"hash"
)

type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	return &transcript{h: sha256.New()}
}

func (t *transcript) write(msg []byte) {
	t.h.Write(msg)
}

func (t *transcript) sum() []byte {
	return t.h.Sum(nil)
}

func hkdfExtract(salt, ikm []byte) []byte {
	secret, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return secret
}

func deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return hkdfExpandLabel(secret, label, transcriptHash, sha256.Size)
}

func deriveEarlySecret() []byte {
	zeros := make([]byte, sha256.Size)
	return hkdfExtract(zeros, zeros)
}

func deriveHandshakeSecret(sharedSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(deriveEarlySecret(), "derived", emptyHash[:])
	return hkdfExtract(salt, sharedSecret)
}

func deriveMainSecret(handshakeSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(handshakeSecret, "derived", emptyHash[:])
	return hkdfExtract(salt, make([]byte, sha256.Size))
}

type hkdfLabel struct {
	length  uint16
	label   string
	context []byte
}

func newHkdfLabel(label string, context []byte, length int) *hkdfLabel {
	return &hkdfLabel{
		length:  uint16(length),
		label:   "tls13 " + label,
		context: context,
	}
}

func (l *hkdfLabel) marshal() []byte {
	b := appendUint16(nil, l.length)
	b = append(b, withUint8Length([]byte(l.label))...)
	return append(b, withUint8Length(l.context)...)
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := newHkdfLabel(label, context, length)
	out, err := hkdf.Expand(sha256.New, secret, string(hkdfLabel.marshal()), length)
	if err != nil {
		panic(err)
	}
	return out
}
```

:::
