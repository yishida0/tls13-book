# 레코드의 암호화와 복호화

이 페이지에서는 TLS 1.3이 AEAD에 넘기는 값을 조립하고, 레코드를 암호화하는 처리와 복호화하는 처리를 `record_protection.go`에 구현합니다.

## TLS 1.3에서 AEAD에 넣는 값

AEAD에 넘기는 값을 구체적으로 어떻게 정할지는 사용하는 프로토콜에 따라 다릅니다. TLS 1.3에서 AES-128-GCM을 사용하는 경우는 표 1과 같습니다.

| 입력 | 일반적인 의미 | TLS 1.3에서 넣는 값 |
|---|---|---|
| 키 | 송신자와 수신자가 공유하는 비밀 키 | traffic secret에서 유도하는 16바이트의 `[sender]_write_key` |
| nonce | 같은 키로는 두 번 다시 사용하지 않는 일회용 값 | traffic secret에서 유도하는 12바이트의 `[sender]_write_iv`와 시퀀스 번호의 XOR |
| 평문 | 암호화할 데이터 | TLSInnerPlaintext |
| AAD | 암호화는 하지 않지만 변조 탐지의 대상으로 삼는 데이터 | TLSCiphertext의 헤더 5바이트 |

*TLS 1.3에서 AEAD에 넣는 값*

`[sender]`에는 레코드를 보내는 쪽에 따라 `client` 또는 `server`가 들어갑니다.

`newAESGCM`이 반환하는 `cipher.AEAD`에는 인증 암호화를 수행하는 `Seal`과, 인증 복호화를 수행하는 `Open`이 있습니다.

```go
ciphertext := aead.Seal(dst, nonce, plaintext, additionalData)
plaintext, err := aead.Open(dst, nonce, ciphertext, additionalData)
```

키는 `Seal`과 `Open`의 인수에 없습니다. `aes.NewCipher`에 넘긴 키를 `cipher.AEAD`가 내부에 가지고 있기 때문입니다.

`dst`는 결과를 쓸 곳으로, `nil`을 넘기면 `Seal`과 `Open`이 새 슬라이스를 만들어 반환합니다.

이 페이지에서는 표 1의 키와 iv, nonce, AAD를 차례로 만들고, 마지막으로 `Seal`과 `Open`을 호출합니다.

## 키와 iv

이 책에서 사용하는 traffic secret은 32바이트 값이며, 그대로 AEAD의 키로 쓰지는 않습니다. AES-128-GCM에는 16바이트의 키와 12바이트의 iv라는, 용도가 다른 두 값이 필요합니다. 그래서 같은 traffic secret에서 레이블을 `"key"`와 `"iv"`로 바꾼 HKDF-Expand-Label로 `[sender]_write_key`와 `[sender]_write_iv`를 유도합니다.

> ```c
> [sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
> [sender]_write_iv  = HKDF-Expand-Label(Secret, "iv", "", iv_length)
> ```
>
> 출처: [RFC 9846 §7.3 Traffic Key Calculation](https://datatracker.ietf.org/doc/html/rfc9846#section-7.3)

### 구현

`trafficKeys` 함수를 구현해 traffic secret에서 키와 iv를 한꺼번에 꺼냅니다. context는 비어 있으므로 `hkdfExpandLabel`에 `nil`을 넘깁니다.

::: code-group

```go [key_schedule.go]
func trafficKeys(secret []byte) (key, iv []byte) {
	key = hkdfExpandLabel(secret, "key", nil, 16)
	iv = hkdfExpandLabel(secret, "iv", nil, 12)
	return key, iv
}
```

:::

## nonce

nonce(number used once)는 암호화에서 키와 조합해 사용하는 값입니다. 같은 키로 여러 데이터를 암호화할 때도 nonce를 바꾸면 서로 다른 암호화 결과를 생성할 수 있습니다.

AEAD에서는 같은 키와 nonce의 조합을 재사용해서는 안 됩니다. 그래서 TLS에서는 레코드마다 다른 nonce를 준비해야 합니다. 한편 수신자가 레코드를 복호화하려면 송신자와 수신자가 각각 같은 nonce를 생성할 수 있어야 합니다.

그래서 TLS 1.3에서는 레코드마다의 시퀀스 번호를 사용해 nonce를 생성합니다. 송신자와 수신자는 암호화된 레코드의 시퀀스 번호를 각각 내부에서 관리하고, 레코드를 처리할 때마다 1씩 늘립니다. TLS는 TCP의 순서대로 도착하는 바이트열에서 레코드를 꺼내므로, 정상적인 통신에서는 송신자와 수신자의 시퀀스 번호가 일치합니다.
따라서 nonce 자체를 보내지 않아도 양쪽에서 같은 nonce를 계산할 수 있습니다.

TLS 1.3에서는 traffic secret에서 유도한 고정된 iv와 시퀀스 번호를 조합해 레코드마다의 nonce를 생성합니다. 구체적인 생성 방법은 [RFC 9846 §5.3](https://datatracker.ietf.org/doc/html/rfc9846#section-5.3)에 정의되어 있습니다. 간단히 설명하면 다음 두 단계입니다.

1. 8바이트 시퀀스 번호의 왼쪽에 4바이트의 0을 더해 iv와 같은 12바이트로 만듭니다
2. 12바이트로 만든 시퀀스 번호와 iv의 XOR을 계산합니다

$$
\mathit{nonce} = \mathit{iv} \oplus (\texttt{00000000} \parallel \mathit{seq})
$$

<p class="math-note"><span>iv: 12바이트 고정값</span><span>seq: 8바이트 시퀀스 번호</span><span>00000000: 왼쪽을 채우는 4바이트의 0</span></p>

### 구현

nonce를 만들려면 레코드를 처리할 때마다 바뀌는 시퀀스 번호를 레코드를 넘나들며 기억해 두어야 합니다. 그래서 한 방향의 레코드 보호에 사용하는 값을 `recordProtection`이라는 구조체에 모아 둡니다. `recordProtection`이 가지는 것은 키를 내부에 가진 `cipher.AEAD`, iv, 시퀀스 번호의 세 가지입니다.

키, iv, 시퀀스 번호는 송신 방향과 수신 방향에서 따로 관리합니다. 이 책에서는 송신용과 수신용으로 `recordProtection`을 하나씩 만들고, 각각이 자신의 시퀀스 번호를 셉니다.

`newRecordProtection`은 traffic secret에서 키와 iv를 꺼내 `recordProtection`을 만듭니다. 시퀀스 번호는 0부터 시작하므로 `seq`는 Go의 제로값 그대로 둡니다.

::: code-group

```go [record_protection.go]
type recordProtection struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordProtection(trafficSecret []byte) *recordProtection {
	key, iv := trafficKeys(trafficSecret)
	return &recordProtection{aead: newAESGCM(key), iv: iv}
}
```

:::

iv와 시퀀스 번호로 nonce를 만드는 `nextNonce` 메서드를 준비합니다. `nextNonce`는 iv를 복사한 12바이트의 끝 8바이트에 시퀀스 번호를 XOR해 nonce를 만들고, 시퀀스 번호를 하나 늘립니다.

::: code-group

```go [record_protection.go]
func (p *recordProtection) nextNonce() []byte {
	nonce := make([]byte, len(p.iv))
	copy(nonce, p.iv)
	tail := nonce[len(nonce)-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^p.seq)
	p.seq++
	return nonce
}
```

:::

## AAD

TLS 1.3에서는 TLSCiphertext의 헤더 5바이트를 AAD로 합니다.

> ```c
> additional_data = TLSCiphertext.opaque_type ||
>                   TLSCiphertext.legacy_record_version ||
>                   TLSCiphertext.length
> ```
>
> 출처: [RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

![RFC 8448의 서버 레코드 헤더. 헤더 5바이트가 AAD가 되며, length의 02 a2는 암호문 658바이트와 인증 태그 16바이트의 합계](./img/12.svg)

헤더를 AAD로 삼는 것은, 암호화하지 않고 보내야 하는 한편으로 변조는 탐지하고 싶은 데이터이기 때문입니다.

수신자는 복호화하기 전에 헤더의 `length`를 읽어, TCP로 도착한 바이트열의 어디까지가 하나의 레코드인지 알아야 합니다. 그래서 송신자는 헤더를 암호화할 수 없습니다. 한편 평문 헤더는 경로상의 공격자에게 바뀔 우려가 있습니다. 헤더를 AAD에 넣어 두면, 헤더가 바뀌었을 때 수신자는 인증 태그 검증이 실패하는 것으로 변조를 알아차릴 수 있습니다.

### 구현

`additionalData` 함수는 레코드의 종류, 버전, 길이로 5바이트 헤더를 조립해 AAD로 반환합니다. 송신 시의 종류는 `0x17`, 버전은 `0x0303`입니다. 수신 시에는 도착한 헤더의 값을 그대로 넘깁니다. 수신한 값을 고정값으로 바꾸면, 헤더가 변조되더라도 인증 태그 검증에 반영되지 않습니다.

::: code-group

```go [record_protection.go]
func additionalData(contentType ContentType, version TLSVersion, length int) []byte {
	return []byte{
		byte(contentType),
		byte(version >> 8), byte(version & 0xff),
		byte(length >> 8), byte(length),
	}
}
```

:::

## 복호화와 암호화 구현하기

`Open`을 사용하는 `decrypt`와 `Seal`을 사용하는 `encrypt`를 구현합니다. `decrypt`는 헤더와 암호문을 포함한 `TLSPlaintext`를 받아, 복호화한 `tlsInnerPlaintext`를 반환합니다. `encrypt`는 데이터의 종류와 내용을 받아, 암호문과 인증 태그를 반환합니다.

::: code-group

```go [record_protection.go]
func (p *recordProtection) decrypt(rec *TLSPlaintext) (*tlsInnerPlaintext, error) {
	innerBytes, err := p.aead.Open(nil, p.nextNonce(), rec.Payload, additionalData(rec.Type, rec.Version, int(rec.Length)))
	if err != nil {
		return nil, err
	}
	return parseTLSInnerPlaintext(innerBytes)
}

func (p *recordProtection) encrypt(contentType ContentType, plaintext []byte) (encryptedRecord []byte) {
	inner := &tlsInnerPlaintext{content: plaintext, contentType: contentType}
	innerBytes := inner.marshal()
	ciphertextLen := len(innerBytes) + p.aead.Overhead()
	return p.aead.Seal(nil, p.nextNonce(), innerBytes, additionalData(ContentTypeApplicationData, TLS_VERSION_1_2, ciphertextLen))
}
```

:::

AAD의 `length`는 암호문과 인증 태그를 합친 길이입니다. `decrypt`는 수신 레코드의 `Length`를 사용하고, `encrypt`는 TLSInnerPlaintext의 길이에 인증 태그의 길이(`Overhead()`, AES-GCM에서는 16바이트)를 더합니다. `Open`은 인증 태그 검증에 실패하면 평문을 반환하지 않고 오류를 반환합니다.

## 이 페이지에서 작성한 코드

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── bytes.go
├── client_hello.go
├── common.go
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [record_protection.go]
package tls13

import (
	"crypto/cipher"
	"encoding/binary"
)

type recordProtection struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordProtection(trafficSecret []byte) *recordProtection {
	key, iv := trafficKeys(trafficSecret)
	return &recordProtection{aead: newAESGCM(key), iv: iv}
}

func (p *recordProtection) nextNonce() []byte {
	nonce := make([]byte, len(p.iv))
	copy(nonce, p.iv)
	tail := nonce[len(nonce)-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^p.seq)
	p.seq++
	return nonce
}

func additionalData(contentType ContentType, version TLSVersion, length int) []byte {
	return []byte{
		byte(contentType),
		byte(version >> 8), byte(version & 0xff),
		byte(length >> 8), byte(length),
	}
}

func (p *recordProtection) decrypt(rec *TLSPlaintext) (*tlsInnerPlaintext, error) {
	innerBytes, err := p.aead.Open(nil, p.nextNonce(), rec.Payload, additionalData(rec.Type, rec.Version, int(rec.Length)))
	if err != nil {
		return nil, err
	}
	return parseTLSInnerPlaintext(innerBytes)
}

func (p *recordProtection) encrypt(contentType ContentType, plaintext []byte) (encryptedRecord []byte) {
	inner := &tlsInnerPlaintext{content: plaintext, contentType: contentType}
	innerBytes := inner.marshal()
	ciphertextLen := len(innerBytes) + p.aead.Overhead()
	return p.aead.Seal(nil, p.nextNonce(), innerBytes, additionalData(ContentTypeApplicationData, TLS_VERSION_1_2, ciphertextLen))
}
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

func trafficKeys(secret []byte) (key, iv []byte) {
	key = hkdfExpandLabel(secret, "key", nil, 16)
	iv = hkdfExpandLabel(secret, "iv", nil, 12)
	return key, iv
}
```

:::
