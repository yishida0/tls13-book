# ClientHello와 ServerHello의 역할

[제2장](/ko/02_record/record)에서는 TLS 메시지에 공통으로 쓰이는 그릇을 만들었습니다. 이 장에서는 그 안에 들어갈 메시지를 만듭니다.
다루는 것은 TLS 통신의 처음에 주고받는 ClientHello와 ServerHello입니다. 앞 장에서 만든 그릇을 사용해 이 두 메시지를 송수신할 수 있도록 해 봅시다.

## TLS 통신은 "처음 뵙겠습니다"에서 시작한다

TLS 통신은 클라이언트와 서버가 서로에 대해 아무것도 모르는 상태에서 시작되기도 합니다. 처음 방문하는 웹사이트의 서버와 통신하는 경우 등입니다.
어떤 암호 방식을 쓸지도, 암호화에 쓸 키도 정해져 있지 않습니다. 암호 방식과 키를 한 번의 왕복으로 정하는 것이 ClientHello와 ServerHello의 교환입니다.

이 교환에서 정하는 것은 두 가지입니다.

1. 사용할 도구에 합의한다: TLS 버전, 암호 스위트, 키 교환 방식, 서명 알고리즘. 클라이언트가 지원하는 것을 나열하고, 서버가 그중에서 고른다
2. 키의 재료를 교환한다: 양쪽이 공개키를 서로 보내고, 각자의 쪽에서 같은 공유 비밀을 계산한다

[제5장](/ko/05_aead/aead)에서 자세히 설명하지만, TLS에서는 대칭키 암호를 사용해 데이터를 주고받습니다.
대칭키 암호로 데이터를 주고받으려면 클라이언트와 서버가 같은 키를 가지고 있어야 합니다.
그 키를 만들기 위해 ClientHello와 ServerHello의 교환에서 공개키를 교환하고, 양쪽이 같은 공유 비밀을 계산합니다.

## ClientHello의 데이터 구조

바로 ClientHello의 구조부터 살펴봅시다. RFC에서 ClientHello의 정의는 다음과 같습니다.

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
> 출처: [RFC 9846 §4.2.2 Client Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.2)

![ClientHello의 필드와 길이의 배열](./img/8.svg)

::: tip 길이 필드가 필요한지 구별하는 방법
ClientHello의 struct에는 길이 필드가 하나도 적혀 있지 않지만, 실제 바이트열에는 들어갑니다. 타입 이름 뒤의 표기법으로 판단할 수 있습니다.

`<하한..상한>`이 붙어 있으면 가변 길이이며, 내용 앞에 길이가 들어갑니다. 폭은 상한을 나타내는 데 필요한 바이트 수입니다.

> Variable-length vectors are defined by specifying a subrange of legal lengths, inclusively, using the notation `<floor..ceiling>`. When these are encoded, the actual length precedes the vector's contents in the byte stream. The length will be in the form of a number consuming as many bytes as required to hold the vector's specified maximum (ceiling) length.
> <br><br>
> 번역) 가변 길이 벡터는 `<floor..ceiling>`이라는 표기법을 사용해, 유효한 길이의 범위를 상한과 하한을 포함하여 지정함으로써 정의된다. 이것이 인코딩될 때, 실제 길이가 바이트열 안에서 벡터의 내용 앞에 놓인다. 길이는 그 벡터에 지정된 최대 길이(상한)를 담는 데 필요한 만큼의 바이트를 차지하는 수의 형태를 취한다.
>
> 출처: [RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

`<0..32>`라면 상한 32가 1바이트에 들어가므로 길이는 1바이트, `<2..2^16-2>`라면 2바이트입니다. 하한은 내용의 최소 길이를 정하는 제약이므로 폭과는 관계가 없습니다.

`[n]`이 붙어 있는 것과 `uint16` 같은 타입 자체는 고정 길이이며, 길이가 들어가지 않습니다.

> The length of the vector is not included in the encoded stream.
> <br><br>
> 번역) 벡터의 길이는 인코딩된 스트림에 포함되지 않는다.
>
> 출처: [RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

ClientHello의 6개 필드에 적용하면, 길이가 들어가는 것은 `legacy_session_id`(1바이트), `cipher_suites`(2바이트), `legacy_compression_methods`(1바이트), `extensions`(2바이트)의 4개입니다. `legacy_version`과 `random`에는 들어가지 않습니다.
:::

## ClientHello 각 필드의 의미와 입력하는 값

| 필드 | 역할 | 이 책에서 넣는 값 |
|---|---|---|
| `legacy_version` | TLS 1.2 이전의 버전 협상용. 높은 버전 번호를 거부하는 서버에 걸리지 않도록 고정값을 둔다. 실제 버전 협상은 `supported_versions` 확장이 담당한다 | `0x0303`(TLS 1.2) |
| `random` | 연결마다 바뀌는 32바이트 난수. Transcript Hash를 통해 키 유도와 서명의 대상에 들어가며, 과거 교환의 재사용을 막는다 | `crypto/rand`로 생성 |
| `legacy_session_id` | TLS 1.2의 세션 재개에 쓰던 식별자. TLS 1.3에서는 재개가 PSK로 통합되어 이 필드에는 역할이 없다 | 길이 0(호환 모드를 사용하지 않음) |
| `cipher_suites` | 레코드 보호 알고리즘과 HKDF에서 사용하는 해시 함수를 우선순위가 높은 순으로 나열한다 | `TLS_AES_128_GCM_SHA256`만 |
| `legacy_compression_methods` | TLS 1.2 이전의 압축 방식 목록. TLS 1.3에서는 압축 자체가 폐지되었다 | `{0}`(null 압축) |
| `extensions` | 실질적인 협상은 모두 여기서 한다. 버전, 키 교환 방식, 서명 방식의 신고에 더해 공개키와 접속 대상도 여기서 보낸다 | 5개의 확장([Extension(확장) 구현하기](/ko/03_kex/ext), [키 배송 문제와 키 교환](/ko/03_kex/dh)) |

*ClientHello의 각 필드와 이 책에서 넣는 값*

::: tip legacy가 붙은 필드
6개 필드 중 3개에 `legacy_`가 붙어 있습니다. 세 필드 모두 TLS 1.2 이전에 버전 협상, 세션 재개, 압축 방식 선택에 쓰이던 필드입니다. TLS 1.3에서는 역할을 다했지만, ClientHello의 바이트열을 TLS 1.2와 같은 형태로 유지하여 경로상의 장비가 비정상적인 데이터로 취급하지 않도록 하기 위해 필드 자체는 남아 있습니다. 넣는 값은 고정이며, 실질적인 협상은 모두 `extensions`에서 이루어집니다.
:::

## 구현

### 상수 추가하기

구조체를 작성하기 전에 `cipher_suites`의 타입이 될 상수를 `common.go`에 추가합니다. 번호는 [IANA 레지스트리](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)에서 관리됩니다.
이 책에서는 `TLS_AES_128_GCM_SHA256`만 사용하므로 상수도 하나만 정의합니다. `TLS_AES_128_GCM_SHA256`은 [RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1)이 구현 필수로 정한 암호 스위트이며, 필요한 AES-GCM과 SHA-256은 Go의 표준 패키지에 있습니다.

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4
type CipherSuite uint16

const TLS_AES_128_GCM_SHA256 CipherSuite = 0x1301
```

:::

### 구조체로 옮기기

RFC에서 정의된 구조를 그대로 Go의 구조체로 만듭니다. `random`은 32바이트 고정 길이이므로 배열로 나타냅니다.

`Extension` 타입은 아직 정의하지 않았기 때문에 이 시점에서는 컴파일이 되지 않습니다. 다음 페이지에서 정의하므로, 여기서는 정의되지 않은 `Extension`에 관한 오류는 무시하고 진행하세요.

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

### 헬퍼 함수 준비하기

Length 계산이나 uint16에서 바이트열로의 변환 같은 처리가 많아지므로, 먼저 작은 헬퍼 함수를 준비해 둡니다. `bytes.go`를 만듭니다.

::: code-group

```go [bytes.go]
package tls13

// uint16을 2바이트로 분해해 b의 끝에 덧붙인다
func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// body 앞에 그 길이(1바이트)를 붙여 반환한다
func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

// body 앞에 그 길이(2바이트)를 붙여 반환한다
func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}
```

:::

`withUint16Length`는 "내용을 먼저 조립한 뒤, 그 길이를 앞에 붙이는" 함수입니다. 길이를 직접 세는 대신 조립한 바이트열을 넘기면 `len`이 길이가 됩니다. 중첩은 함수의 중첩으로 표현할 수 있습니다.

### 바이트열로 만들기

`Marshal`은 struct의 필드 순서대로 바이트열을 조립합니다. 가변 길이 필드는 내용을 먼저 만든 뒤 `withUint8Length`나 `withUint16Length`로 감쌉니다. RFC의 struct에서 `<0..32>`처럼 적혀 있던 필드가 그대로 한 줄에 대응합니다.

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

## 이 페이지에서 작성한 코드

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
