# Extension(확장) 구현하기

## 확장이란

확장은 핸드셰이크 메시지에 나중에 기능을 더하기 위한 구조입니다. RFC에서 정의된 메시지의 필드는 그대로 둔 채 새로운 기능을 추가할 수 있습니다. 즉, RFC를 개정하지 않고 TLS의 기능을 넓힐 수 있습니다. TLS 1.3에서는 버전 협상도, 키 교환 재료의 전달도 확장으로 하기 때문에, 추가 기능이라기보다 협상의 본체가 되어 있습니다.

확장의 종류도 RFC 8446으로 고정되어 있는 것은 아닙니다. RFC 8446(2018년 8월)이 나온 이후에도 표 1과 같이 확장이 계속 추가되고 있습니다.

| 확장 | 번호 | 추가한 RFC | 하는 일 |
|---|---|---|---|
| `compress_certificate` | 27 | [RFC 8879](https://datatracker.ietf.org/doc/html/rfc8879)(2020년 12월) | 인증서 체인을 압축해서 보내 핸드셰이크의 바이트 수를 줄인다 |
| `quic_transport_parameters` | 57 | [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001)(2021년 5월) | QUIC의 전송 파라미터를 TLS 핸드셰이크에 실어 변조로부터 보호한다 |
| `delegated_credential` | 34 | [RFC 9345](https://datatracker.ietf.org/doc/html/rfc9345)(2023년 7월) | 인증서의 개인키를 넘기지 않고, 수명이 짧은 자격 증명을 산하 서버에 위임한다 |
| `encrypted_client_hello` | `0xfe0d`(10진수로 65037) | [RFC 9849](https://datatracker.ietf.org/doc/html/rfc9849)(2026년 3월) | ClientHello를 통째로 암호화해 `server_name`이 경로상에서 보이지 않게 한다 |

*RFC 8446 이후에 추가된 확장의 예*

## 확장의 데이터 구조

확장의 그릇은 RFC에서 다음과 같이 정의되어 있습니다.

> A number of TLS messages contain tag-length-value encoded extensions structures.
>
> ```c
> struct {
>     ExtensionType extension_type;
>     opaque extension_data<0..2^16-1>;
> } Extension;
> ```
>
> 출처: [RFC 9846 §4.3 Extensions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)

종류와 내용만 가지는 구조입니다. `extension_data<0..2^16-1>`은 Length를 2바이트로 앞에 붙이는 가변 길이 데이터를 나타내므로, 바이트열로 만들면 "종류 2바이트 + Length 2바이트 + 내용"이 됩니다. `Marshal`은 그대로 조립합니다.

`extension_data` 안의 내용의 구조는 확장마다 정해져 있습니다. 이 책이 사용하는 5개의 확장 중 `server_name`은 [RFC 6066 §3](https://datatracker.ietf.org/doc/html/rfc6066#section-3)이, 나머지 4개는 [RFC 9846 §4.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)의 각 절이 정의합니다. 그림 1은 이 페이지에서 구현하는 `server_name` 확장을 예로 들어, ClientHello에 들어가는 20바이트를 나열한 것입니다. 앞의 4바이트는 어떤 확장이든 같은 형태이며, `extension_data` 안에 `server_name` 확장의 구조가 들어갑니다. `extension_data` 안에도 길이 필드가 있어, 길이로 감싸는 형태가 중첩되어 있습니다.

![server_name 확장의 20바이트와 3개의 길이의 중첩](./img/6.svg)

*`server_name` 확장의 바이트열*

## 구현

### 상수 추가하기

확장의 종류와, `signature_algorithms`에서 사용하는 서명 방식의 번호를 `common.go`에 추가합니다.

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

### 구조체 구현하기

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

이것으로 앞 페이지의 컴파일 오류가 해소됩니다.

남은 것은 `extension_data`의 내용을 만드는 함수입니다. 확장의 역할과 정의를 하나씩 확인하면서 작성합니다.

### supported_versions

`supported_versions`는 클라이언트가 지원하는 TLS 버전을 서버에 알리는 확장입니다. 지원하는 버전을 우선순위가 높은 순으로 나열합니다.

TLS 1.2까지는 클라이언트가 `legacy_version`에 해당하는 필드로 지원하는 최고 버전을 알렸습니다. 그러나 모르는 새 버전을 제시받으면 연결을 끊어 버리는 서버가 있어, 새 버전으로의 이행에 걸림돌이 되었습니다. 그래서 TLS 1.3은 `legacy_version`을 TLS 1.2를 나타내는 `0x0303`으로 고정하고, 버전 협상을 `supported_versions` 확장으로 옮겼습니다. TLS 1.3을 지원하지 않는 서버는 알 수 없는 확장을 무시하므로, TLS 1.2 이전 버전으로 통신을 계속할 수 있습니다. `supported_versions` 확장이 없는 ClientHello로는 TLS 1.3을 협상할 수 없습니다.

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
> 출처: [RFC 9846 §4.3.1 Supported Versions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.1)

ClientHello에 넣을 때는 `versions<2..254>`입니다. 상한이 254이므로 길이는 1바이트에 들어가며, 여기서만 `withUint8Length`를 사용합니다. ServerHello에서는 길이가 없는 `selected_version`이 하나 돌아오지만, 그 읽기는 ServerHello 페이지에서 다룹니다.

::: code-group

```go [extensions.go]
func SupportedVersionsExtension() Extension {
	versions := appendUint16(nil, uint16(TLS_VERSION_1_3))
	return Extension{Type: extSupportedVersions, Payload: withUint8Length(versions)}
}
```

:::

### server_name

`server_name`은 접속 대상의 호스트 이름을 서버에 알리는 확장입니다. SNI(Server Name Indication)라고도 부릅니다.

하나의 IP 주소로 여러 웹사이트를 제공하는 경우, 서버는 어느 사이트로 향하는 연결인지 판단해야 합니다.

HTTP에는 접속 대상의 호스트 이름을 알리는 `Host` 헤더가 있지만, HTTP 요청이 전송되는 것은 TLS 연결이 수립된 후입니다. 따라서 TLS 핸드셰이크 중에는 `Host` 헤더를 이용할 수 없습니다.

그래서 클라이언트는 `server_name` 확장을 사용해, TLS 핸드셰이크 단계에서 접속 대상의 호스트 이름을 서버에 알립니다.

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
> 출처: [RFC 6066 §3 Server Name Indication](https://datatracker.ietf.org/doc/html/rfc6066#section-3)

`ServerName`은 "이름의 종류 1바이트 + 호스트 이름"입니다. 종류는 `host_name(0)`밖에 정의되어 있지 않으므로 0을 직접 씁니다. 조립한 `ServerName`을 `ServerNameList`로서 2바이트의 Length로 감쌉니다.

::: code-group

```go [extensions.go]
func ServerNameExtension(name string) Extension {
	entry := append([]byte{0}, withUint16Length([]byte(name))...)
	return Extension{Type: extServerName, Payload: withUint16Length(entry)}
}
```

:::

### signature_algorithms

`signature_algorithms`는 클라이언트가 검증할 수 있는 디지털 서명 방식을 서버에 알리는 확장입니다.

서명과 인증서의 검증에 대해서는 제6장에서 설명합니다. 여기서는 클라이언트가 디지털 서명 검증에 이용할 수 있는 서명 방식을 목록으로 만들어 보내는 것이라고 생각하세요.

구조는 `supported_groups`와 같으며, 지원하는 서명 방식을 여러 개 나열합니다. 서버는 이 정보를 바탕으로 핸드셰이크에서 사용할 서명 방식을 선택합니다.

> ```c
> struct {
>     SignatureScheme supported_signature_algorithms<2..2^16-2>;
> } SignatureSchemeList;
> ```
>
> 출처: [RFC 9846 §4.3.3 Signature Algorithms](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)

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

남은 2개인 `supported_groups`와 `key_share`는 키 교환 방식의 신고와 공개키 그 자체입니다. 어떤 곡선을 고를지, 공개키가 무엇인지라는 이야기와 함께 다뤄야 하므로 다음 페이지에서 한꺼번에 구현합니다.

## 이 페이지에서 작성한 코드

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
