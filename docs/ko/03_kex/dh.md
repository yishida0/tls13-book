# 키 배송 문제와 키 교환

## key_share 확장과 supported_groups 확장의 역할

앞 페이지에서 남겨 둔 `supported_groups`와 `key_share`는 둘 다 키 교환을 위한 확장입니다.

이 페이지에서는 이 키 교환에 대해 설명합니다. 이미 알고 있는 분은 [구현](#구현)으로 건너뛰어도 문제없습니다.

## 키 배송 문제

먼저, TLS에서는 통신의 암호화에 대칭키 암호 방식을 이용합니다.

![메시지와 요소 기술의 대응](./img/1.svg)

대칭키 암호 방식으로 암호화하려면 양쪽이 같은 키를 가지고 있어야 합니다. 그런데 그 키를 어떻게 상대와 공유할까요? 여기에는 두 가지 문제가 있습니다.

- TLS 통신은 서로 "처음 뵙겠습니다"인 상태에서 시작하는 경우가 많아, 미리 키를 공유해 두기 어렵다
- 통신로는 안전하지 않으므로, 키를 그대로 보내는 단순한 공유는 안 된다

키를 보내는 경로가 안전하지 않아서 암호화하고 싶은데, 암호화하려면 키를 보내야 합니다. 이 닭과 달걀의 문제를 키 배송 문제라고 부릅니다.

![평문으로 보낸 키를 도청자가 엿보는 모습](./img/5.svg)

## 키 교환

키 배송 문제를 해결하는 구조가 키 교환입니다. 키 교환은 도청될 가능성이 있는 통신로밖에 없어도, 양쪽만 아는 비밀 값을 가질 수 있게 하는 구조입니다.

::: info 공유 비밀과 대칭키
이 책에서는 키 교환으로 공유하는 비밀 값을 공유 비밀, 통신의 암호화에 쓰는 키를 대칭키라고 구별해서 부릅니다. 공유 비밀은 대칭키의 재료가 되는 값이며, [RFC 9846 §7.4](https://datatracker.ietf.org/doc/html/rfc9846#section-7.4)의 shared secret에 해당합니다.
:::

이 절에서는 키 교환 방법을 두 가지 설명합니다. 첫 번째는 공유 비밀을 암호화해서 보내는 방법입니다. TLS 1.2까지는 이 방법에 해당하는 RSA 키 교환이 쓰였습니다. 두 번째는 공유 비밀을 보내지 않고 양쪽이 계산으로 유도하는 방법이며, TLS 1.3은 이 방법을 사용합니다.

### 공유 비밀을 암호화해서 보내는 방법

공개키 암호로 공유 비밀을 보내는 방법의 대표가 TLS 1.2까지 널리 쓰였던 RSA 키 교환입니다. 그림 1과 같이 서버는 먼저 자신의 공개키를 클라이언트에 보냅니다. 클라이언트는 공유 비밀로 삼을 값을 만들고, 서버의 공개키로 암호화해서 돌려보냅니다. 서버는 자신만 가진 개인키로 공유 비밀을 복호화합니다. 공개키로 암호화한 공유 비밀은 대응하는 개인키로만 복호화할 수 있으므로, 경로상의 도청자는 공유 비밀을 알 수 없습니다.

![RSA 키 교환의 흐름](./img/4.svg)

*RSA 키 교환의 흐름*

TLS 1.3은 RSA 키 교환을 폐지했습니다.

> Static RSA and Diffie-Hellman cipher suites have been removed; all public-key based key exchange mechanisms now provide forward secrecy.
> <br><br>
> 번역) 정적 RSA 및 정적 디피-헬만 암호 스위트는 삭제되었다. 공개키에 기반한 키 교환 방식은 모두 전방 비밀성을 제공하는 것이 되었다.
>
> 출처: [RFC 9846 §1.3 Major Differences from TLS 1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-1.3)

전방 비밀성은 오래 사용하는 개인키가 장래에 유출되더라도 공격자가 과거의 통신을 복호화할 수 없는 성질입니다. RSA 키 교환에는 전방 비밀성이 없습니다. RSA 키 교환에서는 공유 비밀이 서버의 장기 개인키로 복호화할 수 있는 형태로 경로를 흐르므로, 통신을 기록해 둔 공격자는 나중에 서버의 개인키를 손에 넣으면 과거의 통신을 모두 복호화할 수 있게 됩니다.

전방 비밀성은 [칼럼: 전방 비밀성](/ko/09_column/forward-secrecy)에 정리해 두었습니다.

### 공유 비밀을 계산으로 유도하는 방법

TLS 1.3의 키 교환은 디피-헬만 키 공유를 토대로 합니다. 여기서는 원형인 디피-헬만 키 공유를 설명하고, TLS 1.3이 실제로 사용하는 방식은 [다음 절](#타원-곡선-dh와-ecdhe)에서 설명합니다.

DH(Diffie-Hellman: 디피-헬만) 키 공유는 공개해도 되는 값만 서로 보내고, 양쪽이 각자의 계산으로 같은 공유 비밀을 유도하는 방식입니다. 공유 비밀 그 자체를 보내지 않고 상대와 같은 공유 비밀을 가진다는 발상은 1976년에 휫필드 디피와 마틴 헬만이 논문 "New Directions in Cryptography"[^dh1976]에서 제시했습니다.

그림 2와 같이 클라이언트와 서버는 각각 개인키와 공개키를 만듭니다. 클라이언트는 계산에 쓰는 공개 값과 자신의 공개키를 서버에 보내고, 서버는 자신의 공개키를 클라이언트에 보냅니다. 양쪽은 받은 상대의 공개키와 자신의 개인키로부터 같은 공유 비밀을 계산합니다.

![디피-헬만 키 공유의 개념](./img/2.svg)

*디피-헬만 키 공유의 개념도*

절차를 수식으로 따라가면 그림 3과 같습니다. 클라이언트가 계산하는 B<sup>a</sup> mod p와 서버가 계산하는 A<sup>b</sup> mod p는 둘 다 g<sup>ab</sup> mod p와 같아지므로, 양쪽은 같은 공유 비밀 K를 얻을 수 있습니다.

![DH 키 공유의 단계](./img/3.svg)

*디피-헬만 키 공유의 계산 절차*

DH 키 공유에서는 공유 비밀 그 자체가 경로를 흐르지 않으므로, 도청자가 통신을 모두 보더라도 공유 비밀은 알 수 없습니다. 또한 양쪽이 값을 가져와 공유 비밀을 유도하므로, RSA 키 교환처럼 한쪽이 정한 값을 상대에게 넘기는 형태가 되지 않습니다.

::: warning DH 키 공유만으로는 통신 상대를 확인할 수 없다
DH 키 공유만으로는 받은 공개키가 정말 통신 상대의 것인지 확인할 수 없습니다. TLS는 통신 상대가 진짜인지를 인증서와 서명으로 따로 확인합니다.
:::

## 타원 곡선 DH와 ECDHE

DH와 같은 발상을 타원 곡선이라는 수학 위에서 수행하는 것이 타원 곡선 DH(ECDH)입니다. 짧은 키로 높은 강도를 실현할 수 있어, 현대의 TLS에서는 이쪽이 쓰입니다.

그 ECDH에서 키 쌍을 연결마다 새로 만들어 쓰고 버리는 것이 ECDHE입니다. 끝의 E는 ephemeral(일시적)이라는 뜻입니다. 연결마다 키 쌍을 버리면 복호화에 필요한 개인키가 연결 종료 후에 남지 않으므로 [전방 비밀성](/ko/09_column/forward-secrecy)을 얻을 수 있습니다. 전방 비밀성을 얻을 수 있다는 점이, TLS 1.3이 공개키 기반 키 교환으로 일시적인 키를 쓰는 (EC)DHE만 남긴 이유입니다.

TLS 1.3에서는 ECDHE에 의한 키 교환이 표준입니다. 사용할 수 있는 키 교환 방식은 Named Group이라고 불리며, [RFC 9846 §4.3.7](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)의 `NamedGroup`에 정의되어 있습니다. 타원 곡선을 쓰는 ECDHE와 유한체 위의 DH, 두 종류로 나뉩니다.

RFC 발행 후에 추가된 것도 있으며, 최신 목록은 [IANA 레지스트리](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)에 있습니다. ECDHE와 내양자 KEM을 조합한 X25519MLKEM768 같은 하이브리드 방식은 그쪽에 실려 있습니다.

| Named Group | 종류 | 비고 |
|---|---|---|
| X25519 | 타원 곡선 | 현재 가장 일반적 |
| secp256r1(P-256) | 타원 곡선 | NIST 표준 곡선 |
| X448 | 타원 곡선 | X25519보다 강도가 높지만 이용 사례는 적다 |
| ffdhe2048~8192 | 유한체 DH | ECDHE가 아닌 DH 방식 |
| X25519MLKEM768 등 | 하이브리드 | ECDHE + 내양자 KEM |

*TLS 1.3에서 사용할 수 있는 주요 Named Group*

이 책에서는 표 1 중에서 X25519를 고릅니다. X25519는 많은 TLS 구현이 지원하는 타원 곡선이며, [RFC 8447](https://datatracker.ietf.org/doc/html/rfc8447)이 레지스트리에 추가한 Recommended 열에서도 `Y`가 붙어 있습니다. 표 1의 X25519MLKEM768도 X25519에 ML-KEM을 조합한 방식입니다.

## 구현

키 교환에 필요한 정보를 ClientHello에 싣기 위해, 이 페이지에서는 `supported_groups`와 `key_share` 두 확장을 구현합니다. 클라이언트는 첫 번째 확장으로 지원하는 방식을 신고하고, 두 번째 확장에 고른 방식의 공개키를 넣습니다.

공유 비밀을 계산하려면 ClientHello를 보낸 후 돌아온 ServerHello에서 서버의 공개키를 꺼내야 하므로, 유도는 다음 페이지 이후에 합니다.

### supported_groups 확장

`supported_groups`는 지원하는 키 교환 방식을 서버에 신고하는 확장입니다. 표 1 중 이 책이 지원하는 것은 X25519뿐이므로 그것 하나를 넣습니다.

먼저 `NamedGroup` 상수를 `common.go`에 추가합니다.

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7
type NamedGroup uint16

const X25519 NamedGroup = 0x001d
```

:::

확장의 내용은 RFC에서 다음과 같이 정의되어 있습니다.

> ```rust
> struct {
>     NamedGroup named_group_list<2..2^16-1>;
> } NamedGroupList;
> ```
>
> 출처: [RFC 9846 §4.3.7 Supported Groups](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)

`NamedGroup`을 나열하고 2바이트 길이로 감싸기만 하면 됩니다.

::: code-group

```go [extensions.go]
func SupportedGroupsExtension() Extension {
	groups := appendUint16(nil, uint16(X25519))
	return Extension{Type: extSupportedGroups, Payload: withUint16Length(groups)}
}
```

:::

여기에 나열하는 것은 어디까지나 "사용할 수 있는 방식"의 목록입니다. 그중 어느 것의 공개키를 실제로 보낼지는 다음의 `key_share`에서 지정합니다.

### key_share 확장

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
> 출처: [RFC 9846 §4.3.8 Key Share](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.8)

`key_exchange`에 들어가는 것은 32바이트의 X25519 공개키입니다. 키 쌍의 생성은 ClientHello를 조립하는 `main` 쪽에서 하므로, 이 함수는 공개키를 인자 `publicKey`로 받습니다. `KeyShareEntry`가 "그룹 2바이트 + 공개키", `KeyShareClientHello`가 그 엔트리의 나열입니다. 길이 접두사가 이중이 되는 것은 이 때문이며, 안쪽의 `withUint16Length(publicKey)`가 공개키의 길이, 바깥쪽이 `client_shares`의 길이입니다.

::: code-group

```go [extensions.go]
func KeyShareExtension(publicKey []byte) Extension {
	entry := appendUint16(nil, uint16(X25519))
	entry = append(entry, withUint16Length(publicKey)...)
	return Extension{Type: extKeyShare, Payload: withUint16Length(entry)}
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
