# 인증 암호

이 페이지에서는 암호문의 변조를 탐지하는 구조와, TLS 1.3이 레코드 보호에 사용하는 인증 암호(AEAD)를 다룹니다.

## 변조 문제

암호화를 통해 데이터의 내용을 제3자가 읽지 못하게 할 수 있습니다. 그러나 암호화만으로는 데이터가 도중에 바뀌지 않았다는 것까지는 보장할 수 없습니다.

예를 들어 스트림 암호에서 암호문은 평문과 키 스트림의 XOR입니다. 공격자가 평문의 어떤 위치의 값을 알고 있다면, 암호문의 대응하는 비트를 반전시켜 복호화 후의 평문을 원하는 값으로 바꿀 수 있습니다. 공격자는 키를 몰라도 이렇게 바꿀 수 있으며, 수신자는 복호화한 평문을 보더라도 바뀌었다는 것을 알아차릴 수 없습니다.

변조를 탐지하려면 암호화뿐만 아니라, 수신한 데이터가 송신 시점 그대로인지 확인하는 구조가 필요합니다. 송신자와 수신자가 공유하는 비밀키를 사용하면, 제3자가 올바르게 만들기 어려운 검사용 값을 데이터에 붙일 수 있습니다.

## 메시지 인증 코드(MAC)

공유하고 있는 키를 사용해 데이터에 검사용 값을 붙이는 구조가 MAC(Message Authentication Code: 메시지 인증 코드)입니다. 그림 1은 MAC을 사용해 변조를 탐지하는 흐름입니다.

![송신자와 수신자가 같은 키로 MAC 값을 계산하고 비교하는 흐름](./img/7.svg)

*MAC에 의한 변조 탐지*

송신자는 메시지와 키로 MAC 값을 계산하고, 메시지에 붙여 보냅니다. 수신자는 도착한 메시지와 같은 키로 MAC 값을 다시 계산하고, 도착한 MAC 값과 비교합니다. 메시지가 바뀌었다면 보통은 MAC 값이 일치하지 않으므로 변조를 탐지할 수 있습니다. 공격자는 키를 모르기 때문에, 바꾼 메시지에 대한 올바른 MAC 값을 만드는 것은 계산상 어렵습니다.

MAC은 특정 알고리즘의 이름이 아니라, 키를 사용해 메시지를 인증하는 구조의 총칭입니다. 표 1은 표준화된 대표적인 MAC과 그 사용 사례입니다.

| MAC | 정의한 문서 | 사용 사례 |
|---|---|---|
| HMAC | [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104) | TLS 1.2와 TLS 1.3, SSH, IPsec, JWT의 `HS256`, AWS API 요청의 서명 |
| KMAC | [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | SHA-3를 사용하는 시스템용으로 표준화되었지만 사용 예는 아직 적다 |
| CMAC | [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final), [RFC 4493](https://datatracker.ietf.org/doc/html/rfc4493) | LTE와 5G 통신의 무결성 보호, Bluetooth Low Energy의 페어링, IPsec |
| GMAC | [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | IPsec이나 MACsec에서 암호화 없이 인증만 하는 설정 |
| Poly1305 | [RFC 8439 §2.5](https://datatracker.ietf.org/doc/html/rfc8439#section-2.5) | ChaCha20-Poly1305의 일부로서 TLS 1.2와 TLS 1.3, SSH, WireGuard |

*표준화된 대표적인 MAC*

### 단순한 해시값을 사용한 검증은 위험

소프트웨어 배포에서는 배포처가 파일의 해시값을 체크섬으로 공개하고, 사용자가 다운로드한 파일의 해시값과 비교해 변조되지 않았는지 확인하는 경우가 있습니다. 이 방법으로 변조를 탐지하려면 공개된 체크섬 자체를 신뢰할 수 있어야 합니다. 예를 들어 공격자가 배포 파일을 바꿀 수 있더라도, 신뢰할 수 있는 다른 경로로 입수한 체크섬은 바꿀 수 없는 상황이라면 둘을 비교하는 것이 도움이 됩니다.

반면 보호되지 않은 통신로에서 메시지와 함께 해시값을 보내기만 해서는 변조를 탐지할 수 없습니다. 공격자는 메시지를 바꾼 뒤, 바꾼 메시지의 해시값을 계산해 다시 붙일 수 있으므로 수신자는 변조를 알아차릴 수 없습니다. 해시 함수에는 키가 없어서 누구나 같은 값을 계산할 수 있기 때문입니다. MAC은 송신자와 수신자만 아는 키를 입력에 추가해, 공격자가 올바른 MAC 값을 만들 수 없도록 합니다.

## 인증 암호(AEAD)

암호화와 변조 탐지를 하나로 묶어 수행하는 구조가 AEAD(Authenticated Encryption with Associated Data: 인증 암호)입니다.

AEAD는 암호화에 더해 인증 태그를 생성하고, 데이터가 변조되지 않았는지 검증합니다. 인증 태그는 MAC 값에 해당하는 역할을 합니다. 그림 2는 AEAD에 의한 암호화와 검증의 흐름입니다.

![송신자가 키와 nonce로 평문을 암호화하고, 암호문과 AAD로 인증 태그를 계산해 보내며, 수신자가 같은 계산을 해서 인증 태그를 비교하는 흐름](./img/8.svg)

*AEAD에 의한 암호화와 검증의 흐름*

송신자는 키와 nonce를 사용해 평문을 암호화합니다. 이어서 송신자는 키와 nonce, 암호문, AAD(Additional Authenticated Data: 추가 인증 데이터)로 인증 태그를 계산하고, 암호문에 붙여 보냅니다. 수신자는 키와 nonce, 도착한 암호문, AAD를 사용해 인증 태그를 검증합니다. 인증 태그 계산에 암호문을 사용할지 평문을 사용할지는 알고리즘에 따라 다릅니다. AES-GCM과 ChaCha20-Poly1305는 그림 2와 같이 암호문으로 인증 태그를 계산합니다.

AEAD의 입출력은 [RFC 5116 §2](https://datatracker.ietf.org/doc/html/rfc5116#section-2)에 정의되어 있습니다. RFC 5116은 AEAD의 처리로 인증 암호화와 인증 복호화의 두 가지를 정의합니다. 인증 암호화의 입력은 표 2의 네 가지입니다. AAD는 암호화되지 않고 인증 태그 계산에만 사용됩니다.

| 입력 | 의미 |
|---|---|
| 키 | 송신자와 수신자가 공유하는 비밀 키 |
| nonce | 같은 키로는 두 번 다시 사용하지 않는 값. 비밀로 하지 않아도 된다 |
| 평문 | 암호화할 데이터 |
| AAD | 암호화는 하지 않지만 변조 탐지의 대상으로 삼는 데이터. 비밀로 하지 않아도 된다 |

*AEAD 인증 암호화의 입력*

MAC과 마찬가지로 AEAD도 특정 알고리즘의 이름이 아닙니다. AEAD는 RFC 5116의 입출력을 가지며, 암호화와 변조 탐지를 동시에 수행하는 알고리즘의 총칭입니다. AES-GCM이나 ChaCha20-Poly1305 같은 알고리즘이 AEAD에 해당합니다.

## TLS 1.3과 AEAD

TLS 1.3에서는 암호화와 변조 탐지에 AEAD를 사용하는 것이 필수입니다([RFC 9846 §5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)). TLS 1.3에서 정의된 암호 스위트는 표 3의 다섯 가지입니다([RFC 9846 §B.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4)).

| 암호 스위트 | AEAD 알고리즘 | 암호 방식 | 인증(MAC) |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` | AES-128-GCM | AES-128(CTR 모드) | GHASH(GCM) |
| `TLS_AES_256_GCM_SHA384` | AES-256-GCM | AES-256(CTR 모드) | GHASH(GCM) |
| `TLS_CHACHA20_POLY1305_SHA256` | ChaCha20-Poly1305 | ChaCha20 | Poly1305 |
| `TLS_AES_128_CCM_SHA256` | AES-128-CCM | AES-128(CTR 모드) | CBC-MAC(CCM) |
| `TLS_AES_128_CCM_8_SHA256` | AES-128-CCM(인증 태그 8바이트) | AES-128(CTR 모드) | CBC-MAC(CCM) |

*TLS 1.3에서 정의된 암호 스위트*

[RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1)은 TLS 1.3을 지원하는 애플리케이션에 `TLS_AES_128_GCM_SHA256`의 구현을 필수로, `TLS_AES_256_GCM_SHA384`와 `TLS_CHACHA20_POLY1305_SHA256`의 구현을 권장으로 정하고 있습니다. 이 책에서는 `TLS_AES_128_GCM_SHA256`을 사용할 수 있게 합니다.

## 구현

키를 받아 AES-GCM의 `cipher.AEAD`를 반환하는 `newAESGCM`을 `aead.go`에 작성합니다. Go에서 AES-GCM을 사용하려면 표준 라이브러리의 `crypto/aes`와 `crypto/cipher`를 조합합니다.

1. `crypto/aes`의 `aes.NewCipher`로 키에서 AES 블록 암호를 만든다.
2. `crypto/cipher`의 `cipher.NewGCM`으로 AES 블록 암호를 GCM 모드로 감싼다.

`cipher.NewGCM`이 반환하는 `cipher.AEAD`는 인증 암호화와 인증 복호화를 수행하는 인터페이스입니다. `cipher.AEAD`의 메서드 사용법은 [레코드의 암호화와 복호화](/ko/05_aead/protection)에서 다룹니다.

::: code-group

```go [aead.go]
package tls13

import (
	"crypto/aes"
	"crypto/cipher"
)

func newAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}
```

:::

이 책에서는 올바른 길이의 키를 내부에서 생성해 넘기므로, `aes.NewCipher`와 `cipher.NewGCM`의 오류는 `panic`으로 처리합니다. 일반적인 입력을 받는 구현에서는 오류를 호출자에게 반환하는 설계도 필요합니다.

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
└── server_hello.go
```

```go [aead.go]
package tls13

import (
	"crypto/aes"
	"crypto/cipher"
)

func newAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}
```

:::
