# 암호화된 레코드에서 메시지 꺼내기

ServerHello 다음에 서버는 EncryptedExtensions, Certificate, CertificateVerify, Finished의 네 가지 핸드셰이크 메시지를 암호화된 레코드에 담아 보냅니다. 이 페이지에서는 클라이언트가 암호화된 레코드를 읽어 복호화하고, 그 안에서 핸드셰이크 메시지를 하나씩 꺼내는 처리를 `conn.go`에 작성합니다.

## 암호화된 레코드와 핸드셰이크 메시지

클라이언트는 서버가 보내는 핸드셰이크 메시지를 하나씩 받아, 내용을 확인하면서 핸드셰이크를 진행합니다. 다만 통신로를 흐르는 데이터는 암호화된 레코드에 들어 있습니다. 그래서 레코드를 읽어 복호화하고, 핸드셰이크 메시지를 꺼내는 처리가 필요합니다.

복호화한 레코드에서 메시지를 꺼낼 때 문제가 되는 것은, 레코드의 경계와 핸드셰이크 메시지의 경계가 일치하지 않는다는 점입니다. [RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)은 하나의 레코드에 여러 메시지를 넣는 것도, 하나의 메시지를 여러 레코드로 나누는 것도 허용합니다.

### 레코드 크기의 상한

[RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)은 레코드 하나에 넣을 수 있는 평문의 길이를 2<sup>14</sup>바이트(16,384바이트)까지로 정하고 있습니다. 한편 핸드셰이크 메시지 본체의 길이는 헤더의 3바이트로 나타내므로, 최대 2<sup>24</sup> − 1바이트(16,777,215바이트)까지 쓸 수 있습니다. 서버의 인증서와 중간 인증서를 나열해 보내는 Certificate는 16,384바이트를 넘을 수 있습니다. 그럴 때 서버는 Certificate를 두 개 이상의 레코드로 나누어 보냅니다. 그림 1은 20,000바이트의 Certificate를 두 레코드로 나누어 보내는 예입니다. 색을 칠한 두 상자가 하나의 Certificate입니다.

![Certificate가 두 레코드에 걸치는 예. 레코드 2는 Certificate의 뒷부분부터 시작하며, 앞에 핸드셰이크 헤더가 없다](./img/10.svg)

*Certificate가 두 레코드에 걸치는 예*

레코드 2의 앞에는 핸드셰이크 메시지의 헤더가 없고, Certificate의 중간부터 시작합니다. 암호화와 인증 태그 검증은 레코드 단위로 수행하므로, 클라이언트는 완전한 레코드를 읽은 뒤에 복호화합니다. 한편 복호화한 레코드 안에는 핸드셰이크 메시지의 일부만 들어 있는 경우가 있습니다.

## 구현

### 만들 것의 전체 구조

레코드를 읽는 `ReadRecord`, 복호화하는 `decrypt`, 핸드셰이크 메시지를 파싱하는 `UnmarshalHandshake`는 이미 구현했습니다. 이 페이지에서는 이들을 조합해 수신 처리를 두 단계로 나눕니다. `readAndDecryptRecord`는 레코드를 하나 읽어 복호화하고, `readHandshake`는 복호화한 데이터를 버퍼에 쌓아 핸드셰이크 메시지를 하나씩 잘라냅니다. 둘 다 TCP 연결과 수신 상태를 다루므로 `Conn` 구조체의 메서드로 만듭니다.

그림 2는 이 페이지에서 만드는 메서드와 이미 있는 함수의 관계를 나타낸 것입니다. 테두리로 둘러싼 두 개가 이 페이지에서 만드는 `Conn`의 메서드이고, 회색 세 개가 이미 있는 함수입니다. 실선 화살표는 데이터가 전달되는 방향을, 점선 화살표는 어떤 메서드가 어떤 함수를 호출하는지를 나타냅니다.

```mermaid
flowchart BT
    TCP["TCP 연결"] -->|바이트열| RR["ReadRecord(record.go)<br/>레코드를 하나 읽는다"]
    RR -->|레코드| RDR

    subgraph Conn["Conn(conn.go)"]
        RDR["readAndDecryptRecord<br/>키가 있으면 복호화한다"] -->|복호화한 레코드| RH["readHandshake<br/>메시지를 하나 잘라낸다"]
    end

    RH -->|메시지| HS["핸드셰이크 처리"]

    HS -.->|호출| RH
    RH -.->|호출| RDR
    RDR -.->|호출| RR
    RDR -.->|호출| DEC["decrypt(record_protection.go)<br/>AEAD로 복호화한다"]
    RH -.->|호출| UH["UnmarshalHandshake(handshake.go)<br/>메시지를 파싱한다"]
    classDef existing fill:#f3f3f3,stroke:#999,color:#555
    class RR,DEC,UH existing
```

*수신한 바이트열이 핸드셰이크 메시지가 되기까지*

### 연결을 나타내는 구조체

`conn.go`를 만들고, TLS 연결을 나타내는 `Conn` 구조체를 정의합니다.

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}
```

:::

`conn` 필드에는 TCP 연결을, `handshakeBuf` 필드에는 아직 잘라내지 않은 핸드셰이크 메시지의 바이트열을 저장합니다.

`in` 필드에는 서버가 보낸 레코드를 복호화하는 데 사용할 `recordProtection`을 넣습니다. `recordProtection`은 서버가 보내는 레코드용 키와 iv, 시퀀스 번호를 가지고, `decrypt` 메서드로 레코드를 하나 복호화합니다. 다만 키의 바탕이 되는 `server_handshake_traffic_secret`은 ServerHello를 받기 전에는 유도할 수 없습니다. 그래서 `Conn`은 `in` 필드가 `nil`인 상태로 만듭니다. 핸드셰이크 처리는 `server_handshake_traffic_secret`을 유도한 시점에, `newRecordProtection`으로 만든 `recordProtection`을 `in` 필드에 넣습니다. 즉 `in` 필드가 `nil`인지 아닌지로 레코드를 복호화하는 단계에 들어섰는지를 판별할 수 있습니다.

### 레코드를 하나 읽어 복호화하기

`readAndDecryptRecord`는 레코드를 하나 읽고, 키가 있으면 복호화해 `TLSPlaintext`로 반환합니다.

::: code-group

```go [conn.go]
func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}
```

:::

이 책에서는 오래된 중계 기기와의 호환성을 위해 보내지는 change_cipher_spec 레코드를 건너뜁니다. `in` 필드가 `nil`일 때는 아직 키가 없으므로, 읽은 레코드를 그대로 반환합니다. 키가 있을 때는 `decrypt`로 복호화하고, TLSInnerPlaintext에 들어 있던 실제 종류와 내용으로 `TLSPlaintext`를 다시 만듭니다. 키가 있는데 평문 레코드가 도착하면 오류로 처리합니다.

### 핸드셰이크 메시지 잘라내기

`readHandshake`는 핸드셰이크 메시지를 하나 꺼내, 파싱한 `Handshake`와 transcript에 쌓기 위한 바이트열 `raw`를 반환합니다.

::: code-group

```go [conn.go]
func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}
```

:::

핸드셰이크 메시지의 헤더는 1바이트의 종류와 3바이트의 본체 길이로 이루어진 4바이트입니다. `hasCompleteHandshake`는 헤더가 나타내는 본체 길이를 사용해, 버퍼 앞부분에 메시지 전체가 갖추어져 있는지 확인합니다. `readHandshake`는 다음 순서로 처리합니다.

1. `hasCompleteHandshake`로 `handshakeBuf`에 메시지 전체가 갖추어져 있는지 확인합니다. 갖추어져 있으면 4로 진행합니다.
2. `readAndDecryptRecord`로 레코드를 하나 읽고, 키가 있으면 복호화합니다. 종류가 handshake가 아니면 오류를 반환합니다.
3. 레코드의 내용을 `handshakeBuf`의 끝에 추가하고 1로 돌아갑니다.
4. `handshakeBuf`의 앞에서 `n`바이트를 `raw`로 잘라내고, 그 부분을 버퍼에서 제거합니다.
5. `UnmarshalHandshake`로 `raw`를 파싱하고, `msg`와 `raw`를 반환합니다.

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
├── conn.go
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [conn.go]
package tls13

import (
	"fmt"
	"net"
)

type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}

func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}

func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}
```

:::
