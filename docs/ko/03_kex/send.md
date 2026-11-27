# ClientHello 보내기

앞 페이지까지 ClientHello와 그 확장, 레코드와 핸드셰이크의 구조를 구현했습니다.

이 페이지에서는 이것들을 조합해 `cmd/main.go`를 작성하고, 실제로 ClientHello를 서버로 전송합니다. X25519 키 쌍을 생성하고 ClientHello를 조립해 TCP로 전송한 뒤, 서버에서 돌아온 바이트열을 확인합니다.

## 구현

### ClientHello를 조립해 감싸기

ClientHello를 전송하려면 제2장에서 만든 Handshake와 TLSPlaintext라는 두 틀로 감싸야 합니다.

최종적으로 전송하는 레코드는 다음 구조가 됩니다.

```text
TLSPlaintext(type=22, version, length)
└── Handshake(msg_type=1, length)
    └── ClientHello
```

![전송한 ClientHello의 레코드를 3단으로 나누어 펼친 그림](./img/9.svg)

::: code-group

```go [cmd/main.go]
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"tls13"
)

const (
	serverName = "example.com"
	addr       = "example.com:443"
)

func main() {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var random [32]byte
	rand.Read(random[:])

	ch := tls13.NewClientHello(random, []tls13.Extension{
		tls13.SupportedVersionsExtension(),
		tls13.ServerNameExtension(serverName),
		tls13.SignatureAlgorithmsExtension(),
		tls13.SupportedGroupsExtension(),
		tls13.KeyShareExtension(priv.PublicKey().Bytes()),
	})
	h := tls13.NewHandshake(tls13.TypeClientHello, ch.Marshal())
	rec := tls13.NewTLSPlaintext(tls13.ContentTypeHandshake, h.Marshal())
```

:::

먼저 ClientHello에 필요한 X25519 키 쌍과 32바이트 난수를 생성하고 있습니다.

`NewClientHello`에 넘기는 것은 난수와 확장의 목록입니다. 확장으로는 앞 페이지까지 만든 5개를 지정하고 있습니다. `priv.PublicKey().Bytes()`는 32바이트의 X25519 공개키이며, `key_share` 확장에 담습니다.

ClientHello가 완성되면 안쪽부터 차례로 감싸 나갑니다. `ch.Marshal()`을 `NewHandshake`에 넘기고, 그 결과를 다시 `NewTLSPlaintext`로 감싸기만 하면 됩니다. 각 필드의 길이는 생성자가 계산하므로 여기서 신경 쓸 필요는 없습니다.

### TCP로 보내기

`net.Dial`로 TCP 연결을 수립하고, 조립한 레코드를 바이트열로 변환해 전송합니다.

::: code-group

```go [cmd/main.go]
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	out := rec.Marshal()
	fmt.Printf("--> send %d bytes\n%s\n", len(out), hex.Dump(out))
	if _, err := conn.Write(out); err != nil {
		panic(err)
	}
```

:::

전송하기 전에 `hex.Dump`로 바이트열을 출력하고 있습니다. 지금까지 구현해 온 각 필드가 실제로 어떤 바이트열이 되는지 확인하기 위해서입니다.

### 서버의 응답 읽기

이어서 서버에서 돌아온 레코드를 읽습니다.

읽기에는 제2장에서 만든 `ReadRecord`를 사용합니다. 이 함수는 앞의 5바이트 헤더를 읽고, `length`로 지정된 길이만큼 본체를 읽습니다.

::: code-group

```go [cmd/main.go]
	var raw bytes.Buffer
	r := io.TeeReader(conn, &raw)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	for i := 1; ; i++ {
		if _, err := tls13.ReadRecord(r); err != nil {
			break
		}
		fmt.Printf("<-- record %d: %d bytes\n%s\n", i, raw.Len(), hex.Dump(raw.Bytes()))
		raw.Reset()
	}
}
```

:::

서버에서는 여러 레코드가 돌아오므로 루프로 반복해서 읽습니다.

원래는 핸드셰이크 진행 상황에 따라 읽기를 끝내지만, 이번에는 응답을 확인하기만 하므로 2초의 읽기 기한을 두고, 오류가 발생하면 루프를 빠져나가도록 했습니다.

또한 수신한 바이트열을 그대로 확인할 수 있도록 `io.TeeReader`를 사용해 `raw`에도 복사하고 있습니다. 이번에는 레코드의 내용을 해석하지 않으므로 `ReadRecord`의 반환값은 `_`로 버리고 있습니다.

여기는 ClientHello를 전송하고 응답을 확인하기 위한 임시 구현이므로, 세세한 부분은 크게 신경 쓰지 않고 진행해도 괜찮습니다.

## 실행해서 응답 읽기

구현이 끝났으면 실제로 실행해 봅시다.

서버가 ClientHello를 받아들이면 다음과 같이 ServerHello를 포함한 레코드가 돌아옵니다. 구현에 잘못이 있으면 Alert가 돌아오거나 연결이 끊어지기도 합니다.

```sh
$ go run ./cmd
--> send 147 bytes
00000000  16 03 03 00 8e 01 00 00  8a 03 03 5d 4b 5a eb f0  |...........]KZ..|
00000010  e3 10 8f 70 86 25 40 85  92 d0 04 66 09 ee 4f ab  |...p.%@....f..O.|
00000020  a1 fe ea 47 59 6a 7c d0  c6 ba db 00 00 02 13 01  |...GYj|.........|
00000030  01 00 00 5f 00 2b 00 03  02 03 04 00 00 00 10 00  |..._.+..........|
00000040  0e 00 00 0b 65 78 61 6d  70 6c 65 2e 63 6f 6d 00  |....example.com.|
00000050  0d 00 0e 00 0c 04 03 05  03 08 04 08 05 08 06 04  |................|
00000060  01 00 0a 00 04 00 02 00  1d 00 33 00 26 00 24 00  |..........3.&.$.|
00000070  1d 00 20 34 5b 7b 85 f2  bb f7 47 0a 0a 95 d0 c9  |.. 4[{....G.....|
00000080  ba c3 41 ec 33 5b 4d 25  34 4b 62 13 34 8e 1a 67  |..A.3[M%4Kb.4..g|
00000090  26 e9 0b                                          |&..|

<-- record 1: 95 bytes
00000000  16 03 03 00 5a 02 00 00  56 03 03 d4 0e 06 94 67  |....Z...V......g|
00000010  66 5c ab 77 59 fe 76 d9  9b 54 54 11 fd e7 f1 e2  |f\.wY.v..TT.....|
00000020  ac 20 e1 0a 98 a0 25 10  7a 53 65 00 13 01 00 00  |. ....%.zSe.....|
00000030  2e 00 33 00 24 00 1d 00  20 20 b7 68 d3 6a 40 73  |..3.$...  .h.j@s|
00000040  a4 65 c0 e6 c1 71 93 ba  aa 0e eb 63 3e 23 9d 8e  |.e...q.....c>#..|
00000050  9c a2 7e 32 57 85 86 c8  15 00 2b 00 02 03 04     |..~2W.....+....|

<-- record 2: 6 bytes
00000000  14 03 03 00 01 01                                 |......|

<-- record 3: 3832 bytes
00000000  17 03 03 0e f3 fa 19 e4  48 ec c6 ac d4 ca 48 b6  |........H.....H.|
00000010  1f de 0b 77 0e 5c d6 8b  0e 4f 2d a5 65 46 c4 5f  |...w.\...O-.eF._|
00000020  68 8d ec bb 3a 63 03 54  a9 6b 06 dd 17 b0 95 fd  |h...:c.T.k......|
00000030  ea 64 ef 06 cd 73 ed c4  1c 2a c9 aa 90 e5 44 44  |.d...s...*....DD|
00000040  f2 af 9d 27 81 98 2d 3c  f4 6d 51 31 2b 54 47 eb  |...'..-<.mQ1+TG.|
00000050  22 32 e4 38 d0 58 be 15  fc d7 07 d4 72 0d 07 53  |"2.8.X......r..S|
                   (중략)
00000ef0  85 5c 99 5b 7d eb 3a 26                           |.\.[}.:&|
```

수신한 3개의 레코드를 차례로 살펴봅시다. 첫 1바이트가 레코드의 종류를 나타냅니다.

첫 번째는 `0x16`, handshake입니다. 내용은 ServerHello입니다. 다음 페이지에서 이 메시지의 구조를 자세히 살펴봅니다.

두 번째는 `0x14`, change_cipher_spec입니다. 헤더를 제외하면 내용은 `0x01` 1바이트뿐입니다. change_cipher_spec 레코드는 TLS 1.3 통신을 TLS 1.2와 비슷하게 보이게 하여 오래된 네트워크 장비와의 호환성을 유지하기 위해 보내는 더미 레코드입니다. TLS 1.3에서는 암호화 전환에 쓰이지 않으며, 수신 측은 처리하지 않고 버립니다. 수신 측이 버리는 것은 [RFC 9846 §5](https://datatracker.ietf.org/doc/html/rfc9846#section-5)가, 송신 측이 보내는 조건은 [RFC 9846 §E.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-E.4)가 정하고 있습니다.

세 번째는 `0x17`, application_data입니다. 다만 내용은 아직 애플리케이션 데이터가 아닙니다. EncryptedExtensions, Certificate, CertificateVerify, Finished 등 ServerHello에 이어지는 핸드셰이크 메시지가 암호화되어 들어 있습니다.

TLS 1.3에서는 암호화된 레코드의 바깥쪽 종류가 `0x17`(application_data)이 됩니다. 실제 메시지의 종류도 암호화되므로, 바깥쪽 헤더만 봐서는 무엇이 들어 있는지 알 수 없습니다.

현시점에서는 ServerHello를 해석하지 않았고, 서버의 공개키도 꺼내지 않았습니다.

다음 페이지에서는 ServerHello를 읽어 공유 비밀을 계산합니다. 그리고 제4장에서 암호 키를 유도하고, 제5장에서 암호화된 레코드를 복호화합니다.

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
└── extensions.go
```

```go [cmd/main.go]
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"

	"tls13"
)

const (
	serverName = "example.com"
	addr       = "example.com:443"
)

func main() {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var random [32]byte
	rand.Read(random[:])

	ch := tls13.NewClientHello(random, []tls13.Extension{
		tls13.SupportedVersionsExtension(),
		tls13.ServerNameExtension(serverName),
		tls13.SignatureAlgorithmsExtension(),
		tls13.SupportedGroupsExtension(),
		tls13.KeyShareExtension(priv.PublicKey().Bytes()),
	})
	h := tls13.NewHandshake(tls13.TypeClientHello, ch.Marshal())
	rec := tls13.NewTLSPlaintext(tls13.ContentTypeHandshake, h.Marshal())

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	out := rec.Marshal()
	fmt.Printf("--> send %d bytes\n%s\n", len(out), hex.Dump(out))
	if _, err := conn.Write(out); err != nil {
		panic(err)
	}

	var raw bytes.Buffer
	r := io.TeeReader(conn, &raw)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	for i := 1; ; i++ {
		if _, err := tls13.ReadRecord(r); err != nil {
			break
		}
		fmt.Printf("<-- record %d: %d bytes\n%s\n", i, raw.Len(), hex.Dump(raw.Bytes()))
		raw.Reset()
	}
}
```

:::
