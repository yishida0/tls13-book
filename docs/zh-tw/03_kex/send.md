# 傳送ClientHello

到前一頁為止，我們已經實作了ClientHello與其擴充，以及記錄與交握的結構。

本頁將組合這些內容撰寫`cmd/main.go`，實際將ClientHello傳送給伺服器。我們會產生X25519的金鑰對，組裝ClientHello並透過TCP傳送，然後確認伺服器回傳的位元組序列。

## 實作

### 組裝並包裝ClientHello

要傳送ClientHello，必須以第2章製作的Handshake與TLSPlaintext這2層外框包裝。

最終要傳送的記錄是下面的結構。

```text
TLSPlaintext（type=22, version, length）
└── Handshake（msg_type=1, length）
    └── ClientHello
```

![將傳送的ClientHello記錄分成3層展開的圖](./img/9.svg)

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

首先，產生ClientHello所需的X25519金鑰對與32位元組的亂數。

傳給`NewClientHello`的是亂數與擴充的清單。擴充指定的是到前一頁為止製作的5個。`priv.PublicKey().Bytes()`是32位元組的X25519公開金鑰，會放進`key_share`擴充。

ClientHello完成後，由內而外依序包裝。只要將`ch.Marshal()`傳給`NewHandshake`，再把結果以`NewTLSPlaintext`包起來即可。各欄位的長度由建構函式計算，因此這裡不需要特別留意。

### 透過TCP傳送

以`net.Dial`建立TCP連線，將組好的記錄轉換成位元組序列後傳送。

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

傳送之前先以`hex.Dump`顯示位元組序列。這是為了確認至今實作的各欄位，實際上變成了什麼樣的位元組序列。

### 讀取伺服器的回應

接著，讀取伺服器回傳的記錄。

讀取時使用第2章製作的`ReadRecord`。這個函式會讀取開頭5位元組的標頭，再依`length`指定的長度讀取本體。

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

伺服器會回傳多筆記錄，因此以迴圈重複讀取。

原本應該依交握的進度決定何時結束讀取，但這次只是要確認回應，因此設定了2秒的讀取期限，發生錯誤時就跳出迴圈。

此外，為了能直接確認收到的位元組序列，使用`io.TeeReader`將資料也複製到`raw`。這次不解析記錄的內容，因此`ReadRecord`的回傳值以`_`捨棄。

這裡是為了傳送ClientHello並確認回應而寫的暫時性實作，細節不必太在意，繼續往下進行即可。

## 執行並讀取回應

實作完成後，實際執行看看吧。

伺服器接受ClientHello後，會像下面這樣回傳包含ServerHello的記錄。如果實作有誤，可能會收到Alert，或是連線被切斷。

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
                   （中間省略）
00000ef0  85 5c 99 5b 7d eb 3a 26                           |.\.[}.:&|
```

依序來看收到的3筆記錄吧。開頭的1位元組表示記錄的種別。

第1筆是`0x16`，也就是handshake。內容是ServerHello。下一頁會詳細檢視這個訊息的結構。

第2筆是`0x14`，也就是change_cipher_spec。除去標頭後，內容只有`0x01`這1個位元組。change_cipher_spec記錄是為了讓TLS 1.3的通訊看起來像TLS 1.2、維持與舊網路設備的相容性而傳送的虛設記錄。在TLS 1.3中它不會用於切換加密，接收端不做處理直接捨棄。接收端要捨棄這點由[RFC 9846 §5](https://datatracker.ietf.org/doc/html/rfc9846#section-5)規定，傳送端傳送的條件則由[RFC 9846 §E.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-E.4)規定。

第3筆是`0x17`，也就是application_data。不過，內容還不是應用程式資料。裡面裝的是EncryptedExtensions、Certificate、CertificateVerify、Finished等接在ServerHello之後、經過加密的交握訊息。

在TLS 1.3中，加密記錄外側的種別為`0x17`（application_data）。實際訊息的種別也會被加密，因此只看外側的標頭，無法得知裡面裝的是什麼。

目前還沒有解析ServerHello，也還沒有取出伺服器的公開金鑰。

下一頁會讀取ServerHello並計算共享秘密。接著在第4章衍生加密金鑰，在第5章解密加密的記錄。

## 本頁撰寫的程式碼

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
