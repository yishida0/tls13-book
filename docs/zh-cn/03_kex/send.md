# 发送ClientHello

到上一页为止，我们已经实现了ClientHello及其扩展，以及记录和握手的结构。

本页将把这些组合起来编写`cmd/main.go`，实际向服务器发送ClientHello。生成X25519的密钥对，组装ClientHello并通过TCP发送，然后查看服务器返回的字节序列。

## 实现

### 组装并包装ClientHello

要发送ClientHello，需要用第2章编写的Handshake和TLSPlaintext这两层框架把它包装起来。

最终发送的记录是如下结构。

```text
TLSPlaintext（type=22, version, length）
└── Handshake（msg_type=1, length）
    └── ClientHello
```

![将发送的ClientHello记录分三层展开的图](./img/9.svg)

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

首先，生成ClientHello所需的X25519密钥对和32字节的随机数。

传给`NewClientHello`的是随机数和扩展的列表。扩展指定的是到上一页为止编写的5个。`priv.PublicKey().Bytes()`是32字节的X25519公钥，放入`key_share`扩展中。

ClientHello生成之后，从内向外依次包装。只需把`ch.Marshal()`传给`NewHandshake`，再用`NewTLSPlaintext`包装其结果即可。各字段的长度由构造函数计算，这里无需关心。

### 通过TCP发送

用`net.Dial`建立TCP连接，将组装好的记录转换为字节序列后发送。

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

发送之前用`hex.Dump`显示字节序列，是为了确认至今实现的各个字段实际变成了怎样的字节序列。

### 读取服务器的响应

接下来，读取服务器返回的记录。

读取时使用第2章编写的`ReadRecord`。这个函数读取开头5字节的头部，再按`length`指定的长度读取主体。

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

服务器会返回多个记录，因此用循环反复读取。

本来应该根据握手的进展情况结束读取，但这次只是查看响应，所以设置了2秒的读取期限，发生错误时就跳出循环。

另外，为了能直接查看收到的字节序列，使用`io.TeeReader`将其同时复制到`raw`中。这次不解析记录的内容，因此用`_`丢弃了`ReadRecord`的返回值。

这里只是为了发送ClientHello并查看响应的临时实现，不必太在意细节，继续往下进行即可。

## 运行并读取响应

实现完成后，实际运行一下。

服务器接受ClientHello后，会像下面这样返回包含ServerHello的记录。如果实现有误，可能会返回Alert或者连接被断开。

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
                   （省略）
00000ef0  85 5c 99 5b 7d eb 3a 26                           |.\.[}.:&|
```

我们按顺序看一下收到的3个记录。开头的1个字节表示记录的种类。

第1个是`0x16`，即handshake。其中的内容是ServerHello。下一页将详细查看这条消息的结构。

第2个是`0x14`，即change_cipher_spec。去掉头部后，内容只有`0x01`这1个字节。change_cipher_spec记录是为了让TLS 1.3的通信看起来像TLS 1.2、保持与旧网络设备的兼容性而发送的虚设记录。在TLS 1.3中它不用于切换加密，接收方不做处理直接丢弃。接收方丢弃这一点由[RFC 9846 §5](https://datatracker.ietf.org/doc/html/rfc9846#section-5)规定，发送方发送它的条件由[RFC 9846 §E.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-E.4)规定。

第3个是`0x17`，即application_data。不过，其中的内容还不是应用数据。里面装的是EncryptedExtensions、Certificate、CertificateVerify、Finished等紧随ServerHello之后的握手消息，并且已经加密。

在TLS 1.3中，加密记录外侧的种类是`0x17`（application_data）。实际消息的种类也被加密，因此只看外侧的头部无法知道里面装的是什么。

目前还没有解析ServerHello，也还没有取出服务器的公钥。

下一页将读取ServerHello并计算共享秘密。然后，在第4章派生加密密钥，在第5章解密加密的记录。

## 本页编写的代码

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
