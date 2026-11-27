# Sending ClientHello

On the previous pages, we implemented ClientHello and its extensions, as well as the structures of the record and the handshake.

On this page, we combine them to write `cmd/main.go` and actually send ClientHello to a server. We generate an X25519 key pair, assemble ClientHello, send it over TCP, and then look at the byte string the server returns.

## Implementation

### Assemble and Wrap ClientHello

To send ClientHello, we need to wrap it in the two layers built in Chapter 2: Handshake and TLSPlaintext.

The record we finally send has the following structure.

```text
TLSPlaintext (type=22, version, length)
└── Handshake (msg_type=1, length)
    └── ClientHello
```

![The sent ClientHello record expanded into three levels](./img/9.svg)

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

First, we generate the X25519 key pair and the 32-byte random value that ClientHello needs.

We pass the random value and a list of extensions to `NewClientHello`. For the extensions, we specify the five built on the previous pages. `priv.PublicKey().Bytes()` is the 32-byte X25519 public key, which goes into the `key_share` extension.

Once ClientHello is ready, we wrap it from the inside out. We just pass `ch.Marshal()` to `NewHandshake` and wrap the result further with `NewTLSPlaintext`. The constructors compute the length of each field, so you do not need to think about them here.

### Send over TCP

Establish a TCP connection with `net.Dial`, convert the assembled record into a byte string, and send it.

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

Before sending, we print the byte string with `hex.Dump`. This lets us check what each field we have implemented so far actually looks like as bytes.

### Read the Server's Response

Next, we read the records returned by the server.

For reading, we use `ReadRecord`, built in Chapter 2. This function reads the 5-byte header at the beginning and then reads the body for the length given by `length`.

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

The server returns multiple records, so we read them repeatedly in a loop.

Normally, reading would stop based on the progress of the handshake, but this time we only want to look at the response, so we set a 2-second read deadline and leave the loop when an error occurs.

Also, so that we can check the received byte string as is, we use `io.TeeReader` to copy it into `raw` as well. Since we do not parse the contents of the records this time, we discard the return value of `ReadRecord` with `_`.

This is a temporary implementation for sending ClientHello and checking the response, so you do not need to worry much about the details.

## Running It and Reading the Response

Once it is implemented, let's run it.

When the server accepts the ClientHello, records containing ServerHello come back as shown below. If there is a mistake in the implementation, an Alert may be returned or the connection may be closed.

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
                   (snip)
00000ef0  85 5c 99 5b 7d eb 3a 26                           |.\.[}.:&|
```

Let's look at the three received records in order. The first byte represents the record type.

The first is `0x16`, handshake. Its contents are ServerHello. On the next page, we look at the structure of this message in detail.

The second is `0x14`, change_cipher_spec. Excluding the header, its contents are just the single byte `0x01`. A change_cipher_spec record is a dummy record sent to make TLS 1.3 communication look like TLS 1.2 and keep compatibility with old network devices. In TLS 1.3 it is not used to switch encryption, and the receiver discards it without processing. [RFC 9846 §5](https://datatracker.ietf.org/doc/html/rfc9846#section-5) specifies that the receiver discards it, and [RFC 9846 §E.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-E.4) specifies when the sender sends it.

The third is `0x17`, application_data. However, its contents are not application data yet. It contains the handshake messages that follow ServerHello, such as EncryptedExtensions, Certificate, CertificateVerify, and Finished, in encrypted form.

In TLS 1.3, the outer type of an encrypted record is `0x17` (application_data). The type of the actual message is also encrypted, so you cannot tell what is inside just by looking at the outer header.

At this point, we have not parsed ServerHello and have not extracted the server's public key.

On the next page, we read ServerHello and compute the shared secret. Then, in Chapter 4 we derive the encryption keys, and in Chapter 5 we decrypt the encrypted records.

## Code Written on This Page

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
