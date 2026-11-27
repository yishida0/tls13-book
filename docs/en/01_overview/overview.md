# Overview of TLS 1.3 Communication

Let's start by getting the big picture of the communication.
Figure 1 shows the overall flow of TLS 1.3 communication.

Figure 1 is a diagram drawn from the part of Figure 1 in [RFC 9846 §2 (Protocol Overview)](https://datatracker.ietf.org/doc/html/rfc9846#section-2) that this book covers.

![The TLS 1.3 handshake](./img/7.svg)

*Overview of TLS 1.3 communication*

In Figure 1, the exchange from the client's ClientHello to its Finished is called the TLS handshake. After the handshake, the client and the server exchange application data such as HTTP or MQTT.

![The TLS 1.3 handshake](./img/8.svg)

*The handshake and the exchange of application data*

## Where Does Encryption Start?

Figure 3 overlays the encrypted parts on Figure 1.

As Figure 3 shows, apart from change_cipher_spec, which is sent for backward compatibility, only two messages flow in plaintext: ClientHello and ServerHello. Once these two have been exchanged, everything is ready for encrypted communication, so everything from EncryptedExtensions onward is encrypted. Neither the server certificate nor the signature is visible from the path.

![Encrypted parts](./img/9.svg)

*The encrypted parts of the communication*

In TLS 1.2, information needed for choosing the cipher suite and for the key exchange was exchanged step by step, so one more round trip was needed than in TLS 1.3. In TLS 1.3, the client sends the information needed for key sharing in its first message, which makes the handshake more efficient and reduces the number of round trips needed for communication.

## Messages and the Underlying Technologies

Figure 4 overlays on the diagram which underlying technology is used where in the whole communication.

![Messages and the underlying technologies](./img/10.svg)

*Messages and the underlying technologies*

In this book, we proceed with the implementation while learning the underlying technologies shown in Figure 4. If you lose track of where in the overall communication the thing you are learning or implementing is used, come back to this section and check.

## Peeking at Real Communication

Diagrams alone are hard to picture, so let's peek at the actual bytes exchanged in a real communication.
In this section, we use `crypto/tls`, the TLS client in Go's standard library, and print all the bytes exchanged underneath it.

::: code-group

```go [cmd/main.go]
package main

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
)

type dumpConn struct {
	net.Conn
}

func (c *dumpConn) Write(p []byte) (int, error) {
	fmt.Printf("--> send %d bytes\n", len(p))
	fmt.Print(hex.Dump(p))
	fmt.Println()
	return c.Conn.Write(p)
}

func (c *dumpConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		fmt.Printf("<-- recv %d bytes\n", n)
		fmt.Print(hex.Dump(p[:n]))
		fmt.Println()
	}
	return n, err
}

func main() {
	raw, err := net.Dial("tcp", "example.com:443")
	if err != nil {
		panic(err)
	}
	conn := tls.Client(&dumpConn{Conn: raw}, &tls.Config{
		ServerName: "example.com",
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	})
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	io.Copy(io.Discard, conn)
}
```

:::

When you run it, you can see that data is exchanged in the same pattern as in Figure 1.
At this point, you probably have no idea what is being exchanged. We will understand it step by step as we implement it.


::: details Output

```
$ go run ./cmd

--> send 1471 bytes ← ClientHello
00000000  16 03 01 05 ba 01 00 05  b6 03 03 64 9e da 61 ed  |...........d..a.|
00000010  59 6a a6 33 62 11 68 13  a4 b0 c6 51 c9 c4 31 37  |Yj.3b.h....Q..17|
00000020  4c f5 a8 84 82 25 e3 e4  90 c1 2c 20 3a db 17 ec  |L....%...., :...|
00000030  ea 12 fd c6 03 3f a7 2e  11 46 83 29 77 93 41 ec  |.....?...F.)w.A.|
00000040  3e fe 7c 05 46 db 78 a8  39 aa d0 4e 00 06 13 01  |>.|.F.x.9..N....|
00000050  13 02 13 03 01 00 05 67  00 00 00 10 00 0e 00 00  |.......g........|
00000060  0b 65 78 61 6d 70 6c 65  2e 63 6f 6d 00 0b 00 02  |.example.com....|
00000070  01 00 ff 01 00 01 00 00  17 00 00 00 12 00 00 00  |................|
00000080  05 00 05 01 00 00 00 00  00 0a 00 0c 00 0a 11 ec  |................|
00000090  00 1d 00 17 00 18 00 19  00 0d 00 10 00 0e 08 04  |................|
000000a0  04 03 08 07 08 05 08 06  05 03 06 03 00 32 00 1a  |.............2..|
000000b0  00 18 08 04 04 03 08 07  08 05 08 06 04 01 05 01  |................|
000000c0  06 01 05 03 06 03 02 01  02 03 00 2b 00 03 02 03  |...........+....|
000000d0  04 00 33 04 ea 04 e8 11  ec 04 c0 85 96 2f 36 b0  |..3........../6.|
000000e0  b9 c4 55 05 21 68 4e ef  96 77 8e 67 c0 b1 46 48  |..U.!hN..w.g..FH|
000000f0  8c 71 0b d7 b9 b6 54 eb  a3 8d 99 0d 15 35 ac c1  |.q....T......5..|
00000100  4a 5e 6a 38 64 8c d3 c0  20 6c 51 d7 51 89 d7 05  |J^j8d... lQ.Q...|
00000110  82 c2 59 c2 e3 51 cb b1  19 2b 77 a6 38 ec 0a 8e  |..Y..Q...+w.8...|
00000120  28 71 35 f8 80 80 24 f4  79 4e d4 8e a7 23 55 bc  |(q5...$.yN...#U.|
00000130  79 0e 92 e9 5a 61 09 2c  32 26 7c f8 3c 93 ff a7  |y...Za.,2&|.<...|
00000140  aa 8a f2 83 79 34 0c b9  a9 cb c4 08 50 9a 66 21  |....y4......P.f!|
00000150  61 5c bf 14 a7 83 f8 8a  1a 80 84 59 b9 c9 5f 48  |a\.........Y.._H|
00000160  57 67 3b 0b b0 2c 4a 01  d5 a7 9b 33 e7 b1 b9 01  |Wg;..,J....3....|
00000170  6d 1f 5b 79 d6 e2 76 fb  55 5b 10 45 53 a7 2a 13  |m.[y..v.U[.ES.*.|
00000180  0f 8b 70 e2 18 13 63 39  43 1d a3 bf 89 13 8b 37  |..p...c9C......7|
00000190  c6 51 57 70 c7 df 10 4d  36 62 a1 7c 29 59 eb 72  |.QWp...M6b.|)Y.r|
000001a0  7d 9f da 32 f3 8c 56 f7  fb 70 f4 c7 5d 5d 68 73  |}..2..V..p..]]hs|
000001b0  55 e3 1c 1a f2 bb 48 fc  5c 30 04 6d b1 00 4f 09  |U.....H.\0.m..O.|
000001c0  79 a3 c8 b6 41 c9 0c 53  ee 92 84 46 09 96 1e 87  |y...A..S...F....|
000001d0  15 97 d4 0a f9 b9 22 5c  55 44 1a 2c 61 c4 30 89  |......"\UD.,a.0.|
000001e0  55 c0 05 0e 63 32 d5 cc  1b f4 55 a5 c8 95 36 be  |U...c2....U...6.|
000001f0  30 88 93 35 81 13 76 17  71 90 7d 39 86 8d 68 e6  |0..5..v.q.}9..h.|
00000200  a6 94 d9 a2 59 02 95 f4  71 c6 07 57 13 4e 73 ac  |....Y...q..W.Ns.|
00000210  03 6a aa 8c 27 b3 5d f3  3d d8 39 7b 0b 58 8e 02  |.j..'.].=.9{.X..|
00000220  52 24 db d8 79 c4 cb c8  3e 0a 7e d9 22 58 0d 10  |R$..y...>.~."X..|
00000230  04 df 9a 78 08 44 b9 80  c5 39 85 1b 16 51 72 48  |...x.D...9...QrH|
00000240  b3 58 44 a8 75 84 45 90  5c 43 12 2c 74 5a a5 98  |.XD.u.E.\C.,tZ..|
00000250  99 65 4e 62 b8 1d 47 96  51 b2 2e ad 99 27 8a d8  |.eNb..G.Q....'..|
00000260  53 4d 21 a3 c9 ec 5c 4d  a1 0a 02 b7 06 1c 72 45  |SM!...\M......rE|
00000270  9e 30 58 36 04 c3 e8 85  4f 45 d1 00 f5 ab 3f 0a  |.0X6....OE....?.|
00000280  44 53 9c 26 75 0d 3a 8c  be 6b 20 92 72 a0 6b 00  |DS.&u.:..k .r.k.|
00000290  c3 89 ea 38 21 31 11 3f  09 8e 94 40 cf 66 8a 70  |...8!1.?...@.f.p|
000002a0  02 c8 20 f6 30 80 df da  5f e3 77 1f ea 1c 80 0b  |.. .0..._.w.....|
000002b0  80 ac d9 98 31 55 2a b2  2e 9a 0d 8e 2b b9 d4 c0  |....1U*.....+...|
000002c0  c4 4e e0 84 60 9a 11 d9  37 bc 8e 8a 9c fc fb 16  |.N..`...7.......|
000002d0  73 65 32 45 bb ad d9 49  6d e6 b8 05 e9 ea a5 34  |se2E...Im......4|
000002e0  d0 8d 34 0b 40 56 a2 45  b8 02 2f 67 6b 8f 71 70  |..4.@V.E../gk.qp|
000002f0  5f 16 99 7b 9d e5 6d 12  1b 56 ab d6 b9 3d 9b 17  |_..{..m..V...=..|
00000300  19 40 8b c4 60 c8 a4 c4  3f 33 10 78 1e b4 76 13  |.@..`...?3.x..v.|
00000310  62 89 7c 0b 1e a3 da 90  71 1a a7 68 41 59 2b 0b  |b.|.....q..hAY+.|
00000320  58 47 a6 bf 1a b9 08 04  f7 0e 39 b1 05 81 b8 b3  |XG........9.....|
00000330  d2 68 9c 1a 56 28 01 2b  c5 38 74 bd 43 62 8f 05  |.h..V(.+.8t.Cb..|
00000340  41 cb e2 6a 55 d7 61 27  ea f2 77 18 44 7f 8d 2a  |A..jU.a'..w.D..*|
00000350  43 44 91 4a 7f 90 13 c1  2b ad c8 da 7f 93 29 cc  |CD.J....+.....).|
00000360  26 41 26 f3 b8 48 33 22  27 ec f2 55 21 27 60 28  |&A&..H3"'..U!'`(|
00000370  02 aa 95 c1 88 f5 87 47  9c a0 ba d1 09 a9 08 82  |.......G........|
00000380  6f 1e 31 21 14 45 c2 11  d7 0e ed 78 cd f5 f4 30  |o.1!.E.....x...0|
00000390  6b 07 b4 1c f3 c4 2f f4  0c 44 0a af fa 22 78 5b  |k...../..D..."x[|
000003a0  13 7e 22 69 85 22 b1 4e  8f 7a 68 9c 49 2d 0a 97  |.~"i.".N.zh.I-..|
000003b0  1d 40 26 5b f5 13 48 af  9b af 2f 0b 46 80 d6 9a  |.@&[..H.../.F...|
000003c0  ed 21 01 69 81 bb 0e 92  9c b5 54 36 69 80 60 50  |.!.i......T6i.`P|
000003d0  ab 1f 1c 98 91 6d 39 ae  db b9 61 91 c9 9f 9e 08  |.....m9...a.....|
000003e0  74 74 9b ac b2 a8 a3 65  3c cc c1 b3 14 79 52 70  |tt.....e<....yRp|
000003f0  f1 05 cb 2d 23 8c 1c 33  b2 6e 21 a9 d7 d8 a3 7a  |...-#..3.n!....z|
00000400  25 b9 ec 2a 1a dd 33 c1  3d 48 16 dc d5 6c 37 cc  |%..*..3.=H...l7.|
00000410  44 f6 88 6a d2 a6 4f b7  25 cb 9f 67 07 8e 37 3d  |D..j..O.%..g..7=|
00000420  b8 30 26 ab 65 a9 04 1c  c7 3a 66 54 23 13 7f 86  |.0&.e....:fT#...|
00000430  5a 13 3f 6b 2c 1b 5a cc  de b6 49 a4 1c 48 02 1b  |Z.?k,.Z...I..H..|
00000440  ae ba 2b 6c db 5c 0f 1c  a9 9c ef d5 03 cd 5a 0d  |..+l.\........Z.|
00000450  b9 c5 76 28 aa 1b 9b 79  44 3e 26 7e af e1 5e 54  |..v(...yD>&~..^T|
00000460  81 32 e3 d6 62 dc 08 0c  24 ec 70 f9 38 5a 6a 36  |.2..b...$.p.8Zj6|
00000470  a8 e3 95 3b 8c da 79 06  db c7 51 51 03 0c 13 42  |...;..y...QQ...B|
00000480  c1 f3 cb 80 11 b3 44 82  c8 1c 64 44 8c 41 67 64  |......D...dD.Agd|
00000490  c6 bd 51 97 9c b7 22 96  b3 13 af 69 a8 c2 a5 2c  |..Q..."....i...,|
000004a0  c9 0b 81 b4 72 d1 78 5f  05 7e 6f a6 b5 cd 8a 37  |....r.x_.~o....7|
000004b0  3f 70 6b 73 54 6c 55 95  12 67 5b 0b 67 d9 00 06  |?pksTlU..g[.g...|
000004c0  0b 90 93 25 23 22 21 3b  0f 00 04 9a ca 15 8f 1a  |...%#"!;........|
000004d0  9c 46 7c 5b 1e 2b 10 d4  16 67 46 68 75 77 54 af  |.F|[.+...gFhuwT.|
000004e0  0d 23 82 fc bc a7 dd 62  72 7b c0 29 93 a9 0b 05  |.#.....br{.)....|
000004f0  97 09 2f 37 c4 37 67 6f  50 1a 2c 30 15 3f 2c 36  |../7.7goP.,0.?,6|
00000500  20 7d ac c6 89 25 53 bd  ca 83 13 10 08 da 24 7b  | }...%S.......${|
00000510  b7 15 95 44 25 01 f4 c7  9b 9e a8 36 a7 d0 10 9f  |...D%......6....|
00000520  9a 71 72 c3 0f c2 57 73  3a a1 2a fe 49 54 f0 14  |.qr...Ws:.*.IT..|
00000530  37 f1 00 3e 95 91 7a 95  74 a8 bd 13 71 11 07 83  |7..>..z.t...q...|
00000540  a2 0a 73 ec c8 6b d8 fa  a7 74 a9 5c e3 b3 92 98  |..s..k...t.\....|
00000550  88 2c d3 4b ac ac f0 89  c8 7a 03 69 31 b3 e2 02  |.,.K.....z.i1...|
00000560  c5 3b de ee 16 ac 87 b9  bd b9 fb bc 99 df 4a 0e  |.;............J.|
00000570  cd 83 1c d2 8e eb 60 18  06 b2 ee 1f b9 93 96 16  |......`.........|
00000580  14 e7 02 56 85 1f d0 00  38 ed 2f 4f 34 08 29 fe  |...V....8./O4.).|
00000590  68 61 eb 3a 3d b3 b5 f6  0a 00 08 00 1d 00 20 1f  |ha.:=......... .|
000005a0  b9 93 96 16 14 e7 02 56  85 1f d0 00 38 ed 2f 4f  |.......V....8./O|
000005b0  34 08 29 fe 68 61 eb 3a  3d b3 b5 f6 0a 00 08     |4.).ha.:=......|

<-- recv 576 bytes ← start of ServerHello
00000000  16 03 03 04 ba 02 00 04  b6 03 03 22 a7 83 8e 36  |..........."...6|
00000010  4c 2d ba f1 8e c0 86 20  de ea a5 50 c2 a6 db 2d  |L-..... ...P...-|
00000020  43 2a 62 16 7f 8d 1e 7b  74 47 a4 20 3a db 17 ec  |C*b....{tG. :...|
00000030  ea 12 fd c6 03 3f a7 2e  11 46 83 29 77 93 41 ec  |.....?...F.)w.A.|
00000040  3e fe 7c 05 46 db 78 a8  39 aa d0 4e 13 01 00 04  |>.|.F.x.9..N....|
00000050  6e 00 33 04 64 11 ec 04  60 95 d4 54 37 07 1b ae  |n.3.d...`..T7...|
00000060  15 58 c2 51 d3 d9 3a c8  b0 b3 93 93 10 c1 49 a1  |.X.Q..:.......I.|
00000070  0c 9c 6d 22 6d 5b 4c b0  ef b3 79 07 b2 a0 ca ea  |..m"m[L...y.....|
00000080  68 2b a4 a2 eb aa c4 83  e6 6c f3 fd cc 2d 5d 56  |h+.......l...-]V|
00000090  ef ee f9 51 a3 d7 99 af  54 6f 42 e4 dc dd 73 64  |...Q....ToB...sd|
000000a0  59 4f 8f 71 e7 41 8f 03  98 b0 84 b6 11 4a e2 4b  |YO.q.A.......J.K|
000000b0  de ef 6e 77 b9 41 6d be  64 f2 bd 3a d7 d4 43 cf  |..nw.Am.d..:..C.|
000000c0  17 95 dd 8d f2 19 42 27  32 79 77 d4 47 09 05 40  |......B'2yw.G..@|
000000d0  75 d6 4b 5f 4d ec c0 e1  1a f3 b3 f1 3a 58 12 23  |u.K_M.......:X.#|
000000e0  a7 a6 a4 b4 f6 21 db 2c  7d 4c 83 d3 fe 63 29 02  |.....!.,}L...c).|
000000f0  18 1d 27 71 56 6c f1 eb  c9 bc 17 e4 24 df 35 4d  |..'qVl......$.5M|
00000100  ca 97 eb c2 07 20 bb c9  aa 71 4f 8e 19 37 25 73  |..... ...qO..7%s|
00000110  bc 03 0f b5 f8 24 88 66  a1 3d 34 f4 71 3c 28 4d  |.....$.f.=4.q<(M|
00000120  c2 fa ac 7b 60 b8 22 9b  2c 28 8c 6f be 77 95 be  |...{`.".,(.o.w..|
00000130  52 5b c5 f6 df ce ac 78  21 5f 4f 2f 73 09 32 88  |R[.....x!_O/s.2.|
00000140  ce 81 55 e0 6a d3 8a 25  6f 20 a9 bc 1d 04 2a 1f  |..U.j..%o ....*.|
00000150  17 d6 93 f8 be 3b 6b 52  8b 95 2e 5c 20 48 f8 5a  |.....;kR...\ H.Z|
00000160  55 cb 24 db b6 ff 78 54  bd c3 01 57 a3 ef b1 9c  |U.$...xT...W....|
00000170  f8 83 47 ab 29 ad 65 e6  e1 03 34 10 8a 32 19 1a  |..G.).e...4..2..|
00000180  59 a9 b7 1e 6e b1 f4 4b  78 95 2c 52 48 b0 06 dd  |Y...n..Kx.,RH...|
00000190  1d b8 f0 c4 ea b9 84 21  21 3f 00 82 bd 8c 9d af  |.......!!?......|
000001a0  88 0c e6 3c f2 64 b3 54  dc 15 89 52 48 09 1c bc  |...<.d.T...RH...|
000001b0  8d 9c d2 9a ec a6 88 28  cc 5e a0 17 61 7f ed 7c  |.......(.^..a..||
000001c0  07 ae 02 8b 8a 1f 31 14  ca b0 89 e6 39 76 5d 3a  |......1.....9v]:|
000001d0  3e 32 c8 1c f8 fe d7 7f  56 6e c1 c1 df e3 fc c9  |>2......Vn......|
000001e0  5e f6 be 45 88 07 e3 e7  17 8c 62 91 15 11 99 e8  |^..E......b.....|
000001f0  0f a0 0a 74 a7 d4 d1 cb  b9 b3 cb b1 df b9 55 72  |...t..........Ur|
00000200  d8 29 c7 bd ac d7 ae 16  61 b3 cf 19 ea 0d 93 89  |.)......a.......|
00000210  fb b7 8e ba 70 5c 33 16  26 66 48 14 9c cd db 23  |....p\3.&fH....#|
00000220  17 75 e6 3a 1f 32 4f 52  2e 6c fc 59 76 2f 1d 9b  |.u.:.2OR.l.Yv/..|
00000230  e9 79 51 f5 0a 40 af d6  24 50 db 63 40 fa e3 2c  |.yQ..@..$P.c@..,|

<-- recv 1216 bytes ← (continued: rest of ServerHello, change_cipher_spec, start of the encrypted records)
00000000  5a 15 f2 c0 ef d6 ac dd  60 e5 dc 74 84 ae 31 9f  |Z.......`..t..1.|
00000010  8c 12 99 19 92 c0 e8 1c  3a e5 fd 14 be df de f8  |........:.......|
00000020  9b 0c 4a ad 11 77 09 d5  dd 90 37 80 62 d9 c6 4b  |..J..w....7.b..K|
00000030  92 bd ff 6a a5 83 8f b0  a1 f9 ec 5e 48 96 3c ef  |...j.......^H.<.|
00000040  e7 a8 20 7f 63 6e 2a 80  e2 87 52 1a be bb 79 bf  |.. .cn*...R...y.|
00000050  a2 36 af 85 78 e1 a3 73  e7 fc 65 7b dc 80 1d 67  |.6..x..s..e{...g|
00000060  55 17 be 43 74 b8 27 af  a3 77 7a ef e7 59 33 5f  |U..Ct.'..wz..Y3_|
00000070  fa 8e 9e b7 32 94 1a a2  8e b2 fb 96 20 67 3f 80  |....2....... g?.|
00000080  1c f2 4f 79 0b 2a 15 1b  30 b4 bf 4b 21 72 a9 2c  |..Oy.*..0..K!r.,|
00000090  e4 65 c0 f7 16 f2 37 68  8e c3 b2 b2 ee 0f 83 95  |.e....7h........|
000000a0  9c a8 13 d0 e0 a2 52 1c  cb e2 a8 99 3c 0b 25 c0  |......R.....<.%.|
000000b0  77 32 71 80 f1 e9 b5 9a  9c 50 3d 9c 6f 5b 50 53  |w2q......P=.o[PS|
000000c0  b9 83 77 38 0f 00 f6 23  99 60 cd df 98 cd 1a 9f  |..w8...#.`......|
000000d0  2e da 1c 99 1f 79 d0 d7  0e ea c7 c2 b6 1a 6f e3  |.....y........o.|
000000e0  b0 f4 c8 00 ec d5 8c 2b  9c 1d fd e8 e6 46 4a 50  |.......+.....FJP|
000000f0  d3 f5 d3 b6 26 19 b7 82  ed 13 42 dc f7 aa 5b 29  |....&.....B...[)|
00000100  b5 f2 e8 41 a8 bd be f7  f9 41 28 87 78 0a 7c 3c  |...A.....A(.x.|<|
00000110  48 55 21 08 de 1a 73 a3  6e 2e 07 a8 ea c2 cf 2c  |HU!...s.n......,|
00000120  f0 05 e2 dd c3 68 77 10  d2 58 e1 d2 b1 76 8c d9  |.....hw..X...v..|
00000130  0c 16 5c 34 3d f2 00 df  3b a9 17 79 1c b3 b8 f1  |..\4=...;..y....|
00000140  30 13 e2 26 d5 ae 3a 61  1d d8 83 87 a5 ef 3b 5f  |0..&..:a......;_|
00000150  6a a4 7b 43 86 75 1d f5  57 ae 91 99 a7 28 c1 c4  |j.{C.u..W....(..|
00000160  a9 95 5d 44 44 50 a4 02  0c 61 69 b7 ee d4 4f fb  |..]DDP...ai...O.|
00000170  57 5f f9 63 d9 cd e3 c3  20 f4 52 da 15 33 30 f8  |W_.c.... .R..30.|
00000180  0a 73 02 fa d4 ad a1 f4  a0 d5 fc ca 26 1b c0 42  |.s..........&..B|
00000190  ef d5 d5 06 26 74 db b2  50 ee 8b 96 96 9d 5c ea  |....&t..P.....\.|
000001a0  09 c1 ca eb 9d 46 57 0e  94 59 c5 7a fd 97 61 a1  |.....FW..Y.z..a.|
000001b0  a2 dc 2a 27 f4 98 0e 8c  ca 1c 9e d7 ec 85 c0 94  |..*'............|
000001c0  36 f7 48 8c 74 24 da fe  f6 fb 0d 31 23 17 64 3f  |6.H.t$.....1#.d?|
000001d0  54 6e 10 8c bf c8 79 cc  72 40 66 3e 69 02 bd 1b  |Tn....y.r@f>i...|
000001e0  87 aa f9 c7 a3 cd 8b 70  e4 27 18 87 16 df 6e 51  |.......p.'....nQ|
000001f0  ea 78 4b 0f 59 3b 8d 3a  1e 4d f8 ed 9f 70 7b d8  |.xK.Y;.:.M...p{.|
00000200  66 0a 97 18 c6 c3 7f 6c  33 df e4 c5 82 43 a2 9d  |f......l3....C..|
00000210  7d ac 6d 63 32 37 02 70  45 22 5a 79 91 fc 58 e8  |}.mc27.pE"Zy..X.|
00000220  0b 46 26 7c 0c 3d c4 ab  2c 1d b7 eb 0b 03 00 da  |.F&|.=..,.......|
00000230  86 53 b9 12 12 ed ef 02  0a 8d 5c ee f7 77 2a 77  |.S........\..w*w|
00000240  15 6a d9 46 c4 e8 4e 7a  4c f5 0d 15 ad d0 df 76  |.j.F..NzL......v|
00000250  2d c6 3c b8 79 93 57 cd  5a 58 fe 45 1c cf d1 f6  |-.<.y.W.ZX.E....|
00000260  86 72 3d 92 a9 11 d7 be  57 7d ee f1 14 7d 78 3a  |.r=.....W}...}x:|
00000270  ac bf a3 c9 08 48 aa b3  5b 00 2b 00 02 03 04 14  |.....H..[.+.....|
00000280  03 03 00 01 01 17 03 03  11 48 c3 f7 10 97 8a 57  |.........H.....W|
00000290  92 e3 19 55 73 67 e7 22  89 72 91 0b 55 7a 26 0c  |...Usg.".r..Uz&.|
000002a0  13 5e b6 93 24 48 fe 26  61 e4 3e 65 91 dc d5 91  |.^..$H.&a.>e....|
000002b0  d5 06 fa c3 eb 6a bc eb  69 05 6c 8a 42 27 cb fb  |.....j..i.l.B'..|
000002c0  63 99 71 64 c3 e0 89 81  74 c1 d1 cc 24 1e 40 bb  |c.qd....t...$.@.|
000002d0  20 9e ca 76 e5 00 c0 96  94 c7 59 26 26 de 01 56  | ..v......Y&&..V|
000002e0  cc ec 0d 60 29 3f 77 be  ea 69 f9 01 06 8c 5c ba  |...`)?w..i....\.|
000002f0  01 7e 61 5f 33 6f 2a a0  0e 2b 96 3f c2 a2 a5 30  |.~a_3o*..+.?...0|
00000300  d9 29 65 36 84 05 d6 a3  9c 72 71 3b 17 8a 65 b5  |.)e6.....rq;..e.|
00000310  38 d1 99 c2 c1 1a cd ae  92 02 a2 ff de 5c be 01  |8............\..|
00000320  de ca a2 21 d6 a7 eb e5  83 53 1d 8e d8 6d 3f 6d  |...!.....S...m?m|
00000330  34 f4 00 76 53 a7 77 34  04 35 cc 93 90 b1 47 68  |4..vS.w4.5....Gh|
00000340  0f b0 58 ac 6c 2b 8c 3f  c2 f2 1b 68 69 d5 ef d5  |..X.l+.?...hi...|
00000350  11 24 93 f6 43 84 06 a0  9b 44 75 4c d9 8b 90 49  |.$..C....DuL...I|
00000360  c8 f9 7f 09 cb 3c be b3  32 22 d4 10 05 10 8d d0  |.....<..2"......|
00000370  22 d2 2b 6f ba 86 4d 44  34 5d 58 4e 24 67 06 f8  |".+o..MD4]XN$g..|
00000380  6f fd 83 1c a6 59 20 49  c6 80 6e 28 3e 61 1d 8d  |o....Y I..n(>a..|
00000390  a2 e4 7e e4 5e ea 23 2b  9e 6f c6 97 0f 74 ee 30  |..~.^.#+.o...t.0|
000003a0  e8 e6 5b a4 70 9f af f3  2d 42 22 c8 e2 f0 75 09  |..[.p...-B"...u.|
000003b0  ed 78 43 9d f3 b1 75 ab  e1 5a d4 39 30 e2 18 21  |.xC...u..Z.90..!|
000003c0  b3 33 bb 7a 09 bd 43 77  df 55 62 f0 ee a4 e8 41  |.3.z..Cw.Ub....A|
000003d0  b4 bb 26 3d ca 6c 67 53  9f ba bf a1 7f e0 ff 32  |..&=.lgS.......2|
000003e0  7a 30 17 ea 17 ac 95 7d  e4 38 cc ef 03 ef e1 96  |z0.....}.8......|
000003f0  4f c1 75 33 3a 5e 80 4a  6f 98 9c 19 f4 47 bf 2d  |O.u3:^.Jo....G.-|
00000400  cb 37 91 e9 2f 53 8b 88  63 26 4e f9 6d 6b 52 eb  |.7../S..c&N.mkR.|
00000410  b8 6d 42 ce c9 4d e5 0d  25 8d 14 0a de ed d6 b5  |.mB..M..%.......|
00000420  12 f5 61 74 f6 8a 35 a8  73 71 ab e8 41 2f 9d 90  |..at..5.sq..A/..|
00000430  30 02 b5 d9 a4 3b 6a 74  1d e6 b6 a4 36 4c cb 66  |0....;jt....6L.f|
00000440  95 f2 4d 28 68 53 b0 5d  a9 18 1c 5e 8a 42 90 b9  |..M(hS.]...^.B..|
00000450  c7 52 d0 ad f2 ca 6c c0  23 9e 49 e2 8a 90 5e c0  |.R....l.#.I...^.|
00000460  42 79 41 bd 2d a4 34 a6  e8 7c 22 06 09 27 b4 4a  |ByA.-.4..|"..'.J|
00000470  dd e4 c4 b8 61 79 94 9c  23 f4 bc b8 97 78 58 50  |....ay..#....xXP|
00000480  8c 8a 30 4b 13 7c 7b 93  66 5f b5 0f b7 82 ba 99  |..0K.|{.f_......|
00000490  eb 6b 8a 74 55 e7 42 24  e4 1f e6 75 bb 37 c2 5c  |.k.tU.B$...u.7.\|
000004a0  b6 0f 16 f6 4c 96 b1 88  28 08 d0 a3 cc 47 6f 84  |....L...(....Go.|
000004b0  1c 73 99 79 de ed 50 b0  32 8e f1 6a 7d 4b 7a 4c  |.s.y..P.2..j}KzL|

<-- recv 3858 bytes ← (continued: ...Finished)
00000000  d6 f1 fb 6f 36 a5 84 72  c2 24 88 64 b5 da 19 d8  |...o6..r.$.d....|
00000010  09 4d 40 0d 44 49 48 d4  39 8c 87 a8 eb 65 33 f9  |.M@.DIH.9....e3.|
00000020  da aa 3c c7 be fd ab ad  8f b6 85 d8 1c 5a 01 13  |..<..........Z..|
00000030  1d 32 6c 47 aa a0 ca 45  c1 29 09 7f 6d e8 83 2c  |.2lG...E.)..m..,|
00000040  99 44 bd 46 11 ef 17 c2  68 b0 ca eb b6 38 ae 5f  |.D.F....h....8._|
00000050  5d 72 2e c0 fc 2f 9b a7  02 f6 28 b0 c0 37 46 8f  |]r.../....(..7F.|
00000060  aa de 96 37 ab 98 a8 a6  a6 b0 97 b0 8a d4 95 f5  |...7............|
00000070  80 7d 5d 42 87 55 db f0  c4 02 39 b1 c1 cc 12 1a  |.}]B.U....9.....|
00000080  55 17 7b 16 68 b8 1f c7  74 d8 b4 c2 ee 87 4e 8e  |U.{.h...t.....N.|
00000090  66 17 8d c5 fc 1b 3d b1  2d a1 a7 d9 6d f0 bf 3c  |f.....=.-...m..<|
000000a0  2e a7 ba 11 29 95 a8 74  f2 90 97 13 18 38 95 9a  |....)..t.....8..|
000000b0  33 7b c0 94 4d f2 e0 a5  b8 ee 78 50 5e d9 d3 3c  |3{..M.....xP^..<|
000000c0  38 6a ce 2a 61 31 a4 ee  8b 32 57 80 83 6f e5 ff  |8j.*a1...2W..o..|
000000d0  cd ff ba 60 87 75 e6 fe  8b f0 98 fc 96 29 39 1e  |...`.u.......)9.|
000000e0  07 f4 b4 67 81 e2 b0 5a  59 00 fe 21 b0 ab 59 b5  |...g...ZY..!..Y.|
000000f0  c9 9a 8f de 79 0c c1 ef  a3 0b 1e 72 bd 80 59 f0  |....y......r..Y.|
00000100  3e 62 9e e7 f7 cc 3c 73  87 65 2b 46 fc 01 b3 cc  |>b....<s.e+F....|
00000110  70 47 36 fa 28 91 09 52  65 98 9f 78 c7 66 da d5  |pG6.(..Re..x.f..|
00000120  4e 0a 5b d3 28 3c 38 6a  ab ff de c5 c7 a5 6c 69  |N.[.(<8j......li|
00000130  b3 3b 81 dc bb 8e 96 4b  30 db e0 6a c5 43 01 1c  |.;.....K0..j.C..|
00000140  b7 b1 90 95 d9 bd 1d ff  d4 f1 85 37 15 be f7 33  |...........7...3|
00000150  fa 64 41 a6 9f 97 a1 ea  e7 82 02 d7 b7 1f 68 70  |.dA...........hp|
00000160  a7 04 fa 35 f9 96 18 fc  e1 c9 60 05 8f c0 2a 54  |...5......`...*T|
00000170  bb b1 38 45 ec 12 b0 dc  9f 08 0a 92 a8 01 78 4a  |..8E..........xJ|
00000180  66 3b 6c 51 46 22 77 27  43 16 3e fb 01 ee bf 51  |f;lQF"w'C.>....Q|
00000190  eb 64 86 7b a3 27 00 71  2a 41 9b 4b 81 6a fe 15  |.d.{.'.q*A.K.j..|
000001a0  8d 0e 98 54 9d 99 a1 d9  fb 3c 9a fe 97 f0 6f 0a  |...T.....<....o.|
000001b0  34 c9 a5 13 51 ae 0c f0  58 ef b0 8a bb 35 84 29  |4...Q...X....5.)|
000001c0  e4 14 b3 4b e9 30 44 93  8d a9 3d 1f 3e d9 2c cf  |...K.0D...=.>.,.|
000001d0  a7 a6 8e 6f 4f 19 0e 0b  7c 5f 28 ac 76 9c 17 64  |...oO...|_(.v..d|
000001e0  c3 8c 5c 05 98 69 9c 5f  18 61 e8 19 d1 58 ad f0  |..\..i._.a...X..|
000001f0  d5 c2 63 0f 54 ca 28 de  96 d7 66 e1 03 f0 f9 ab  |..c.T.(...f.....|
00000200  56 85 7d 48 73 bb 26 96  3d 4e 87 be 3d ea 28 58  |V.}Hs.&.=N..=.(X|
00000210  cb 6a ee e1 99 2f a7 cf  28 cf 94 58 1c 30 e0 f1  |.j.../..(..X.0..|
00000220  56 2f 16 26 c1 4e 64 01  b0 0a 05 16 46 a0 ab 45  |V/.&.Nd.....F..E|
00000230  76 eb 44 10 9d c4 26 7c  c1 8a dc 81 9c ca b2 a9  |v.D...&|........|
00000240  e1 51 eb 6f 73 09 f5 5c  cf 36 1f 9f 93 c2 73 e8  |.Q.os..\.6....s.|
00000250  c8 e9 41 e2 94 b2 56 72  9d 9b ae a6 46 ac ce 72  |..A...Vr....F..r|
00000260  53 e7 02 ec 1b 49 50 ed  8e 50 9b 4d ad 67 24 5f  |S....IP..P.M.g$_|
00000270  1b a8 98 24 e8 df d9 8e  6b 44 4f cf 6b a8 6f 0b  |...$....kDO.k.o.|
00000280  64 35 e0 dd 84 2a 58 bf  1c ba 7b 37 48 69 e7 ba  |d5...*X...{7Hi..|
00000290  bc b9 80 3a 31 23 d0 96  33 8a a3 30 3b 21 b2 b7  |...:1#..3..0;!..|
000002a0  5d 65 40 be d0 74 ce 39  d9 c4 46 ee b7 b8 bf 3f  |]e@..t.9..F....?|
000002b0  85 be c2 ef 8b e5 02 f1  95 8e 75 5a 3d ad 08 90  |..........uZ=...|
000002c0  62 45 67 5f 79 d7 ec a1  ff b9 8f d5 4a a0 a4 3a  |bEg_y.......J..:|
000002d0  62 79 bc e3 8d 7a bb 89  51 32 78 07 cc d8 eb 74  |by...z..Q2x....t|
000002e0  5e bb 5b 96 01 7c a6 9c  81 2c 29 7b 44 4f 5d fc  |^.[..|...,){DO].|
000002f0  2a 7f 6b 4c fc 50 4c 10  e0 16 5a 5f ea c0 fe 7e  |*.kL.PL...Z_...~|
00000300  51 d9 ea 14 3a 33 5e e3  7d d7 b6 8e b4 5d f1 1e  |Q...:3^.}....]..|
00000310  0b fb 3b 07 76 5b 59 b9  f6 b5 bd 40 c5 b5 4d 27  |..;.v[Y....@..M'|
00000320  ac 36 b8 b3 ee 24 f7 a2  fd 42 65 7b 54 5c e1 b8  |.6...$...Be{T\..|
00000330  62 44 e0 ef e1 82 43 84  6c 57 3f ab bf a4 fe cf  |bD....C.lW?.....|
00000340  b6 32 6f f3 e1 8d d2 47  98 9d c5 b1 64 ec d0 41  |.2o....G....d..A|
00000350  9e 64 23 3b b1 ae 84 da  c6 92 6f cd 04 3b 35 33  |.d#;......o..;53|
00000360  82 da d4 89 a2 a1 81 f1  11 21 37 03 e4 c1 df 0a  |.........!7.....|
00000370  77 45 a7 ea 65 38 b2 a8  16 a2 1a 4b 29 0c ed 77  |wE..e8.....K)..w|
00000380  55 83 c8 32 75 a4 d0 7d  27 dd 6d d7 5c d3 32 5e  |U..2u..}'.m.\.2^|
00000390  a9 81 b5 7f 6d 8e da 2f  8d f6 c3 d5 13 8f 2e 61  |....m../.......a|
000003a0  7e 6a 69 f6 c1 df 1c 8d  63 92 86 13 ff 67 f0 56  |~ji.....c....g.V|
000003b0  fc b2 7f 98 ac e1 f2 4f  83 70 97 96 3b ef e1 ab  |.......O.p..;...|
000003c0  db 7c 3f 59 5a 2b 4a 65  dd 39 ca a1 9a c1 81 57  |.|?YZ+Je.9.....W|
000003d0  34 3f 2d e1 a8 fd ff 3e  92 d0 20 14 7e 4d f3 88  |4?-....>.. .~M..|
000003e0  b3 cf 46 4a de 21 4e b2  df 74 d9 29 bb 68 66 54  |..FJ.!N..t.).hfT|
000003f0  f9 44 76 3e ee 39 ef c4  bb 0b 73 7b 5c 69 69 f4  |.Dv>.9....s{\ii.|
00000400  ca 9c 96 6f 20 26 ed 4e  5a 33 93 92 3f b3 d1 cb  |...o &.NZ3..?...|
00000410  8e 93 d7 ab e7 b0 72 52  25 fb ee e4 30 bc 32 83  |......rR%...0.2.|
00000420  25 bd a3 dc ad 3f 6f 93  15 40 4c 88 d8 05 d0 03  |%....?o..@L.....|
00000430  59 c4 9e 07 fb 2b a2 b0  de e0 8c fc b0 3d cd 1f  |Y....+.......=..|
00000440  ab 98 15 f0 02 57 75 29  43 08 de da db 61 36 bb  |.....Wu)C....a6.|
00000450  de 84 8e 3c c2 58 bf fe  9e 47 b3 95 e7 71 58 e2  |...<.X...G...qX.|
00000460  ab 02 cb 60 42 e4 da b5  7d 15 e7 56 5d f9 b8 d4  |...`B...}..V]...|
00000470  0b 63 b5 bf 4f 9f 68 3b  80 c8 df 46 4e 18 12 02  |.c..O.h;...FN...|
00000480  b6 45 89 08 9f 4b 8d e1  ab fb 54 97 1c 68 24 89  |.E...K....T..h$.|
00000490  9e 19 eb e9 dd 04 1a ae  a0 3f b0 3e fa 3a 13 28  |.........?.>.:.(|
000004a0  24 d9 5d fe 1a ad b0 e0  e3 a1 8f 5a bc 2e 7e c7  |$.]........Z..~.|
000004b0  73 62 0d 42 6b 17 8f 6d  9a 18 65 e8 4e 47 83 f5  |sb.Bk..m..e.NG..|
000004c0  49 7e 08 20 fe 22 8c da  2a 28 f0 05 ee 94 c0 04  |I~. ."..*(......|
000004d0  72 44 c7 fd 92 c4 3c 4f  e0 d5 cf 6f bf 3c 38 17  |rD....<O...o.<8.|
000004e0  fd 1d d2 58 2b 67 28 5c  20 0b 5e 33 6f 9d 65 57  |...X+g(\ .^3o.eW|
000004f0  76 39 ef b1 42 b0 a9 17  ef cd 0b b0 3e 69 14 1d  |v9..B.......>i..|
00000500  84 df 06 20 1c cd e2 a6  49 98 de 89 a1 1b f4 c9  |... ....I.......|
00000510  3c 26 07 eb 10 b5 ca 72  d3 54 c4 4c 40 77 af 36  |<&.....r.T.L@w.6|
00000520  15 38 bc 52 65 d9 dc 4f  11 fe 3b 3c 6a 4f 11 a1  |.8.Re..O..;<jO..|
00000530  56 14 7f 76 ad 8b 09 20  aa 3e 2b cf 6b 7e fd 41  |V..v... .>+.k~.A|
00000540  cb 75 f7 0f e1 73 0b 41  0d 68 6a 5e 5a e7 6b b4  |.u...s.A.hj^Z.k.|
00000550  6e 9c dc d4 21 81 80 24  ad dc 26 30 0c c5 da 25  |n...!..$..&0...%|
00000560  14 68 cb 23 d0 23 cf 14  cb 2e 55 72 a5 bc 22 98  |.h.#.#....Ur..".|
00000570  5d 40 f2 aa dc 98 c4 21  cf db 81 63 db f7 b8 11  |]@.....!...c....|
00000580  7c 4f 45 f7 7b f7 d8 ac  65 33 3a f4 4a cd 7a 57  ||OE.{...e3:.J.zW|
00000590  6c b9 3d bf 75 e5 e3 5c  73 24 8e c7 07 6e 2c 15  |l.=.u..\s$...n,.|
000005a0  62 32 06 22 aa 86 c7 1c  b8 9d 2e ae 4e b0 34 6c  |b2."........N.4l|
000005b0  56 0b 2b 01 b8 8f f8 47  4d 97 ba 9f a0 a2 a1 b5  |V.+....GM.......|
000005c0  3c 55 a8 78 99 4f e9 fa  b8 ca 25 02 97 f3 1c f8  |<U.x.O....%.....|
000005d0  72 f4 a8 aa ce f6 bf d8  ca ee 20 42 9e 42 26 2c  |r......... B.B&,|
000005e0  98 ab 98 8b 7e 3a 0c 04  f8 e5 d7 99 a9 3d 3d 8b  |....~:.......==.|
000005f0  82 9e d9 49 55 5e 10 c4  b3 4f 40 98 44 20 56 d0  |...IU^...O@.D V.|
00000600  dd 9a 7a 92 90 9f e8 1a  9b fb 48 3f c4 df 7f f0  |..z.......H?....|
00000610  9e e6 48 86 0f 91 de 06  3d 57 3c 6d 1f 13 97 6b  |..H.....=W<m...k|
00000620  f3 ec 17 29 21 92 4d 25  fc 3f a0 15 8f 18 be 6f  |...)!.M%.?.....o|
00000630  f8 cf 15 59 c2 b7 02 c6  36 62 ea fd 40 84 c0 0a  |...Y....6b..@...|
00000640  92 6e ad d8 12 e1 3d e8  61 90 49 23 90 91 e5 db  |.n....=.a.I#....|
00000650  6a 9a 18 25 f6 c0 34 43  a4 42 5b 2a 2a 17 96 55  |j..%..4C.B[**..U|
00000660  e4 46 94 8f b6 4d 19 b9  be 77 9a 92 bd 42 9e 93  |.F...M...w...B..|
00000670  7b 09 6c 3d 05 17 20 39  48 33 71 be 7c 07 fc 10  |{.l=.. 9H3q.|...|
00000680  27 a6 91 d2 f2 06 c4 b0  0a a3 5d 09 ba 15 51 0f  |'.........]...Q.|
00000690  e1 97 81 31 bf d3 95 41  f0 c1 8d 77 bc e3 ae 45  |...1...A...w...E|
000006a0  a9 e5 46 f6 f4 27 04 76  21 70 f1 db dc c2 b3 82  |..F..'.v!p......|
000006b0  19 14 af 04 1e 88 ac ea  02 25 bb 90 c2 94 01 af  |.........%......|
000006c0  9f 35 0d f7 98 d0 f4 2e  82 01 be 60 a7 7c 76 68  |.5.........`.|vh|
000006d0  eb c0 2f 06 73 80 65 c4  f6 99 58 d5 9c 15 74 b1  |../.s.e...X...t.|
000006e0  ba 4b 8b 5d a9 75 dc 6d  b9 d9 1b 64 cc 52 6e 54  |.K.].u.m...d.RnT|
000006f0  59 e6 59 69 00 35 23 bf  6a a7 30 48 05 25 c3 01  |Y.Yi.5#.j.0H.%..|
00000700  8c 0a 32 1e 0b ec 2d 6e  3b 52 b0 04 27 a1 d4 68  |..2...-n;R..'..h|
00000710  47 4e d9 75 e3 72 3c e2  43 70 a5 24 fa d8 ba f5  |GN.u.r<.Cp.$....|
00000720  1b 56 ea 78 ad c8 3f 82  90 75 ff 0b d2 e0 2a f3  |.V.x..?..u....*.|
00000730  65 42 7b 0f 01 0e 05 37  fb b4 a9 31 01 47 0a a1  |eB{....7...1.G..|
00000740  0c a4 96 ba 59 6b 06 f1  d3 4f bf a3 ba e4 c6 3d  |....Yk...O.....=|
00000750  ff ff 46 4f b9 18 f2 c8  c4 12 e5 56 fe fb 51 12  |..FO.......V..Q.|
00000760  3e 40 29 df c3 7f 61 33  49 40 7c 4a b3 79 e3 d6  |>@)...a3I@|J.y..|
00000770  9f 09 27 d8 c0 a3 eb 0b  85 b9 de 22 2b 37 42 9b  |..'........"+7B.|
00000780  b5 4f 86 c3 ce a4 6b 7e  2b df 17 fe b6 c9 8f cd  |.O....k~+.......|
00000790  f0 cf 72 b3 dd 9e df e3  aa 20 54 65 62 46 f7 2b  |..r...... TebF.+|
000007a0  5c 1d ba 20 74 8b 37 b0  4c 4b 13 f5 a7 4d cf 3c  |\.. t.7.LK...M.<|
000007b0  32 66 61 fc 60 ee f6 a1  a6 64 1d a1 d9 3e 50 72  |2fa.`....d...>Pr|
000007c0  86 40 7a 65 11 26 5f 3c  74 4f a2 12 bc 2b d5 44  |.@ze.&_<tO...+.D|
000007d0  ab 29 f7 7d d5 34 8f ff  ce c9 a8 e1 77 b7 83 5f  |.).}.4......w.._|
000007e0  ff 76 4f 83 ec 79 b9 bb  e9 e6 55 d8 30 de 6e 78  |.vO..y....U.0.nx|
000007f0  31 09 a0 a5 3a b4 c9 cc  a9 aa 3f 92 26 e1 37 fd  |1...:.....?.&.7.|
00000800  c5 7d 6f c7 c9 9d 23 81  a0 d1 da f1 6f cc 02 c2  |.}o...#.....o...|
00000810  46 b5 d5 bb 54 a5 6e e2  4e cf 61 73 41 37 ed 26  |F...T.n.N.asA7.&|
00000820  14 75 d9 47 a9 de c5 41  00 2c bf 16 75 93 58 a3  |.u.G...A.,..u.X.|
00000830  f7 89 dd 12 62 5e 91 93  94 92 36 d9 2c fa b7 82  |....b^....6.,...|
00000840  be 9f 07 44 a3 f0 ac 83  28 61 62 2e b9 ae a2 cb  |...D....(ab.....|
00000850  bc 64 92 cc b2 be 35 80  bc d0 d3 3d 13 63 5c bc  |.d....5....=.c\.|
00000860  bc 8a db 0b ce cd ed e2  f1 35 9b 82 6b bd 9d ea  |.........5..k...|
00000870  21 93 b6 c9 d9 fc e6 d0  c6 9f cf b1 24 45 4a c1  |!...........$EJ.|
00000880  ae 14 5c 80 90 eb a2 50  08 2d cc b2 0a 2b 92 30  |..\....P.-...+.0|
00000890  91 6e b5 c3 18 ac 17 48  7f 65 28 53 a8 5a 1a 38  |.n.....H.e(S.Z.8|
000008a0  a6 61 5a 60 29 8c 71 71  fb 6e 28 6d 9d 3e 9a cd  |.aZ`).qq.n(m.>..|
000008b0  22 65 1c c5 1d 79 e2 ba  fe 71 ac b5 ad 7b ba a5  |"e...y...q...{..|
000008c0  7e 48 e8 3f b5 bd 5b 49  3d e4 60 b9 4b 7f ea 20  |~H.?..[I=.`.K.. |
000008d0  b8 22 f7 99 79 b6 20 d1  50 bc c4 bd 35 1d 13 a5  |."..y. .P...5...|
000008e0  b2 33 01 e4 d2 e6 54 1f  ea 68 dd 53 f8 0a 9f f5  |.3....T..h.S....|
000008f0  18 f1 1f af 08 e7 3d 21  ca 8c d9 63 13 c7 8a 3f  |......=!...c...?|
00000900  a4 e5 e0 20 49 63 4c 73  57 34 0f 2b aa c7 a3 ad  |... IcLsW4.+....|
00000910  a1 26 c0 09 22 c5 15 8d  2c be d9 dc 97 f4 68 5a  |.&.."...,.....hZ|
00000920  fa 36 07 6a 8a 74 51 c7  78 c8 48 fd 43 94 ba ae  |.6.j.tQ.x.H.C...|
00000930  98 00 33 06 83 30 39 b0  b2 83 8a b8 3b 48 3c ee  |..3..09.....;H<.|
00000940  cd 30 d5 81 13 24 31 12  d8 13 58 05 5b 37 34 ee  |.0...$1...X.[74.|
00000950  8c ef 67 f6 53 7d 97 2e  ff 67 25 61 f7 db ac b1  |..g.S}...g%a....|
00000960  b6 17 cd 4c fa 70 47 25  71 6c 52 78 24 fb c9 d6  |...L.pG%qlRx$...|
00000970  29 fc e3 82 da cb ab 50  eb 80 c3 63 0e b3 a8 ed  |)......P...c....|
00000980  08 df a7 36 35 1d 82 ce  37 f2 cd b9 40 1a 1b fa  |...65...7...@...|
00000990  fc 9a 18 0c 9c 7a 9d d0  d6 0a 9b 75 4c b9 ba 3a  |.....z.....uL..:|
000009a0  f2 c8 e5 3d c9 fc e8 9f  42 bb 0a b7 31 e0 6f 7f  |...=....B...1.o.|
000009b0  8e ed e7 3f 6e 78 0f 52  56 f0 e5 b6 62 d7 09 f6  |...?nx.RV...b...|
000009c0  37 0b fd 99 e7 1b 4a c2  cb 5b c8 5c 59 b8 0f b4  |7.....J..[.\Y...|
000009d0  6a 36 93 87 89 fd c2 0a  41 c9 92 e5 55 54 53 f2  |j6......A...UTS.|
000009e0  2d 40 39 b5 c3 c4 6e da  86 aa 34 79 bb ca 87 5f  |-@9...n...4y..._|
000009f0  4a a8 b8 b2 a2 c5 c0 11  be 71 4e 02 11 b9 31 08  |J........qN...1.|
00000a00  cb 67 1d 6b e8 df 11 0f  7a 80 a5 80 ab 58 79 ae  |.g.k....z....Xy.|
00000a10  a5 40 58 b7 d9 32 13 5a  ac 9d ee 25 24 5e fb 18  |.@X..2.Z...%$^..|
00000a20  30 64 7b 08 44 84 7b b1  a9 a1 d6 88 7a 46 41 5d  |0d{.D.{.....zFA]|
00000a30  09 e2 99 f1 38 a3 65 f1  2f 62 3c df bc 65 5b 1d  |....8.e./b<..e[.|
00000a40  2a f7 f7 b2 f6 13 0c c1  7c aa bb 4f 7d 8a 5e 81  |*.......|..O}.^.|
00000a50  35 76 e8 44 09 b7 2e ce  d8 88 87 a8 dc 13 0b dd  |5v.D............|
00000a60  a6 cf c3 7f 55 25 5c 31  e5 82 00 0d a0 e8 ea 9c  |....U%\1........|
00000a70  a9 bc a4 38 50 2c 53 23  8c 24 68 97 37 c5 33 19  |...8P,S#.$h.7.3.|
00000a80  af 0a 66 ac 06 70 3b d3  f1 d5 67 88 bc b9 b2 c7  |..f..p;...g.....|
00000a90  21 2f 2f cf 06 06 c2 8f  2c 0e 44 ca 3a 47 a4 06  |!//.....,.D.:G..|
00000aa0  c5 62 7d 2a a4 d5 34 92  6d d9 92 d6 34 b2 e7 d3  |.b}*..4.m...4...|
00000ab0  bd 58 90 73 d7 dc a1 27  93 99 98 ae 29 bc 3d f4  |.X.s...'....).=.|
00000ac0  c2 b0 4d 9f dd 5d 03 17  e2 36 db d2 2a c7 9b 51  |..M..]...6..*..Q|
00000ad0  a6 60 4a f8 94 9e 56 2b  ef 99 65 04 fc c7 a6 9d  |.`J...V+..e.....|
00000ae0  c1 24 13 29 3c 63 93 08  f9 d1 c9 ed 84 70 f0 fa  |.$.)<c.......p..|
00000af0  e0 77 fa e9 56 37 bb e9  c8 38 a8 c1 77 c3 de 54  |.w..V7...8..w..T|
00000b00  e2 6e 67 09 70 b1 53 6f  9e 63 7d 9a d7 1c 2f ff  |.ng.p.So.c}.../.|
00000b10  9c f8 ce 41 85 77 8b 3a  31 3d 0f 63 91 4e 99 f8  |...A.w.:1=.c.N..|
00000b20  c3 f2 00 74 83 3c 16 4c  ec 5c 8a aa 51 65 19 ef  |...t.<.L.\..Qe..|
00000b30  7c 62 d4 22 bd 6b 7a c5  08 72 ff 10 5d 41 ec 8b  ||b.".kz..r..]A..|
00000b40  81 46 41 ea f1 da 49 e8  57 c4 19 1f 92 34 72 7f  |.FA...I.W....4r.|
00000b50  ee 17 1a 96 f7 bc 14 7e  78 d3 dc 6d 90 1c a9 1d  |.......~x..m....|
00000b60  30 d6 81 43 af 29 0e f2  f8 c6 e6 5e 9c d7 e8 e7  |0..C.).....^....|
00000b70  a9 47 62 bc 08 d2 0e b2  c2 a0 ad 41 59 63 0f ce  |.Gb........AYc..|
00000b80  46 14 c1 f2 29 b6 33 f7  7c f0 f3 90 5b 73 27 52  |F...).3.|...[s'R|
00000b90  08 3d 49 ae d7 f2 7c b3  f7 2e e7 bd c8 a4 47 c5  |.=I...|.......G.|
00000ba0  f2 e3 c9 b1 5a 63 69 eb  c3 ea b7 fc 3a c4 e0 62  |....Zci.....:..b|
00000bb0  ed b8 2c d2 e7 7b b1 d6  b1 03 bf 33 06 09 b8 c5  |..,..{.....3....|
00000bc0  76 30 f7 c8 ce 04 eb eb  f7 72 80 60 2b 77 0e 69  |v0.......r.`+w.i|
00000bd0  d7 d2 6a f0 71 c0 ff 37  73 a5 3c 86 01 40 3d 39  |..j.q..7s.<..@=9|
00000be0  4c 03 38 0c a0 30 d5 10  5a 9a 16 d1 00 09 d3 50  |L.8..0..Z......P|
00000bf0  2f a6 80 4d d2 6b db 9a  c9 54 8b 4b b2 91 46 79  |/..M.k...T.K..Fy|
00000c00  d3 02 fd b5 48 53 84 70  74 eb 23 77 a6 94 b8 d7  |....HS.pt.#w....|
00000c10  ef 97 b9 d7 b7 ae d1 d2  bd 11 68 51 00 22 48 d8  |..........hQ."H.|
00000c20  73 ee 1e 55 a6 39 8d ee  2a 56 4a 42 68 44 6e 12  |s..U.9..*VJBhDn.|
00000c30  09 d0 fb b0 25 60 9d 5c  6e f7 73 ec ca 29 f7 a1  |....%`.\n.s..)..|
00000c40  10 8e 52 01 86 08 21 4d  06 e1 a1 2b 89 5c a0 19  |..R...!M...+.\..|
00000c50  ae 96 fa 6b 8b 20 5f c5  f9 dc 63 1c 97 e2 30 a5  |...k. _...c...0.|
00000c60  00 89 8f f5 b3 e3 a5 00  09 89 cc a2 f8 bc 9f ac  |................|
00000c70  3b b9 29 b2 50 2f 86 74  cf 4c 7f dd ad 89 04 1f  |;.).P/.t.L......|
00000c80  5e 21 b6 16 e0 28 b2 ce  3e 48 52 d0 71 49 0f c3  |^!...(..>HR.qI..|
00000c90  b7 aa 2d 0c 9e 85 08 0d  83 03 a9 61 99 3f 7e b4  |..-........a.?~.|
00000ca0  0f 0f 36 80 e3 b5 c8 c5  5c 7f 9a 8d c1 2f 49 ef  |..6.....\..../I.|
00000cb0  e5 51 bd 59 11 34 06 00  dd 5f d7 ff 82 fa 22 ff  |.Q.Y.4..._....".|
00000cc0  4f ea 51 f3 e2 f9 1b 6c  31 35 4e eb 6b 24 b1 69  |O.Q....l15N.k$.i|
00000cd0  60 b9 53 95 b9 d1 7a 7c  99 1b e8 75 5a f3 90 33  |`.S...z|...uZ..3|
00000ce0  a6 8a bd b0 15 db 45 7f  97 bf 20 64 c4 72 bb 7c  |......E... d.r.||
00000cf0  03 ec fc 4a e7 3f 2e 0b  ee a5 02 50 59 53 a4 c5  |...J.?.....PYS..|
00000d00  d0 9e a6 08 ca e0 e5 7d  a9 67 cf 87 7d 69 c8 b9  |.......}.g..}i..|
00000d10  0b d0 90 11 27 7e e1 9f  cf e2 4a 26 98 95 1d 2c  |....'~....J&...,|
00000d20  16 b9 de 86 65 a7 1a cb  1e 28 25 9e 1b d5 e2 4e  |....e....(%....N|
00000d30  37 02 b8 a9 b3 d6 64 ff  7f 0b 4e 98 35 0f 61 25  |7.....d...N.5.a%|
00000d40  0d 80 aa c0 c2 5f b0 7c  24 d0 e1 f3 95 13 4b 85  |....._.|$.....K.|
00000d50  d8 6e b0 e0 37 3b b5 a9  da 5e 24 96 db 63 f1 7e  |.n..7;...^$..c.~|
00000d60  5b 2d 5a 57 d3 d0 f7 64  ad f4 a4 e8 4e ee 3f 29  |[-ZW...d....N.?)|
00000d70  f7 99 6f 16 fc a5 6d ad  60 0c 12 37 0d 93 40 7e  |..o...m.`..7..@~|
00000d80  2c 64 b0 79 64 3b a5 9a  c6 f7 98 79 38 bd 80 ea  |,d.yd;.....y8...|
00000d90  6e 42 b6 c1 9b be bd d9  fc f0 79 95 41 44 08 13  |nB........y.AD..|
00000da0  a1 66 44 8d 3f 87 29 76  db cc 84 0b 00 a8 ef fc  |.fD.?.)v........|
00000db0  ac b2 2c 64 ea ff 97 27  04 82 23 c7 06 92 49 6a  |..,d...'..#...Ij|
00000dc0  1d e0 10 e6 86 a4 a4 f4  95 f0 15 65 44 ff 6b 6b  |...........eD.kk|
00000dd0  be 1a a0 2f 12 46 93 b5  74 9c b1 a7 fc e1 1b 56  |.../.F..t......V|
00000de0  07 24 80 bd 81 65 11 6a  3d bd c5 c6 21 3e 14 b2  |.$...e.j=...!>..|
00000df0  0e 36 20 1e e6 f3 13 ea  51 9a 57 4b c2 6e 4d 59  |.6 .....Q.WK.nMY|
00000e00  73 3e b4 7e b7 c3 ac 1d  9c e6 9c 57 a6 be 75 11  |s>.~.......W..u.|
00000e10  09 0b b3 5e 62 28 ca d0  cb 34 3e 1d bf 09 e6 3b  |...^b(...4>....;|
00000e20  9a 47 51 33 9d 11 a5 26  86 02 56 88 1c f2 8e 50  |.GQ3...&..V....P|
00000e30  4d 8b 32 29 80 4b c9 94  0f 6b 82 3b 63 fd 75 94  |M.2).K...k.;c.u.|
00000e40  53 4e 6f d8 9f 8c ca e3  d6 bf f8 c4 5b f4 44 f4  |SNo.........[.D.|
00000e50  dc e5 61 17 b4 57 6d 68  04 37 17 1e 55 51 de 3e  |..a..Wmh.7..UQ.>|
00000e60  a5 30 29 5b bf cf 56 30  c2 a6 4f 88 16 03 f6 0e  |.0)[..V0..O.....|
00000e70  b8 95 b9 ef 2e 09 f0 5e  a6 bf c3 9c 20 93 7f 76  |.......^.... ..v|
00000e80  ea 1d 75 0e 44 73 a7 9b  85 5f d2 fa d6 38 9a a6  |..u.Ds..._...8..|
00000e90  46 e3 84 f6 00 27 b7 33  4f 6b 0c 50 c9 c7 4a 89  |F....'.3Ok.P..J.|
00000ea0  49 5b d5 27 4e d5 6a d7  77 69 78 83 c3 22 01 b4  |I[.'N.j.wix.."..|
00000eb0  53 91 a6 b5 fa 60 08 35  7a 86 d0 e5 db 60 25 0c  |S....`.5z....`%.|
00000ec0  6b 03 42 66 e2 10 65 97  2f 53 fb 5b 24 ae 4f 31  |k.Bf..e./S.[$.O1|
00000ed0  5c b7 bc 3a bd f0 8e 1d  3f de 41 31 96 4a bb 11  |\..:....?.A1.J..|
00000ee0  ef db f2 69 84 e7 a9 81  a6 f9 56 ab ad 8e c2 4e  |...i......V....N|
00000ef0  ae 9c 81 0e b7 bb 16 54  34 31 8a e7 f5 e0 bf 6d  |.......T41.....m|
00000f00  e0 10 16 93 9a e2 b4 df  a1 69 7b 95 82 b4 4a 35  |.........i{...J5|
00000f10  95 dc                                             |..|

--> send 64 bytes ← client Finished
00000000  14 03 03 00 01 01 17 03  03 00 35 10 4c 41 35 68  |..........5.LA5h|
00000010  f6 10 18 6c 62 bc 07 69  bc d5 a3 6b a6 a3 1c 85  |...lb..i...k....|
00000020  73 57 ca e0 18 bb 61 2e  b4 d1 48 f3 00 14 fe 4a  |sW....a...H....J|
00000030  2e 18 de 7e 04 8f e2 0d  0e 77 05 dc 97 2b 09 7b  |...~.....w...+.{|

--> send 78 bytes ← HTTP request
00000000  17 03 03 00 49 d9 b4 44  8e ee 2b 3d af bd ee 18  |....I..D..+=....|
00000010  b9 a8 bb ee df e6 f7 ec  60 4f 7e ba ef 59 13 c2  |........`O~..Y..|
00000020  eb 04 6e 78 6c 3c c5 23  ab 61 cf 01 02 39 2a da  |..nxl<...a...9*.|
00000030  f9 a7 72 d3 8b 12 39 02  55 6e b0 de 28 8f cc 07  |..r...9.Un..(...|
00000040  7f 35 e0 d2 c5 de 94 cc  ed c8 d1 f7 7f 7e        |.5...........~|

<-- recv 936 bytes ← HTTP response
00000000  17 03 03 03 70 ab ba 6b  74 8c 14 48 b7 05 a0 14  |....p..kt..H....|
00000010  af 91 7e ce fe 2a 4d 73  63 2b f2 4e 01 fe 36 45  |..~..*Msc+.N..6E|
00000020  0e 2d 7e c0 2a 0f 16 a4  6b 1e 81 4c e6 96 a7 aa  |.-~.*...k..L....|
00000030  8a b9 9d d6 a7 0c fa c9  4f 96 3d a0 bd 81 3d b5  |........O.=...=.|
00000040  3d 66 2f c3 0f 6d f6 18  05 6f b9 09 cd 34 15 06  |=f/..m...o...4..|
00000050  52 f0 7a 5d fd b8 d5 ee  1a 98 79 ec dd 96 e6 ec  |R.z]......y.....|
00000060  57 55 f5 57 25 ea b2 d2  ee bd 5f 5d e8 ab 9f 8a  |WU.W%....._]....|
00000070  5a b5 b6 25 c7 9d 46 9c  0f c1 da 32 37 33 31 1b  |Z..%..F....2731.|
00000080  6e bb 0f 50 b0 62 e3 59  76 ad 36 9e b4 07 73 8f  |n..P.b.Yv.6...s.|
00000090  2d 23 9b b1 15 67 86 fb  d4 e3 73 e0 17 98 d2 48  |-#...g....s....H|
000000a0  ad 86 35 70 33 1d 5c 1c  e0 f2 3c d4 9c be 8b 40  |..5p3.\...<....@|
000000b0  a9 36 2f 48 24 68 9e cf  0b ec 43 83 c4 64 56 c0  |.6/H$h....C..dV.|
000000c0  37 92 be 4d 79 09 34 59  cb 46 5a 62 00 65 d2 35  |7..My.4Y.FZb.e.5|
000000d0  83 87 35 35 9f a7 eb ea  f0 e4 ac 1a a1 c8 48 26  |..55..........H&|
000000e0  c7 43 e4 cf 44 05 ad 6b  00 44 a1 c5 f0 1d 3c 07  |.C..D..k.D....<.|
000000f0  e2 78 06 d8 b4 24 94 05  ee 10 c0 27 1b 83 16 46  |.x...$.....'...F|
00000100  7b e8 f2 e2 37 73 8b 6a  84 4b ab ab cb 2f ba 33  |{...7s.j.K.../.3|
00000110  17 b6 48 99 28 0f 2c a2  a3 61 3f 09 fb 78 32 a8  |..H.(.,..a?..x2.|
00000120  56 9a 42 cb a4 93 ae 77  4b 6a 17 28 64 47 16 e9  |V.B....wKj.(dG..|
00000130  e7 6e b6 d5 15 68 65 e4  fc a2 1d d3 20 05 54 d0  |.n...he..... .T.|
00000140  1e 91 fa de bd 69 14 c1  a3 07 b3 cd 48 e3 81 f8  |.....i......H...|
00000150  5b 9c 34 2d 99 1e 94 1e  4d db 7d 1a 5b 8e c4 a5  |[.4-....M.}.[...|
00000160  81 ef a0 b0 16 d4 5e 7e  74 eb cf 62 4b 6b 0e 15  |......^~t..bKk..|
00000170  48 4c 32 58 b4 03 f3 35  7d d6 3b 11 ef e2 1f 4a  |HL2X...5}.;....J|
00000180  cf 2b 3d 38 eb 2e fb 7b  d3 c4 cf 56 df 89 f6 55  |.+=8...{...V...U|
00000190  4d 70 8b 4d f4 31 90 4f  b1 32 25 4a 55 f3 df 79  |Mp.M.1.O.2%JU..y|
000001a0  16 e3 dd ac 8e 0c c3 0b  79 af 59 02 53 a4 4f eb  |........y.Y.S.O.|
000001b0  10 ee e5 99 4a 14 f4 a9  8e ea ee bf c9 88 0d 71  |....J..........q|
000001c0  72 55 cf c7 93 2f 8e 6f  be 8c 99 67 03 3a 19 ea  |rU.../.o...g.:..|
000001d0  01 9d 5d c9 2e 5c e5 60  e4 d6 06 4d 70 ab 8f 9a  |..]..\.`...Mp...|
000001e0  92 bb b9 cc 75 6d 52 a8  39 d5 d2 8c a8 52 d2 c3  |....umR.9....R..|
000001f0  65 2f 22 c5 eb da b9 fa  1d 40 cb 7f 97 29 db 50  |e/"......@...).P|
00000200  b9 f6 9a e0 1d 55 04 78  71 ee 4c ec 58 ee 42 d6  |.....U.xq.L.X.B.|
00000210  6f d2 8b 45 d9 96 5c a8  f1 fe 8a eb 46 cc ee 81  |o..E..\.....F...|
00000220  a6 a7 1f ce 1b ac 01 eb  48 6d 9f a6 77 a8 7c 9a  |........Hm..w.|.|
00000230  ad ea 9d 0a 65 95 85 15  d9 9d 10 11 7b f0 7c 1c  |....e.......{.|.|
00000240  97 f5 59 f4 0d ae fd d6  9d 40 41 a6 24 9c 90 d0  |..Y......@A.$...|
00000250  45 50 7d 43 cf 97 e6 91  82 98 1f 15 1f 6f 36 61  |EP}C.........o6a|
00000260  29 cc ca 70 48 22 5c a9  6f 01 65 35 18 fc 8f 41  |)..pH"\.o.e5...A|
00000270  b9 f4 8c 2a e9 7f 35 b4  78 46 b8 e7 d3 3f c7 9a  |...*..5.xF...?..|
00000280  21 de ed 4b d6 d9 28 8a  45 ef 8d 07 87 1d 2a 25  |!..K..(.E.....*%|
00000290  3c 38 de ad 95 6e a8 75  c1 5c cf 12 4d 2e f7 d2  |<8...n.u.\..M...|
000002a0  ba 20 c0 a1 44 30 39 29  5f 26 5f 1e c8 a7 67 3c  |. ..D09)_&_...g<|
000002b0  eb b6 6d 75 76 39 82 88  41 7b 66 1b 6b ff 3f fc  |..muv9..A{f.k.?.|
000002c0  03 ad 4c 3c 03 3a 43 bf  f8 51 58 08 cc a4 c7 94  |..L<.:C..QX.....|
000002d0  24 65 ca ea 64 00 10 7c  e7 1c 2e 7f fb 58 5e 78  |$e..d..|.....X^x|
000002e0  68 71 78 b5 9b d5 8f 76  ef ef b8 77 03 36 9c 81  |hqx....v...w.6..|
000002f0  1f d9 a5 9d de 9e 77 f8  40 fa fc 0b e0 98 ed e5  |......w.@.......|
00000300  bf c4 5e 9d 3c e8 d2 47  90 1c 47 4e c4 89 ab a0  |..^.<..G..GN....|
00000310  db 94 81 bf 14 af 84 d3  f1 96 1c fa 17 6f 0d f4  |.............o..|
00000320  57 5e 88 8f 6c a4 5d 2a  ba fa 07 f1 52 7f 70 a1  |W^..l.]*....R.p.|
00000330  73 c6 26 08 b0 d9 58 c3  74 fb e0 e9 72 bf 10 43  |s.&...X.t...r..C|
00000340  1b 0f 8b 00 dc a0 eb 02  50 72 10 b2 f7 ea 34 86  |........Pr....4.|
00000350  80 47 6e e0 86 38 4d df  c1 8b 3b 64 fc cf bd 47  |.Gn..8M...;d...G|
00000360  c2 89 43 cd 2f 18 e0 eb  a9 88 36 04 a6 27 9c 42  |..C./.....6..'.B|
00000370  2b 23 5b 03 94 17 03 03  00 16 06 40 e6 95 70 bb  |+#[........@..p.|
00000380  cd e5 46 22 94 3f 0e e3  73 f8 76 5c 2d 75 9c ba  |..F".?..s.v\-u..|
00000390  17 03 03 00 13 92 4a 34  db 3d 5b 1b 5f 54 71 81  |......J4.=[._Tq.|
000003a0  ff 70 94 b3 0a 84 b5 7f                           |.p......|

--> send 24 bytes ← close_notify
00000000  17 03 03 00 13 32 8a 57  61 f5 d0 8b 5d 7a e2 c9  |.....2.Wa...]z..|
00000010  71 de 4f a7 f4 ee cb ed                           |q.O.....|

```


:::
