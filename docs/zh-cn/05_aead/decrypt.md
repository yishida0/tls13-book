# 从加密记录中取出消息

ServerHello之后，服务器会把EncryptedExtensions、Certificate、CertificateVerify、Finished这4条握手消息放入加密记录中发来。本页将在`conn.go`中编写客户端读取并解密加密记录，再从中逐条取出握手消息的处理。

## 加密记录与握手消息

客户端逐条接收服务器发来的握手消息，一边确认内容一边推进握手。不过，在通信路径上传输的数据是放在加密记录中的。因此，需要读取记录、进行解密并取出握手消息的处理。

从解密后的记录中取出消息时的问题在于，记录的分界与握手消息的分界并不一致。[RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)既允许在一个记录中放入多条消息，也允许把一条消息拆分到多个记录中。

### 记录大小的上限

[RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)规定，一个记录能放入的明文长度最多为2<sup>14</sup>字节（16,384字节）。另一方面，握手消息主体的长度用头部中的3个字节表示，因此最多可以写到2<sup>24</sup> − 1字节（16,777,215字节）。排列发送服务器证书和中间证书的Certificate，有时会超过16,384字节。这时，服务器会把Certificate拆分到2个以上的记录中发送。图1是把20,000字节的Certificate拆分到2个记录中发送的例子。着色的2个方框合起来是1条Certificate。

![Certificate跨越2个记录的例子。记录2从Certificate的后半部分开始，开头没有握手头部](./img/10.svg)

*Certificate跨越2个记录的例子*

记录2的开头没有握手消息的头部，而是从Certificate的中间开始。加密和认证标签的验证以记录为单位进行，因此客户端要读取完整的记录之后再解密。另一方面，解密后的记录中，有时只包含握手消息的一部分。

## 实现

### 要构建的整体结构

读取记录的`ReadRecord`、解密的`decrypt`、解析握手消息的`UnmarshalHandshake`都已经实现。本页将把它们组合起来，把接收处理分为2层。`readAndDecryptRecord`读取一个记录并解密，`readHandshake`把解密后的数据累积到缓冲区中，并逐条切出握手消息。两者都要处理TCP连接和接收状态，因此作为`Conn`结构体的方法。

图2展示了本页要构建的方法与已有函数之间的关系。框中的2个是本页要构建的`Conn`的方法，灰色的3个是已有的函数。实线箭头表示数据传递的方向，虚线箭头表示哪个方法调用哪个函数。

```mermaid
flowchart BT
    TCP["TCP连接"] -->|字节序列| RR["ReadRecord（record.go）<br/>读取一个记录"]
    RR -->|记录| RDR

    subgraph Conn["Conn（conn.go）"]
        RDR["readAndDecryptRecord<br/>有密钥时进行解密"] -->|解密后的记录| RH["readHandshake<br/>切出一条消息"]
    end

    RH -->|消息| HS["握手处理"]

    HS -.->|调用| RH
    RH -.->|调用| RDR
    RDR -.->|调用| RR
    RDR -.->|调用| DEC["decrypt（record_protection.go）<br/>用AEAD解密"]
    RH -.->|调用| UH["UnmarshalHandshake（handshake.go）<br/>解析消息"]
    classDef existing fill:#f3f3f3,stroke:#999,color:#555
    class RR,DEC,UH existing
```

*接收到的字节序列成为握手消息的过程*

### 表示连接的结构体

创建`conn.go`，定义表示TLS连接的`Conn`结构体。

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}
```

:::

`conn`字段保存TCP连接，`handshakeBuf`字段保存尚未切出的握手消息的字节序列。

`in`字段放入用于解密服务器发来记录的`recordProtection`。`recordProtection`持有服务器发送记录所用的密钥、iv和序列号，并通过`decrypt`方法解密一个记录。不过，作为密钥来源的`server_handshake_traffic_secret`在收到ServerHello之前无法派生。因此，`Conn`在`in`字段为`nil`的状态下创建。握手处理在派生出`server_handshake_traffic_secret`时，把用`newRecordProtection`创建的`recordProtection`放入`in`字段。也就是说，根据`in`字段是否为`nil`，就能判断是否已进入解密记录的阶段。

### 读取并解密一个记录

`readAndDecryptRecord`读取一个记录，有密钥时进行解密，并作为`TLSPlaintext`返回。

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

本书会跳过为了与旧的中间设备兼容而发送的change_cipher_spec记录。`in`字段为`nil`时，由于还没有密钥，直接返回读取到的记录。有密钥时用`decrypt`解密，并根据TLSInnerPlaintext中包含的真正类型和内容重新创建`TLSPlaintext`。如果有密钥却收到了明文记录，则视为错误。

### 切出握手消息

`readHandshake`取出一条握手消息，返回解析后的`Handshake`，以及用于加入transcript的字节序列`raw`。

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

握手消息的头部是由1字节的类型和3字节的主体长度组成的4个字节。`hasCompleteHandshake`使用头部所示的主体长度，确认缓冲区开头是否已凑齐整条消息。`readHandshake`按以下顺序处理。

1. 用`hasCompleteHandshake`确认`handshakeBuf`中是否已凑齐整条消息。如果已凑齐，进入第4步。
2. 用`readAndDecryptRecord`读取一个记录，有密钥时进行解密。如果类型不是handshake，则返回错误。
3. 把记录的内容追加到`handshakeBuf`的末尾，回到第1步。
4. 从`handshakeBuf`的开头切出`n`字节作为`raw`，并从缓冲区中去掉这部分。
5. 用`UnmarshalHandshake`解析`raw`，返回`msg`和`raw`。

## 本页编写的代码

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
