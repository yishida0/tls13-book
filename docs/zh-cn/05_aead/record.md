# 加密记录

本页确认加密记录的结构，并把表示加密前明文的TLSInnerPlaintext实现为`tlsInnerPlaintext`结构体。

## 加密记录的结构

TLS的记录分为放入未加密数据的TLSPlaintext，和放入加密数据的TLSCiphertext。TLSCiphertext的结构如下。

TLSCiphertext的外层ContentType始终为23，并把密文和认证标签放入`encrypted_record`。加密前的数据用TLSInnerPlaintext这种格式表示。

```
TLSCiphertext
├── opaque_type = 23, version, length       ← 5字节的头部。明文
└── encrypted_record                        ← 已加密
    └── TLSInnerPlaintext
        ├── content                         ← 真正的内容
        ├── type                            ← 真正的类型（1字节）
        └── zeros                           ← 填充（0字节以上）
```

![TLSCiphertext的结构。encrypted_record由加密后的TLSInnerPlaintext和认证标签组成，解密后得到content、type和zeros](./img/11.svg)


### TLSCiphertext

TLSCiphertext的结构在RFC中定义如下。

> ```rust
> struct {
>     ContentType opaque_type = application_data; /* 23 */
>     ProtocolVersion legacy_record_version = 0x0303; /* TLS v1.2 */
>     uint16 length;
>     opaque encrypted_record[TLSCiphertext.length];
> } TLSCiphertext;
> ```
>
> 来源：[RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSCiphertext与TLSPlaintext的字段名称和含义不同，但头部和载荷的排列方式相同。

- `type`根据内容取20～23，而`opaque_type`始终为23（application_data）。加密后，无论内容是握手还是告警，外层一律标为application_data，从而对路径上的设备隐藏真正的类型。
- `fragment`是明文，而`encrypted_record`是密文和认证标签。

由于字节序列的结构相同，第2章中实现的`ReadRecord`和`TLSPlaintext`可以直接使用。不需要创建`TLSCiphertext`类型，只要把加密后的字节序列当作带有`ContentTypeApplicationData`的`TLSPlaintext`处理即可。

### TLSInnerPlaintext

TLSInnerPlaintext的结构在RFC中定义如下。外层的`opaque_type`始终为23，因此实际数据的类型放在TLSInnerPlaintext中。

> ```rust
> struct {
>     opaque content[TLSPlaintext.length];
>     ContentType type;
>     uint8 zeros[length_of_padding];
> } TLSInnerPlaintext;
> ```
>
> 来源：[RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

TLSInnerPlaintext是在明文末尾附加1字节的实际类型，再加上0字节以上填充的结构。解密后去掉填充，读取其前面的1个字节，就能知道数据的类型。

`zeros`是为了使他人难以从记录长度推测内容而加入的填充。发送方可以在记录长度的上限范围内决定填充的量。本书不添加填充，但接收方需要将其去除。

## 实现

### 组装TLSInnerPlaintext

在`record.go`中添加结构体，以及与字节序列之间的相互转换。发送方只需在内容末尾附加1字节的类型。

::: code-group

```go [record.go]
type tlsInnerPlaintext struct {
	content     []byte
	contentType ContentType
}

func (p *tlsInnerPlaintext) marshal() []byte {
	buf := make([]byte, 0, len(p.content)+1)
	buf = append(buf, p.content...)
	return append(buf, byte(p.contentType))
}
```

:::

接收方从末尾取出类型。不过，末尾可能附有`zeros`，因此要从后往前跳过零，把最先找到的非零字节当作类型。

::: code-group

```go [record.go]
var errInnerPlaintextNoType = errors.New("tls13: inner plaintext missing content type")

func parseTLSInnerPlaintext(data []byte) (*tlsInnerPlaintext, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, errInnerPlaintextNoType
	}
	return &tlsInnerPlaintext{
		content:     data[:i],
		contentType: ContentType(data[i]),
	}, nil
}
```

:::

如果全部是零，就无法确定类型，因此返回`errInnerPlaintextNoType`。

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
├── extensions.go
├── server_hello.go
└── key_schedule.go
```

```go [record.go]
package tls13

import (
	"encoding/binary"
	"errors"
	"io"
)

var (
	errPayloadTooLarge      = errors.New("tls13: payload too large")
	errInnerPlaintextNoType = errors.New("tls13: inner plaintext missing content type")
)

type TLSPlaintext struct {
	Type    ContentType
	Version TLSVersion
	Length  uint16
	Payload []byte
}

func NewTLSPlaintext(contentType ContentType, fragment []byte) *TLSPlaintext {
	return &TLSPlaintext{
		Type:    contentType,
		Version: TLS_VERSION_1_2,
		Length:  uint16(len(fragment)),
		Payload: fragment,
	}
}

func (p *TLSPlaintext) Marshal() []byte {
	buf := make([]byte, 5, 5+len(p.Payload))
	buf[0] = byte(p.Type)
	binary.BigEndian.PutUint16(buf[1:], uint16(p.Version))
	binary.BigEndian.PutUint16(buf[3:], p.Length)
	return append(buf, p.Payload...)
}

func ReadRecord(r io.Reader) (*TLSPlaintext, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(hdr[3:])
	if int(length) > maxPayloadLen {
		return nil, errPayloadTooLarge
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return &TLSPlaintext{
		Type:    ContentType(hdr[0]),
		Version: TLSVersion(binary.BigEndian.Uint16(hdr[1:])),
		Length:  length,
		Payload: payload,
	}, nil
}

type tlsInnerPlaintext struct {
	content     []byte
	contentType ContentType
}

func (p *tlsInnerPlaintext) marshal() []byte {
	buf := make([]byte, 0, len(p.content)+1)
	buf = append(buf, p.content...)
	return append(buf, byte(p.contentType))
}

func parseTLSInnerPlaintext(data []byte) (*tlsInnerPlaintext, error) {
	i := len(data) - 1
	for i >= 0 && data[i] == 0 {
		i--
	}
	if i < 0 {
		return nil, errInnerPlaintextNoType
	}
	return &tlsInnerPlaintext{
		content:     data[:i],
		contentType: ContentType(data[i]),
	}, nil
}
```

:::
