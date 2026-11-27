# ClientHello与ServerHello的作用

在[第2章](/zh-cn/02_record/record)中，我们编写了TLS消息共用的容器。本章将编写装入其中的消息。
本章处理的是TLS通信开始时交换的ClientHello和ServerHello。我们将使用上一章编写的容器，实现这两种消息的收发。

## TLS通信从“初次见面”开始

TLS通信有时是在客户端和服务器彼此一无所知的状态下开始的，例如与第一次访问的网站的服务器通信时。
此时既没有确定使用哪种加密方式，也没有确定加密所用的密钥。通过一次往返确定加密方式和密钥的，就是ClientHello和ServerHello的交换。

这次交换要确定两件事。

1. 就使用的工具达成一致：TLS的版本、密码套件、密钥交换方式、签名算法。客户端列出自己支持的选项，服务器从中选择
2. 交换密钥的材料：双方互相发送公钥，并各自在本地计算出相同的共享秘密

[第5章](/zh-cn/05_aead/aead)会详细说明，TLS使用对称加密来交换数据。
要用对称加密交换数据，客户端和服务器必须持有相同的密钥。
为了生成这个密钥，双方在ClientHello和ServerHello的交换中交换公钥，并计算出相同的共享秘密。

## ClientHello的数据结构

我们马上从ClientHello的结构开始看。RFC中ClientHello的定义如下。

> ```rust
> struct {
>     ProtocolVersion legacy_version = 0x0303;    /* TLS v1.2 */
>     Random random;
>     opaque legacy_session_id<0..32>;
>     CipherSuite cipher_suites<2..2^16-2>;
>     opaque legacy_compression_methods<1..2^8-1>;
>     Extension extensions<7..2^16-1>;
> } ClientHello;
> ```
>
> 来源：[RFC 9846 §4.2.2 Client Hello](https://datatracker.ietf.org/doc/html/rfc9846#section-4.2.2)

![ClientHello的字段与长度的排列](./img/8.svg)

::: tip 如何判断是否需要长度字段
ClientHello的struct中一个长度字段都没有写，但实际的字节序列中是有长度的。可以根据类型名后面的记法来判断。

如果带有`<下限..上限>`，就是可变长，内容前面会放入长度。长度的宽度是表示上限所需的字节数。

> Variable-length vectors are defined by specifying a subrange of legal lengths, inclusively, using the notation `<floor..ceiling>`. When these are encoded, the actual length precedes the vector's contents in the byte stream. The length will be in the form of a number consuming as many bytes as required to hold the vector's specified maximum (ceiling) length.
> <br><br>
> 译）可变长向量通过使用`<floor..ceiling>`记法、指定包含上下限在内的合法长度范围来定义。对其进行编码时，实际长度在字节流中置于向量内容之前。长度采用数值形式，所占字节数为容纳该向量指定的最大长度（上限）所需的字节数。
>
> 来源：[RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

`<0..32>`的上限32可以放进1个字节，所以长度是1个字节；`<2..2^16-2>`则是2个字节。下限是决定内容最小长度的约束，与宽度无关。

带有`[n]`的字段，以及`uint16`这样的类型本身，都是定长的，不放入长度。

> The length of the vector is not included in the encoded stream.
> <br><br>
> 译）向量的长度不包含在编码后的流中。
>
> 来源：[RFC 9846 §3.4 Vectors](https://datatracker.ietf.org/doc/html/rfc9846#section-3.4)

套用到ClientHello的6个字段上，放入长度的是`legacy_session_id`（1字节）、`cipher_suites`（2字节）、`legacy_compression_methods`（1字节）、`extensions`（2字节）这4个。`legacy_version`和`random`不放入长度。
:::

## ClientHello各字段的含义与填入的值

| 字段 | 作用 | 本书填入的值 |
|---|---|---|
| `legacy_version` | 用于TLS 1.2及更早版本的版本协商。为了避免遇到拒绝较高版本号的服务器，放入固定值。真正的版本协商由`supported_versions`扩展负责 | `0x0303`（TLS 1.2） |
| `random` | 每次连接都不同的32字节随机数。通过Transcript Hash进入密钥派生和签名的对象，防止重用过去的交换 | 用`crypto/rand`生成 |
| `legacy_session_id` | TLS 1.2中用于会话恢复的标识符。TLS 1.3中会话恢复已并入PSK，此字段没有作用 | 长度0（不使用兼容模式） |
| `cipher_suites` | 按优先级从高到低排列记录保护的算法和HKDF使用的哈希函数 | 仅`TLS_AES_128_GCM_SHA256` |
| `legacy_compression_methods` | TLS 1.2及更早版本的压缩方式列表。TLS 1.3废除了压缩本身 | `{0}`（null压缩） |
| `extensions` | 实质性的协商全部在这里进行。除了申报版本、密钥交换方式、签名方式之外，公钥和连接目标也在这里发送 | 5个扩展（[实现Extension（扩展）](/zh-cn/03_kex/ext)、[密钥分发问题与密钥交换](/zh-cn/03_kex/dh)） |

*ClientHello的各字段与本书填入的值*

::: tip 带有legacy的字段
6个字段中有3个带有`legacy_`。这3个都是在TLS 1.2及更早版本中用于版本协商、会话恢复、选择压缩方式的字段。它们在TLS 1.3中已经完成了使命，但为了让ClientHello的字节序列保持与TLS 1.2相同的形式，避免被路径上的设备当作异常数据处理，字段本身被保留了下来。填入的值是固定的，实质性的协商全部通过`extensions`进行。
:::

## 实现

### 添加常量

在编写结构体之前，先在`common.go`中添加作为`cipher_suites`类型的常量。编号由[IANA的注册表](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml)管理。
本书只使用`TLS_AES_128_GCM_SHA256`，所以常量也只定义1个。`TLS_AES_128_GCM_SHA256`是[RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1)规定必须实现的密码套件，所需的AES-GCM和SHA-256都在Go的标准包中。

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4
type CipherSuite uint16

const TLS_AES_128_GCM_SHA256 CipherSuite = 0x1301
```

:::

### 映射到结构体

将RFC中定义的结构直接写成Go的结构体。`random`是32字节的定长数据，因此用数组表示。

`Extension`类型还没有定义，所以此时还无法通过编译。它将在下一页定义，这里请忽略与未定义的`Extension`相关的错误，继续往下进行。

::: code-group

```go [client_hello.go]
package tls13

const clientRandomLength = 32

type ClientHello struct {
	ProtocolVersion          TLSVersion
	Random                   [clientRandomLength]byte
	LegacySessionID          []byte
	CipherSuites             []CipherSuite
	LegacyCompressionMethods []byte
	Extensions               []Extension
}

func NewClientHello(random [clientRandomLength]byte, exts []Extension) *ClientHello {
	return &ClientHello{
		ProtocolVersion:          TLS_VERSION_1_2,
		Random:                   random,
		LegacySessionID:          nil,
		CipherSuites:             []CipherSuite{TLS_AES_128_GCM_SHA256},
		LegacyCompressionMethods: []byte{0x00},
		Extensions:               exts,
	}
}
```

:::

### 准备辅助函数

计算Length、把uint16转换为字节序列等处理会很多，因此先准备几个小的辅助函数。创建`bytes.go`。

::: code-group

```go [bytes.go]
package tls13

// 将uint16拆分为2个字节，追加到b的末尾
func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// 在body前面加上其长度(1字节)后返回
func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

// 在body前面加上其长度(2字节)后返回
func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}
```

:::

`withUint16Length`是一个“先组装内容，再在前面加上其长度”的函数。不必自己数长度，只要传入组装好的字节序列，`len`就是长度。嵌套结构可以用函数的嵌套来表达。

### 转换为字节序列

`Marshal`按照struct的字段顺序组装字节序列。可变长的字段先生成内容，再用`withUint8Length`或`withUint16Length`包装。RFC的struct中写成`<0..32>`这样的字段，直接对应代码中的一行。

::: code-group

```go [client_hello.go]
func (ch *ClientHello) Marshal() []byte {
	var cipherSuites []byte
	for _, cs := range ch.CipherSuites {
		cipherSuites = appendUint16(cipherSuites, uint16(cs))
	}

	var extensions []byte
	for _, ext := range ch.Extensions {
		extensions = append(extensions, ext.Marshal()...)
	}

	buf := appendUint16(nil, uint16(ch.ProtocolVersion))
	buf = append(buf, ch.Random[:]...)
	buf = append(buf, withUint8Length(ch.LegacySessionID)...)
	buf = append(buf, withUint16Length(cipherSuites)...)
	buf = append(buf, withUint8Length(ch.LegacyCompressionMethods)...)
	return append(buf, withUint16Length(extensions)...)
}
```

:::

## 本页编写的代码

::: code-group

```[tree]
.
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
└── client_hello.go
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

const maxPayloadLen = 1<<14 + 256
```

```go [bytes.go]
package tls13

func appendUint16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func withUint8Length(body []byte) []byte {
	return append([]byte{byte(len(body))}, body...)
}

func withUint16Length(body []byte) []byte {
	return append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
}
```

```go [client_hello.go]
package tls13

const clientRandomLength = 32

type ClientHello struct {
	ProtocolVersion          TLSVersion
	Random                   [clientRandomLength]byte
	LegacySessionID          []byte
	CipherSuites             []CipherSuite
	LegacyCompressionMethods []byte
	Extensions               []Extension
}

func NewClientHello(random [clientRandomLength]byte, exts []Extension) *ClientHello {
	return &ClientHello{
		ProtocolVersion:          TLS_VERSION_1_2,
		Random:                   random,
		LegacySessionID:          nil,
		CipherSuites:             []CipherSuite{TLS_AES_128_GCM_SHA256},
		LegacyCompressionMethods: []byte{0x00},
		Extensions:               exts,
	}
}

func (ch *ClientHello) Marshal() []byte {
	var cipherSuites []byte
	for _, cs := range ch.CipherSuites {
		cipherSuites = appendUint16(cipherSuites, uint16(cs))
	}

	var extensions []byte
	for _, ext := range ch.Extensions {
		extensions = append(extensions, ext.Marshal()...)
	}

	buf := appendUint16(nil, uint16(ch.ProtocolVersion))
	buf = append(buf, ch.Random[:]...)
	buf = append(buf, withUint8Length(ch.LegacySessionID)...)
	buf = append(buf, withUint16Length(cipherSuites)...)
	buf = append(buf, withUint8Length(ch.LegacyCompressionMethods)...)
	return append(buf, withUint16Length(extensions)...)
}
```

:::
