# 实现Extension（扩展）

## 什么是扩展

扩展是为握手消息后续追加功能的机制。它可以在保持RFC定义的消息字段不变的前提下添加新功能。也就是说，无需修订RFC就能扩充TLS的功能。在TLS 1.3中，版本协商和密钥交换材料的传递都通过扩展进行，因此扩展与其说是附加功能，不如说已经成为协商的主体。

扩展的种类也并非由RFC 8446固定下来。RFC 8446（2018年8月）发布之后，如表1所示，扩展仍在不断增加。

| 扩展 | 编号 | 添加该扩展的RFC | 作用 |
|---|---|---|---|
| `compress_certificate` | 27 | [RFC 8879](https://datatracker.ietf.org/doc/html/rfc8879)（2020年12月） | 压缩证书链后发送，减少握手的字节数 |
| `quic_transport_parameters` | 57 | [RFC 9001](https://datatracker.ietf.org/doc/html/rfc9001)（2021年5月） | 将QUIC的传输参数放入TLS握手中，防止其被篡改 |
| `delegated_credential` | 34 | [RFC 9345](https://datatracker.ietf.org/doc/html/rfc9345)（2023年7月） | 无需交出证书的私钥，就能将短期凭据委托给下属的服务器 |
| `encrypted_client_hello` | `0xfe0d`（十进制为65037） | [RFC 9849](https://datatracker.ietf.org/doc/html/rfc9849)（2026年3月） | 将整个ClientHello加密，使`server_name`在路径上不可见 |

*RFC 8446之后添加的扩展示例*

## 扩展的数据结构

RFC对扩展的容器定义如下。

> A number of TLS messages contain tag-length-value encoded extensions structures.
>
> ```c
> struct {
>     ExtensionType extension_type;
>     opaque extension_data<0..2^16-1>;
> } Extension;
> ```
>
> 来源：[RFC 9846 §4.3 Extensions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)

这是一个只包含种类和内容的结构。`extension_data<0..2^16-1>`表示前置2字节Length的可变长数据，因此转换为字节序列后就是“种类2字节 + Length2字节 + 内容”。`Marshal`就按这个形式组装。

`extension_data`内容的结构由各个扩展分别规定。本书使用的5个扩展中，`server_name`由[RFC 6066 §3](https://datatracker.ietf.org/doc/html/rfc6066#section-3)定义，其余4个由[RFC 9846 §4.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3)的各小节定义。图1以本页实现的`server_name`扩展为例，排列了放入ClientHello的20个字节。开头的4个字节对所有扩展都是相同的形式，`extension_data`中放入的是`server_name`扩展的结构。`extension_data`中也有长度字段，用长度包装的形式形成了嵌套。

![server_name扩展的20个字节与3层长度的嵌套](./img/6.svg)

*server_name扩展的字节序列*

## 实现

### 添加常量

在`common.go`中添加扩展的种类，以及`signature_algorithms`中使用的签名方式的编号。

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3
type extensionType uint16

const (
	extServerName          extensionType = 0
	extSupportedGroups     extensionType = 10
	extSignatureAlgorithms extensionType = 13
	extSupportedVersions   extensionType = 43
	extKeyShare            extensionType = 51
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3
type SignatureScheme uint16

const (
	RSA_PKCS1_SHA256       SignatureScheme = 0x0401
	ECDSA_SECP256R1_SHA256 SignatureScheme = 0x0403
	ECDSA_SECP384R1_SHA384 SignatureScheme = 0x0503
	RSA_PSS_RSAE_SHA256    SignatureScheme = 0x0804
	RSA_PSS_RSAE_SHA384    SignatureScheme = 0x0805
	RSA_PSS_RSAE_SHA512    SignatureScheme = 0x0806
)
```

:::

### 实现结构体

::: code-group

```go [extensions.go]
package tls13

type Extension struct {
	Type    extensionType
	Payload []byte
}

func (e Extension) Marshal() []byte {
	buf := appendUint16(nil, uint16(e.Type))
	return append(buf, withUint16Length(e.Payload)...)
}
```

:::

这样上一页的编译错误就解决了。

剩下的是生成`extension_data`内容的函数。我们逐一确认各扩展的作用和定义，然后编写代码。

### supported_versions

`supported_versions`是向服务器传达客户端所支持的TLS版本的扩展。按优先级从高到低排列所支持的版本。

在TLS 1.2之前，客户端通过相当于`legacy_version`的字段传达自己支持的最高版本。但是，有些服务器一旦收到不认识的新版本就会断开连接，这阻碍了向新版本的迁移。因此，TLS 1.3将`legacy_version`固定为表示TLS 1.2的`0x0303`，并把版本协商移到了`supported_versions`扩展中。不支持TLS 1.3的服务器会忽略未知的扩展，因此可以用TLS 1.2及更早的版本继续通信。没有`supported_versions`扩展的ClientHello无法协商TLS 1.3。

> ```c
> struct {
>     select (Handshake.msg_type) {
>         case client_hello:
>              ProtocolVersion versions<2..254>;
>
>         case server_hello: /* and HelloRetryRequest */
>              ProtocolVersion selected_version;
>     };
> } SupportedVersions;
> ```
>
> 来源：[RFC 9846 §4.3.1 Supported Versions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.1)

放入ClientHello时是`versions<2..254>`。上限是254，所以长度可以放进1个字节，只有这里使用`withUint8Length`。ServerHello中会返回1个不带长度的`selected_version`，它的读取将在ServerHello的页面中处理。

::: code-group

```go [extensions.go]
func SupportedVersionsExtension() Extension {
	versions := appendUint16(nil, uint16(TLS_VERSION_1_3))
	return Extension{Type: extSupportedVersions, Payload: withUint8Length(versions)}
}
```

:::

### server_name

`server_name`是向服务器传达连接目标主机名的扩展，也称为SNI（Server Name Indication）。

当一个IP地址上提供多个网站时，服务器需要判断连接是发往哪个网站的。

HTTP中有传达连接目标主机名的`Host`头部，但HTTP请求是在TLS连接建立之后才发送的。因此，在TLS握手期间无法利用`Host`头部。

于是，客户端使用`server_name`扩展，在TLS握手阶段就把连接目标的主机名告诉服务器。

> ```c
> struct {
>     NameType name_type;
>     select (name_type) {
>         case host_name: HostName;
>     } name;
> } ServerName;
>
> enum {
>     host_name(0), (255)
> } NameType;
>
> opaque HostName<1..2^16-1>;
>
> struct {
>     ServerName server_name_list<1..2^16-1>
> } ServerNameList;
> ```
>
> 来源：[RFC 6066 §3 Server Name Indication](https://datatracker.ietf.org/doc/html/rfc6066#section-3)

`ServerName`是“名称种类1字节 + 主机名”。种类只定义了`host_name(0)`，所以直接写0。将组装好的`ServerName`作为`ServerNameList`，用2字节的Length包装。

::: code-group

```go [extensions.go]
func ServerNameExtension(name string) Extension {
	entry := append([]byte{0}, withUint16Length([]byte(name))...)
	return Extension{Type: extServerName, Payload: withUint16Length(entry)}
}
```

:::

### signature_algorithms

`signature_algorithms`是向服务器传达客户端能够验证的数字签名方式的扩展。

签名和证书的验证将在第6章说明。这里可以把它理解为：客户端把自己验证数字签名时可用的签名方式列成一览发送出去。

其结构与`supported_groups`相同，排列多个所支持的签名方式。服务器根据这些信息选择握手中使用的签名方式。

> ```c
> struct {
>     SignatureScheme supported_signature_algorithms<2..2^16-2>;
> } SignatureSchemeList;
> ```
>
> 来源：[RFC 9846 §4.3.3 Signature Algorithms](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3)

::: code-group

```go [extensions.go]
func SignatureAlgorithmsExtension() Extension {
	var algorithms []byte
	for _, a := range []SignatureScheme{
		ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384,
		RSA_PSS_RSAE_SHA256, RSA_PSS_RSAE_SHA384, RSA_PSS_RSAE_SHA512,
		RSA_PKCS1_SHA256,
	} {
		algorithms = appendUint16(algorithms, uint16(a))
	}
	return Extension{Type: extSignatureAlgorithms, Payload: withUint16Length(algorithms)}
}
```

:::

剩下的2个，`supported_groups`和`key_share`，分别是密钥交换的申报和公钥本身。它们与选择哪条曲线、公钥是什么这些话题密不可分，因此将在下一页一并实现。

## 本页编写的代码

::: code-group

```[tree]
.
├── go.mod
├── common.go
├── record.go
├── handshake.go
├── bytes.go
├── client_hello.go
└── extensions.go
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

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3
type extensionType uint16

const (
	extServerName          extensionType = 0
	extSupportedGroups     extensionType = 10
	extSignatureAlgorithms extensionType = 13
	extSupportedVersions   extensionType = 43
	extKeyShare            extensionType = 51
)

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.3
type SignatureScheme uint16

const (
	RSA_PKCS1_SHA256       SignatureScheme = 0x0401
	ECDSA_SECP256R1_SHA256 SignatureScheme = 0x0403
	ECDSA_SECP384R1_SHA384 SignatureScheme = 0x0503
	RSA_PSS_RSAE_SHA256    SignatureScheme = 0x0804
	RSA_PSS_RSAE_SHA384    SignatureScheme = 0x0805
	RSA_PSS_RSAE_SHA512    SignatureScheme = 0x0806
)

const maxPayloadLen = 1<<14 + 256
```

```go [extensions.go]
package tls13

type Extension struct {
	Type    extensionType
	Payload []byte
}

func (e Extension) Marshal() []byte {
	buf := appendUint16(nil, uint16(e.Type))
	return append(buf, withUint16Length(e.Payload)...)
}


func SupportedVersionsExtension() Extension {
	versions := appendUint16(nil, uint16(TLS_VERSION_1_3))
	return Extension{Type: extSupportedVersions, Payload: withUint8Length(versions)}
}

func ServerNameExtension(name string) Extension {
	entry := append([]byte{0}, withUint16Length([]byte(name))...)
	return Extension{Type: extServerName, Payload: withUint16Length(entry)}
}

func SignatureAlgorithmsExtension() Extension {
	var algorithms []byte
	for _, a := range []SignatureScheme{
		ECDSA_SECP256R1_SHA256, ECDSA_SECP384R1_SHA384,
		RSA_PSS_RSAE_SHA256, RSA_PSS_RSAE_SHA384, RSA_PSS_RSAE_SHA512,
		RSA_PKCS1_SHA256,
	} {
		algorithms = appendUint16(algorithms, uint16(a))
	}
	return Extension{Type: extSignatureAlgorithms, Payload: withUint16Length(algorithms)}
}
```

:::
