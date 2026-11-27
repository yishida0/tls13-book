# 密钥分发问题与密钥交换

## key_share扩展与supported_groups扩展的作用

上一页留下的`supported_groups`和`key_share`，都是用于密钥交换的扩展。

本页将讲解这种密钥交换。已经了解的读者可以直接跳到[实现](#实现)。

## 密钥分发问题

首先，TLS使用对称加密方式来加密通信。

![消息与基础技术的对应关系](./img/1.svg)

用对称加密方式加密时，双方需要持有相同的密钥。可是，怎样才能与对方共享这个密钥呢？这里有两个问题。

- TLS通信大多从双方“初次见面”的状态开始，很难事先共享密钥
- 通信路径并不安全，因此不能简单地直接发送密钥来共享

正因为发送密钥的路径不安全才想加密，可是要加密又必须先发送密钥。这个先有鸡还是先有蛋的问题，称为密钥分发问题。

![窃听者偷看以明文发送的密钥的情形](./img/5.svg)

## 密钥交换

解决密钥分发问题的机制就是密钥交换。密钥交换是这样一种机制：即使只有可能被窃听的通信路径，也能让双方持有只有彼此知道的秘密值。

::: info 共享秘密与对称密钥
本书将通过密钥交换共享的秘密值称为共享秘密，将用于加密通信的密钥称为对称密钥，以示区分。共享秘密是对称密钥的材料，相当于[RFC 9846 §7.4](https://datatracker.ietf.org/doc/html/rfc9846#section-7.4)中的shared secret。
:::

本节说明两种密钥交换的方法。第一种是将共享秘密加密后发送的方法。在TLS 1.2之前，一直使用属于这种方法的RSA密钥交换。第二种是不发送共享秘密、由双方通过计算派生出共享秘密的方法，TLS 1.3使用的就是这种方法。

### 将共享秘密加密后发送的方法

用公钥加密发送共享秘密的方法，其代表是在TLS 1.2之前被广泛使用的RSA密钥交换。如图1所示，服务器首先将自己的公钥发送给客户端。客户端生成作为共享秘密的值，用服务器的公钥加密后发回。服务器用只有自己持有的私钥解密出共享秘密。用公钥加密的共享秘密只能用对应的私钥解密，因此路径上的窃听者无法得知共享秘密。

![RSA密钥交换的流程](./img/4.svg)

*RSA密钥交换的流程*

TLS 1.3废除了RSA密钥交换。

> Static RSA and Diffie-Hellman cipher suites have been removed; all public-key based key exchange mechanisms now provide forward secrecy.
> <br><br>
> 译）静态RSA和静态迪菲-赫尔曼的密码套件已被删除。所有基于公钥的密钥交换方式现在都提供前向保密。
>
> 来源：[RFC 9846 §1.3 Major Differences from TLS 1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-1.3)

前向保密是指，即使长期使用的私钥将来泄露，攻击者也无法解密过去通信的性质。RSA密钥交换不具备前向保密。在RSA密钥交换中，共享秘密以能用服务器长期私钥解密的形式在路径上传输，因此记录了通信的攻击者如果日后拿到服务器的私钥，就能解密过去的所有通信。

前向保密的内容整理在[专栏：前向保密](/zh-cn/09_column/forward-secrecy)中。

### 通过计算派生共享秘密的方法

TLS 1.3的密钥交换以迪菲-赫尔曼密钥交换为基础。这里先说明作为原型的迪菲-赫尔曼密钥交换，TLS 1.3实际使用的方式将在[下一节](#椭圆曲线dh与ecdhe)说明。

DH（Diffie-Hellman：迪菲-赫尔曼）密钥交换是这样一种方式：双方只互相发送可以公开的值，各自在本地计算，派生出相同的共享秘密。不发送共享秘密本身、却能与对方持有相同共享秘密的思想，是1976年由惠特菲尔德·迪菲和马丁·赫尔曼在论文“New Directions in Cryptography”[^dh1976]中提出的。

如图2所示，客户端和服务器分别生成私钥和公钥。客户端将计算所用的公开值和自己的公钥发送给服务器，服务器将自己的公钥发送给客户端。双方根据收到的对方公钥和自己的私钥，计算出相同的共享秘密。

![迪菲-赫尔曼密钥交换的概念](./img/2.svg)

*迪菲-赫尔曼密钥交换的示意图*

用数学式追踪步骤，如图3所示。客户端计算的B<sup>a</sup> mod p和服务器计算的A<sup>b</sup> mod p都等于g<sup>ab</sup> mod p，因此双方能得到相同的共享秘密K。

![DH密钥交换的步骤](./img/3.svg)

*迪菲-赫尔曼密钥交换的计算步骤*

在DH密钥交换中，共享秘密本身不会在路径上传输，因此即使窃听者看到了全部通信，也无法得知共享秘密。另外，由于是双方各自拿出值来派生共享秘密，因此不会像RSA密钥交换那样由一方决定值后交给对方。

::: warning 仅靠DH密钥交换无法确认通信对方
仅靠DH密钥交换，无法确认收到的公钥是否真的属于通信对方。TLS会另外通过证书和签名来确认通信对方是否为真。
:::

## 椭圆曲线DH与ECDHE

在椭圆曲线这一数学结构上实现与DH相同思路的，就是椭圆曲线DH（ECDH）。它能用较短的密钥实现较高的强度，因此现代的TLS使用的是这种方式。

在ECDH中，每次连接都重新生成密钥对、用完即弃的方式就是ECDHE。末尾的E是ephemeral（临时）的意思。每次连接都丢弃密钥对，解密所需的私钥在连接结束后就不会留存，因此可以获得[前向保密](/zh-cn/09_column/forward-secrecy)。能够获得前向保密，正是TLS 1.3作为基于公钥的密钥交换只保留使用临时密钥的(EC)DHE的原因。

在TLS 1.3中，基于ECDHE的密钥交换是标准做法。可用的密钥交换方式称为Named Group，在[RFC 9846 §4.3.7](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)的`NamedGroup`中定义。它们分为使用椭圆曲线的ECDHE和有限域上的DH两类。

也有一些是在RFC发布后添加的，最新的列表在[IANA的注册表](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)中。将ECDHE与抗量子KEM组合起来的X25519MLKEM768这类混合方式就列在那里。

| Named Group | 种类 | 备注 |
|---|---|---|
| X25519 | 椭圆曲线 | 目前最常用 |
| secp256r1（P-256） | 椭圆曲线 | NIST标准曲线 |
| X448 | 椭圆曲线 | 强度高于X25519，但使用案例较少 |
| ffdhe2048～8192 | 有限域DH | 不属于ECDHE的DH方式 |
| X25519MLKEM768等 | 混合 | ECDHE + 抗量子KEM |

*TLS 1.3中可用的主要Named Group*

本书从表1中选择X25519。X25519是许多TLS实现都支持的椭圆曲线，在[RFC 8447](https://datatracker.ietf.org/doc/html/rfc8447)为注册表添加的Recommended列中也标有`Y`。表1中的X25519MLKEM768也是将X25519与ML-KEM组合起来的方式。

## 实现

为了把密钥交换所需的信息放入ClientHello，本页实现`supported_groups`和`key_share`这2个扩展。客户端用第1个扩展申报自己支持的方式，在第2个扩展中放入所选方式的公钥。

要计算共享秘密，需要在发送ClientHello之后，从返回的ServerHello中取出服务器的公钥，因此派生将在下一页及之后进行。

### supported_groups扩展

`supported_groups`是向服务器申报自己支持的密钥交换方式的扩展。表1中本书支持的只有X25519，因此只放入这1个。

首先在`common.go`中添加`NamedGroup`的常量。

::: code-group

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7
type NamedGroup uint16

const X25519 NamedGroup = 0x001d
```

:::

RFC对扩展内容的定义如下。

> ```rust
> struct {
>     NamedGroup named_group_list<2..2^16-1>;
> } NamedGroupList;
> ```
>
> 来源：[RFC 9846 §4.3.7 Supported Groups](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7)

只需排列`NamedGroup`，再用2字节的长度包装即可。

::: code-group

```go [extensions.go]
func SupportedGroupsExtension() Extension {
	groups := appendUint16(nil, uint16(X25519))
	return Extension{Type: extSupportedGroups, Payload: withUint16Length(groups)}
}
```

:::

这里列出的终究只是“可用方式”的列表。实际发送其中哪种方式的公钥，由接下来的`key_share`指定。

### key_share扩展

> ```rust
> struct {
>     NamedGroup group;
>     opaque key_exchange<1..2^16-1>;
> } KeyShareEntry;
> ```
>
> ```rust
> struct {
>     KeyShareEntry client_shares<0..2^16-1>;
> } KeyShareClientHello;
> ```
>
> 来源：[RFC 9846 §4.3.8 Key Share](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.8)

放入`key_exchange`的是32字节的X25519公钥。密钥对的生成在组装ClientHello的`main`一侧进行，因此这个函数通过参数`publicKey`接收公钥。`KeyShareEntry`是“组2字节 + 公钥”，`KeyShareClientHello`是这些条目的排列。长度前缀之所以有两层，原因就在这里：内侧的`withUint16Length(publicKey)`是公钥的长度，外侧是`client_shares`的长度。

::: code-group

```go [extensions.go]
func KeyShareExtension(publicKey []byte) Extension {
	entry := appendUint16(nil, uint16(X25519))
	entry = append(entry, withUint16Length(publicKey)...)
	return Extension{Type: extKeyShare, Payload: withUint16Length(entry)}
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

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.7
type NamedGroup uint16

const X25519 NamedGroup = 0x001d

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

func SupportedGroupsExtension() Extension {
	groups := appendUint16(nil, uint16(X25519))
	return Extension{Type: extSupportedGroups, Payload: withUint16Length(groups)}
}

func KeyShareExtension(publicKey []byte) Extension {
	entry := appendUint16(nil, uint16(X25519))
	entry = append(entry, withUint16Length(publicKey)...)
	return Extension{Type: extKeyShare, Payload: withUint16Length(entry)}
}
```

:::

[^dh1976]: W. Diffie and M. E. Hellman, "New Directions in Cryptography", IEEE Transactions on Information Theory, vol. 22, no. 6, 1976. [PDF](https://ee.stanford.edu/~hellman/publications/24.pdf)
