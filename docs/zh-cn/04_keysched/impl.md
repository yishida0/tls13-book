# 实现Key Schedule

本页将在`key_schedule.go`中实现HKDF-Expand-Label和Key Schedule。

## 实现HKDF-Expand-Label

RFC 9846对HKDF-Expand-Label的定义如下。

> ```c
> HKDF-Expand-Label(Secret, Label, Context, Length) =
>     HKDF-Expand(Secret, HkdfLabel, Length)
>
> Where HkdfLabel is specified as:
>
> struct {
>     uint16 length = Length;
>     opaque label<7..255> = "tls13 " + Label;
>     opaque context<0..255> = Context;
> } HkdfLabel;
> ```
>
> 来源：[RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label是把`HkdfLabel`转换为字节序列，作为info传给HKDF-Expand的函数。我们按`hkdfLabel`结构体、`hkdfExpandLabel`函数的顺序来实现。

### 实现HkdfLabel

把RFC的`HkdfLabel`原样做成Go的`hkdfLabel`结构体。TLS 1.3的标签前面都要加上`"tls13 "`，因此在构造函数`newHkdfLabel`中添加。`label`和`context`是最长255字节的可变长字段，因此在`marshal`方法中用`withUint8Length`在开头加上1字节的长度。

::: code-group

```go [key_schedule.go]
package tls13

type hkdfLabel struct {
	length  uint16
	label   string
	context []byte
}

func newHkdfLabel(label string, context []byte, length int) *hkdfLabel {
	return &hkdfLabel{
		length:  uint16(length),
		label:   "tls13 " + label,
		context: context,
	}
}

func (l *hkdfLabel) marshal() []byte {
	b := appendUint16(nil, l.length)
	b = append(b, withUint8Length([]byte(l.label))...)
	return append(b, withUint8Length(l.context)...)
}
```

:::

### 实现hkdfExpandLabel

`hkdfExpandLabel`用`marshal`方法把`newHkdfLabel`创建的`hkdfLabel`结构体转换为字节序列，再把该字节序列作为`info`传给`hkdf.Expand`。`hkdf.Expand`以`string`类型接收`info`，但Go的`string`可以存放任意字节序列，因此转换后内容不会改变。

::: code-group

```go [key_schedule.go]
func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := newHkdfLabel(label, context, length)
	out, err := hkdf.Expand(sha256.New, secret, string(hkdfLabel.marshal()), length)
	if err != nil {
		panic(err)
	}
	return out
}
```

:::

## 构建Key Schedule

把Key Schedule的图从上到下依次写成Go的函数。

### 计算Transcript Hash

`transcript`通过`write`追加收发的握手消息，通过`sum`返回当前时刻的哈希。`hash.Hash`的`Sum`不会改变状态，因此调用`sum`之后仍可以继续`write`。

Transcript Hash在握手过程中需要多次使用。派生握手密钥时用到ServerHello为止，验证服务器的Finished时用到CertificateVerify为止，像这样，要在不同时刻使用同一消息序列从开头到中途的哈希。把消息积攒起来每次统一计算哈希也能得到相同的值，但SHA-256即使把数据分成几次输入，也会返回与一次性输入时相同的哈希值。因此，只要按消息到达的顺序用`Write`依次输入哈希函数，就不必一直保留全部消息，也不需要从头重新计算。Go的`crypto/tls`也采用同样的方式。

::: code-group

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/sha256"
	"hash"
)

type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	return &transcript{h: sha256.New()}
}

func (t *transcript) write(msg []byte) {
	t.h.Write(msg)
}

func (t *transcript) sum() []byte {
	return t.h.Sum(nil)
}
```

:::

### 实现HKDF-Extract与Derive-Secret

`hkdfExtract`是把`hkdf.Extract`的参数重新排列成与RFC的`HKDF-Extract(salt, IKM)`相同顺序的函数。Go的`hkdf.Extract`先接收`IKM`，因此我们让它能按与RFC公式相同的顺序书写。`deriveSecret`即RFC的Derive-Secret，取出哈希长度的32字节。

::: code-group

```go [key_schedule.go]
func hkdfExtract(salt, ikm []byte) []byte {
	secret, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return secret
}

func deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return hkdfExpandLabel(secret, label, transcriptHash, sha256.Size)
}
```

:::

### 派生各级的秘密

`deriveEarlySecret`、`deriveHandshakeSecret`、`deriveMainSecret`分别对应[Key Schedule的图](/zh-cn/04_keysched/schedule#派生树的全貌)中Early Secret、Handshake Secret、Main Secret这几级。Handshake Secret和Main Secret以从上一级秘密用`"derived"`生成的值作为salt进行Extract。`"derived"`的`Messages`为空，因此`context`传入空字节序列的SHA-256。

::: code-group

```go [key_schedule.go]
func deriveEarlySecret() []byte {
	zeros := make([]byte, sha256.Size)
	return hkdfExtract(zeros, zeros)
}

func deriveHandshakeSecret(sharedSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(deriveEarlySecret(), "derived", emptyHash[:])
	return hkdfExtract(salt, sharedSecret)
}

func deriveMainSecret(handshakeSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(handshakeSecret, "derived", emptyHash[:])
	return hkdfExtract(salt, make([]byte, sha256.Size))
}
```

:::

本书不使用PSK，因此Early Secret是由32字节的零计算出的固定值。不过，生成Handshake Secret的salt需要用到它，所以不能省略。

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

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/sha256"
	"hash"
)

type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	return &transcript{h: sha256.New()}
}

func (t *transcript) write(msg []byte) {
	t.h.Write(msg)
}

func (t *transcript) sum() []byte {
	return t.h.Sum(nil)
}

func hkdfExtract(salt, ikm []byte) []byte {
	secret, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic(err)
	}
	return secret
}

func deriveSecret(secret []byte, label string, transcriptHash []byte) []byte {
	return hkdfExpandLabel(secret, label, transcriptHash, sha256.Size)
}

func deriveEarlySecret() []byte {
	zeros := make([]byte, sha256.Size)
	return hkdfExtract(zeros, zeros)
}

func deriveHandshakeSecret(sharedSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(deriveEarlySecret(), "derived", emptyHash[:])
	return hkdfExtract(salt, sharedSecret)
}

func deriveMainSecret(handshakeSecret []byte) []byte {
	emptyHash := sha256.Sum256(nil)
	salt := deriveSecret(handshakeSecret, "derived", emptyHash[:])
	return hkdfExtract(salt, make([]byte, sha256.Size))
}

type hkdfLabel struct {
	length  uint16
	label   string
	context []byte
}

func newHkdfLabel(label string, context []byte, length int) *hkdfLabel {
	return &hkdfLabel{
		length:  uint16(length),
		label:   "tls13 " + label,
		context: context,
	}
}

func (l *hkdfLabel) marshal() []byte {
	b := appendUint16(nil, l.length)
	b = append(b, withUint8Length([]byte(l.label))...)
	return append(b, withUint8Length(l.context)...)
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	hkdfLabel := newHkdfLabel(label, context, length)
	out, err := hkdf.Expand(sha256.New, secret, string(hkdfLabel.marshal()), length)
	if err != nil {
		panic(err)
	}
	return out
}
```

:::
