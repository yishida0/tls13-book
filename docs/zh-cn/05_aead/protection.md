# 记录的加密与解密

本页将组装TLS 1.3传给AEAD的值，并在`record_protection.go`中实现加密记录和解密记录的处理。

## TLS 1.3中放入AEAD的值

传给AEAD的值具体如何确定，取决于所使用的协议。TLS 1.3使用AES-128-GCM时，如表1所示。

| 输入 | 一般含义 | TLS 1.3中放入的值 |
|---|---|---|
| 密钥 | 发送方和接收方共享的秘密密钥 | 从traffic secret派生的16字节`[sender]_write_key` |
| nonce | 在同一个密钥下绝不重复使用的一次性值 | 从traffic secret派生的12字节`[sender]_write_iv`与序列号的XOR |
| 明文 | 要加密的数据 | TLSInnerPlaintext |
| AAD | 不加密，但作为篡改检测对象的数据 | TLSCiphertext的5字节头部 |

*TLS 1.3中放入AEAD的值*

`[sender]`根据发送记录的一方，填入`client`或`server`。

`newAESGCM`返回的`cipher.AEAD`具有进行认证加密的`Seal`和进行认证解密的`Open`。

```go
ciphertext := aead.Seal(dst, nonce, plaintext, additionalData)
plaintext, err := aead.Open(dst, nonce, ciphertext, additionalData)
```

`Seal`和`Open`的参数中没有密钥。这是因为传给`aes.NewCipher`的密钥已经保存在`cipher.AEAD`内部。

`dst`是结果的写入目标，传入`nil`时，`Seal`和`Open`会创建新的切片并返回。

本页将依次生成表1中的密钥和iv、nonce、AAD，最后调用`Seal`和`Open`。

## 密钥与iv

本书使用的traffic secret是32字节的值，不会直接用作AEAD的密钥。AES-128-GCM需要16字节的密钥和12字节的iv这两个用途不同的值。因此，从同一个traffic secret出发，用标签分别为`"key"`和`"iv"`的HKDF-Expand-Label派生出`[sender]_write_key`和`[sender]_write_iv`。

> ```c
> [sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
> [sender]_write_iv  = HKDF-Expand-Label(Secret, "iv", "", iv_length)
> ```
>
> 来源：[RFC 9846 §7.3 Traffic Key Calculation](https://datatracker.ietf.org/doc/html/rfc9846#section-7.3)

### 实现

实现`trafficKeys`函数，从traffic secret一次性取出密钥和iv。context为空，因此向`hkdfExpandLabel`传入`nil`。

::: code-group

```go [key_schedule.go]
func trafficKeys(secret []byte) (key, iv []byte) {
	key = hkdfExpandLabel(secret, "key", nil, 16)
	iv = hkdfExpandLabel(secret, "iv", nil, 12)
	return key, iv
}
```

:::

## nonce

nonce（number used once）是在加密中与密钥组合使用的值。即使用同一个密钥加密多份数据，只要改变nonce，就能生成不同的加密结果。

在AEAD中，不能重复使用同一组密钥和nonce。因此，TLS需要为每个记录准备不同的nonce。另一方面，为了让接收方能够解密记录，发送方和接收方必须各自生成相同的nonce。

为此，TLS 1.3使用每个记录的序列号来生成nonce。发送方和接收方各自在内部管理加密记录的序列号，每处理一个记录就加1。TLS从按TCP顺序到达的字节序列中取出记录，因此在正常通信中，发送方和接收方的序列号是一致的。
因此，即使不发送nonce本身，双方也能计算出相同的nonce。

在TLS 1.3中，将从traffic secret派生的固定iv与序列号组合，生成每个记录的nonce。具体的生成方法定义在[RFC 9846 §5.3](https://datatracker.ietf.org/doc/html/rfc9846#section-5.3)中。简单来说，分为以下2个步骤。

1. 在8字节序列号的左侧加上4字节的零，使其与iv同为12字节
2. 计算12字节的序列号与iv的XOR

$$
\mathit{nonce} = \mathit{iv} \oplus (\texttt{00000000} \parallel \mathit{seq})
$$

<p class="math-note"><span>iv：12字节的固定值</span><span>seq：8字节的序列号</span><span>00000000：填充在左侧的4字节零</span></p>

### 实现

要生成nonce，需要跨记录记住每处理一个记录就会变化的序列号。因此，把用于保护一个方向记录的值，集中放在名为`recordProtection`的结构体中。`recordProtection`持有的是内含密钥的`cipher.AEAD`、iv和序列号这3项。

密钥、iv和序列号在发送方向和接收方向上分别管理。本书为发送和接收各创建一个`recordProtection`，各自计数自己的序列号。

`newRecordProtection`从traffic secret取出密钥和iv，创建`recordProtection`。序列号从0开始，因此`seq`保持Go的零值即可。

::: code-group

```go [record_protection.go]
type recordProtection struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordProtection(trafficSecret []byte) *recordProtection {
	key, iv := trafficKeys(trafficSecret)
	return &recordProtection{aead: newAESGCM(key), iv: iv}
}
```

:::

准备根据iv和序列号生成nonce的`nextNonce`方法。`nextNonce`把序列号与复制了iv的12字节的末尾8字节进行XOR得到nonce，并把序列号加1。

::: code-group

```go [record_protection.go]
func (p *recordProtection) nextNonce() []byte {
	nonce := make([]byte, len(p.iv))
	copy(nonce, p.iv)
	tail := nonce[len(nonce)-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^p.seq)
	p.seq++
	return nonce
}
```

:::

## AAD

在TLS 1.3中，把TLSCiphertext的5字节头部作为AAD。

> ```c
> additional_data = TLSCiphertext.opaque_type ||
>                   TLSCiphertext.legacy_record_version ||
>                   TLSCiphertext.length
> ```
>
> 来源：[RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

![RFC 8448中服务器记录的头部。5字节头部成为AAD，length的02 a2是658字节密文与16字节认证标签的合计](./img/12.svg)

之所以把头部作为AAD，是因为头部虽然必须不加密地发送，但又是需要检测篡改的数据。

接收方需要在解密之前读取头部的`length`，以知道通过TCP到达的字节序列中到哪里为止是一个记录。因此，发送方不能加密头部。另一方面，明文的头部有可能被路径上的攻击者改写。只要把头部放入AAD，头部被改写时，接收方就会因认证标签验证失败而察觉篡改。

### 实现

`additionalData`函数根据记录的类型、版本和长度组装5字节的头部，并作为AAD返回。发送时类型为`0x17`，版本为`0x0303`。接收时，直接传入收到的头部的值。如果用固定值替换收到的值，即使头部被篡改，也不会反映到认证标签的验证中。

::: code-group

```go [record_protection.go]
func additionalData(contentType ContentType, version TLSVersion, length int) []byte {
	return []byte{
		byte(contentType),
		byte(version >> 8), byte(version & 0xff),
		byte(length >> 8), byte(length),
	}
}
```

:::

## 实现解密与加密

实现使用`Open`的`decrypt`和使用`Seal`的`encrypt`。`decrypt`接收包含头部和密文的`TLSPlaintext`，返回解密后的`tlsInnerPlaintext`。`encrypt`接收数据的类型和内容，返回密文和认证标签。

::: code-group

```go [record_protection.go]
func (p *recordProtection) decrypt(rec *TLSPlaintext) (*tlsInnerPlaintext, error) {
	innerBytes, err := p.aead.Open(nil, p.nextNonce(), rec.Payload, additionalData(rec.Type, rec.Version, int(rec.Length)))
	if err != nil {
		return nil, err
	}
	return parseTLSInnerPlaintext(innerBytes)
}

func (p *recordProtection) encrypt(contentType ContentType, plaintext []byte) (encryptedRecord []byte) {
	inner := &tlsInnerPlaintext{content: plaintext, contentType: contentType}
	innerBytes := inner.marshal()
	ciphertextLen := len(innerBytes) + p.aead.Overhead()
	return p.aead.Seal(nil, p.nextNonce(), innerBytes, additionalData(ContentTypeApplicationData, TLS_VERSION_1_2, ciphertextLen))
}
```

:::

AAD中的`length`是密文与认证标签合计的长度。`decrypt`使用接收记录的`Length`，`encrypt`则在TLSInnerPlaintext的长度上加上认证标签的长度（`Overhead()`，AES-GCM中为16字节）。`Open`在认证标签验证失败时，不返回明文，而是返回错误。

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
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [record_protection.go]
package tls13

import (
	"crypto/cipher"
	"encoding/binary"
)

type recordProtection struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordProtection(trafficSecret []byte) *recordProtection {
	key, iv := trafficKeys(trafficSecret)
	return &recordProtection{aead: newAESGCM(key), iv: iv}
}

func (p *recordProtection) nextNonce() []byte {
	nonce := make([]byte, len(p.iv))
	copy(nonce, p.iv)
	tail := nonce[len(nonce)-8:]
	binary.BigEndian.PutUint64(tail, binary.BigEndian.Uint64(tail)^p.seq)
	p.seq++
	return nonce
}

func additionalData(contentType ContentType, version TLSVersion, length int) []byte {
	return []byte{
		byte(contentType),
		byte(version >> 8), byte(version & 0xff),
		byte(length >> 8), byte(length),
	}
}

func (p *recordProtection) decrypt(rec *TLSPlaintext) (*tlsInnerPlaintext, error) {
	innerBytes, err := p.aead.Open(nil, p.nextNonce(), rec.Payload, additionalData(rec.Type, rec.Version, int(rec.Length)))
	if err != nil {
		return nil, err
	}
	return parseTLSInnerPlaintext(innerBytes)
}

func (p *recordProtection) encrypt(contentType ContentType, plaintext []byte) (encryptedRecord []byte) {
	inner := &tlsInnerPlaintext{content: plaintext, contentType: contentType}
	innerBytes := inner.marshal()
	ciphertextLen := len(innerBytes) + p.aead.Overhead()
	return p.aead.Seal(nil, p.nextNonce(), innerBytes, additionalData(ContentTypeApplicationData, TLS_VERSION_1_2, ciphertextLen))
}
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

func trafficKeys(secret []byte) (key, iv []byte) {
	key = hkdfExpandLabel(secret, "key", nil, 16)
	iv = hkdfExpandLabel(secret, "iv", nil, 12)
	return key, iv
}
```

:::
