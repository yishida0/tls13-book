# 认证加密

本页介绍检测密文篡改的机制，以及TLS 1.3用于保护记录的认证加密（AEAD）。

## 篡改问题

通过加密，可以防止数据内容被第三方读取。但是，仅靠加密无法保证数据在途中没有被改写。

例如在流密码中，密文是明文与密钥流的XOR。如果攻击者知道明文某个位置的值，就可以通过翻转密文中对应的比特，把解密后的明文改成想要的值。攻击者即使不知道密钥也能进行这种改写，而接收方即使查看解密后的明文，也无法察觉被改写了。

要检测篡改，除了加密之外，还需要确认收到的数据与发送时保持一致的机制。只要使用发送方和接收方共享的密钥，就能给数据附加第三方难以正确生成的校验值。

## 消息认证码（MAC）

使用共享的密钥给数据附加校验值的机制，就是MAC（Message Authentication Code：消息认证码）。图1展示了使用MAC检测篡改的流程。

![发送方和接收方用同一个密钥计算MAC值并进行比较的流程](./img/7.svg)

*使用MAC检测篡改*

发送方根据消息和密钥计算MAC值，附加在消息上发送。接收方根据收到的消息和同一个密钥重新计算MAC值，并与收到的MAC值进行比较。如果消息被改写，通常MAC值就不会一致，从而能够检测到篡改。由于攻击者不知道密钥，要为改写后的消息生成正确的MAC值在计算上是困难的。

MAC不是某个特定算法的名称，而是使用密钥对消息进行认证的机制的总称。表1列出了已标准化的代表性MAC及其使用场景。

| MAC | 定义文档 | 使用场景 |
|---|---|---|
| HMAC | [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104) | TLS 1.2和TLS 1.3、SSH、IPsec、JWT的`HS256`、AWS API请求的签名 |
| KMAC | [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | 面向使用SHA-3的系统进行了标准化，但应用实例还很少 |
| CMAC | [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)、[RFC 4493](https://datatracker.ietf.org/doc/html/rfc4493) | LTE和5G通信的完整性保护、Bluetooth Low Energy的配对、IPsec |
| GMAC | [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | IPsec和MACsec中不加密、只进行认证的配置 |
| Poly1305 | [RFC 8439 §2.5](https://datatracker.ietf.org/doc/html/rfc8439#section-2.5) | 作为ChaCha20-Poly1305的一部分，用于TLS 1.2和TLS 1.3、SSH、WireGuard |

*已标准化的代表性MAC*

### 使用单纯哈希值进行验证是危险的

在软件分发中，有时分发方会把文件的哈希值作为校验和公开，用户将其与下载文件的哈希值进行比较，以确认文件没有被篡改。要用这种方法检测篡改，前提是公开的校验和本身是可信的。例如，在攻击者能够改写分发文件、却无法改写通过另一条可信渠道获得的校验和的情况下，比较两者才有意义。

另一方面，在不受保护的通信路径上，仅仅把哈希值和消息一起发送，是无法检测篡改的。攻击者可以改写消息，再计算改写后消息的哈希值并重新附上，因此接收方无法察觉篡改。这是因为哈希函数没有密钥，任何人都能计算出相同的值。MAC通过在输入中加入只有发送方和接收方知道的密钥，使攻击者无法生成正确的MAC值。

## 认证加密（AEAD）

把加密和篡改检测作为一体来进行的机制，就是AEAD（Authenticated Encryption with Associated Data：认证加密）。

AEAD在加密之外还会生成认证标签，用来验证数据没有被篡改。认证标签承担着相当于MAC值的作用。图2展示了AEAD的加密与验证流程。

![发送方用密钥和nonce加密明文，根据密文和AAD计算认证标签后发送，接收方进行同样的计算并比较认证标签的流程](./img/8.svg)

*AEAD的加密与验证流程*

发送方使用密钥和nonce加密明文。接着，发送方根据密钥、nonce、密文和AAD（Additional Authenticated Data：附加认证数据）计算认证标签，附加在密文上发送。接收方使用密钥、nonce、收到的密文和AAD验证认证标签。计算认证标签时使用密文还是明文，因算法而异。AES-GCM和ChaCha20-Poly1305如图2所示，根据密文计算认证标签。

AEAD的输入和输出定义在[RFC 5116 §2](https://datatracker.ietf.org/doc/html/rfc5116#section-2)中。RFC 5116将AEAD的处理定义为认证加密和认证解密两种。认证加密的输入是表2中的4项。AAD不会被加密，只用于计算认证标签。

| 输入 | 含义 |
|---|---|
| 密钥 | 发送方和接收方共享的秘密密钥 |
| nonce | 在同一个密钥下绝不重复使用的值。不需要保密 |
| 明文 | 要加密的数据 |
| AAD | 不加密，但作为篡改检测对象的数据。不需要保密 |

*AEAD认证加密的输入*

与MAC一样，AEAD也不是某个特定算法的名称。AEAD是具有RFC 5116规定的输入输出、同时进行加密和篡改检测的算法的总称。AES-GCM、ChaCha20-Poly1305等算法都属于AEAD。

## TLS 1.3与AEAD

TLS 1.3要求必须使用AEAD进行加密和篡改检测（[RFC 9846 §5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)）。TLS 1.3中定义的密码套件是表3中的5种（[RFC 9846 §B.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4)）。

| 密码套件 | AEAD算法 | 加密方式 | 认证（MAC） |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` | AES-128-GCM | AES-128（CTR模式） | GHASH（GCM） |
| `TLS_AES_256_GCM_SHA384` | AES-256-GCM | AES-256（CTR模式） | GHASH（GCM） |
| `TLS_CHACHA20_POLY1305_SHA256` | ChaCha20-Poly1305 | ChaCha20 | Poly1305 |
| `TLS_AES_128_CCM_SHA256` | AES-128-CCM | AES-128（CTR模式） | CBC-MAC（CCM） |
| `TLS_AES_128_CCM_8_SHA256` | AES-128-CCM（认证标签8字节） | AES-128（CTR模式） | CBC-MAC（CCM） |

*TLS 1.3中定义的密码套件*

[RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1)要求支持TLS 1.3的应用必须实现`TLS_AES_128_GCM_SHA256`，并推荐实现`TLS_AES_256_GCM_SHA384`和`TLS_CHACHA20_POLY1305_SHA256`。本书将使`TLS_AES_128_GCM_SHA256`可以使用。

## 实现

在`aead.go`中编写`newAESGCM`，它接收密钥并返回AES-GCM的`cipher.AEAD`。在Go中使用AES-GCM，需要组合标准库的`crypto/aes`和`crypto/cipher`。

1. 用`crypto/aes`的`aes.NewCipher`，从密钥创建AES分组密码。
2. 用`crypto/cipher`的`cipher.NewGCM`，将AES分组密码包装为GCM模式。

`cipher.NewGCM`返回的`cipher.AEAD`是进行认证加密和认证解密的接口。`cipher.AEAD`方法的用法，将在[记录的加密与解密](/zh-cn/05_aead/protection)中介绍。

::: code-group

```go [aead.go]
package tls13

import (
	"crypto/aes"
	"crypto/cipher"
)

func newAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}
```

:::

本书在内部生成正确长度的密钥并传入，因此用`panic`处理`aes.NewCipher`和`cipher.NewGCM`的错误。在接收一般输入的实现中，还需要考虑把错误返回给调用方的设计。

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
└── server_hello.go
```

```go [aead.go]
package tls13

import (
	"crypto/aes"
	"crypto/cipher"
)

func newAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}
```

:::
