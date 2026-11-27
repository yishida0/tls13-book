# 實作Key Schedule

本頁將在`key_schedule.go`中實作HKDF-Expand-Label與Key Schedule。

## 實作HKDF-Expand-Label

RFC 9846對HKDF-Expand-Label的定義如下。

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
> 來源：[RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label是將`HkdfLabel`轉成位元組序列，作為info傳給HKDF-Expand的函式。我們依序實作`hkdfLabel`結構體與`hkdfExpandLabel`函式。

### 實作HkdfLabel

將RFC的`HkdfLabel`直接寫成Go的`hkdfLabel`結構體。TLS 1.3的標籤前面都會加上`"tls13 "`，因此在建構函式`newHkdfLabel`中加上。`label`與`context`是最多255位元組的可變長度欄位，因此`marshal`方法會以`withUint8Length`在開頭加上1位元組的長度。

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

### 實作hkdfExpandLabel

`hkdfExpandLabel`會以`marshal`方法將`newHkdfLabel`建立的`hkdfLabel`結構體轉成位元組序列，再將該位元組序列作為`info`傳給`hkdf.Expand`。`hkdf.Expand`以`string`型別接收`info`，但Go的`string`可以存放任意位元組序列，因此轉換後內容不會改變。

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

## 組合Key Schedule

將Key Schedule的圖由上而下依序寫成Go的函式。

### 計算Transcript Hash

`transcript`以`write`追加收發的交握訊息，並以`sum`回傳當下的雜湊。`hash.Hash`的`Sum`不會改變狀態，因此呼叫`sum`之後仍可繼續`write`。

Transcript Hash在交握過程中會多次用到。像是衍生交握金鑰時用到ServerHello為止、驗證伺服器的Finished時用到CertificateVerify為止，會在不同時間點使用同一串訊息從開頭到中途的雜湊。將訊息累積起來每次一併計算雜湊也會得到相同的值，但SHA-256即使將資料分成幾次輸入，也會回傳與一次輸入時相同的雜湊值。因此，只要依訊息到達的順序以`Write`輸入雜湊函式，就不必一直保存整串訊息，也不需要從開頭重新計算。Go的`crypto/tls`也採用相同的方式。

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

### 實作HKDF-Extract與Derive-Secret

`hkdfExtract`是將`hkdf.Extract`的參數重新排列成與RFC的`HKDF-Extract(salt, IKM)`相同順序的函式。Go的`hkdf.Extract`會先接收`IKM`，因此我們讓它能以與RFC算式相同的順序撰寫。`deriveSecret`即RFC的Derive-Secret，會取出雜湊長度的32位元組。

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

### 衍生各段的秘密

`deriveEarlySecret`、`deriveHandshakeSecret`、`deriveMainSecret`分別對應[Key Schedule的圖](/zh-tw/04_keysched/schedule#衍生樹的全貌)中Early Secret、Handshake Secret、Main Secret的各段。Handshake Secret與Main Secret會以從上一段秘密透過`"derived"`產生的值作為salt進行Extract。`"derived"`的`Messages`為空，因此`context`傳入空位元組序列的SHA-256。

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

本書不使用PSK，因此Early Secret是從32位元組的零計算出的固定值。不過，產生Handshake Secret的salt時需要它，因此不能省略。

## 本頁撰寫的程式碼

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
