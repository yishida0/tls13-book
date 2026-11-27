# 記錄的加密與解密

本頁將組裝TLS 1.3傳給AEAD的值，並在`record_protection.go`中實作加密記錄與解密記錄的處理。

## TLS 1.3放入AEAD的值

傳給AEAD的值具體如何決定，依使用的協定而異。TLS 1.3使用AES-128-GCM時，如表1所示。

| 輸入 | 一般意義 | TLS 1.3放入的值 |
|---|---|---|
| 金鑰 | 傳送者與接收者共享的秘密金鑰 | 從traffic secret衍生的16位元組`[sender]_write_key` |
| nonce | 在同一把金鑰下絕不再次使用的一次性值 | 從traffic secret衍生的12位元組`[sender]_write_iv`與序號的XOR |
| 明文 | 要加密的資料 | TLSInnerPlaintext |
| AAD | 不加密，但列為竄改偵測對象的資料 | TLSCiphertext的5位元組標頭 |

*TLS 1.3放入AEAD的值*

`[sender]`會依傳送記錄的一方，填入`client`或`server`。

`newAESGCM`回傳的`cipher.AEAD`，有進行認證加密的`Seal`，以及進行認證解密的`Open`。

```go
ciphertext := aead.Seal(dst, nonce, plaintext, additionalData)
plaintext, err := aead.Open(dst, nonce, ciphertext, additionalData)
```

金鑰不在`Seal`與`Open`的引數中。這是因為`cipher.AEAD`內部持有傳給`aes.NewCipher`的金鑰。

`dst`是結果的寫入目的地，傳入`nil`時，`Seal`與`Open`會建立新的切片並回傳。

本頁將依序建立表1的金鑰與iv、nonce、AAD，最後呼叫`Seal`與`Open`。

## 金鑰與iv

本書使用的traffic secret是32位元組的值，不會直接作為AEAD的金鑰。AES-128-GCM需要16位元組的金鑰與12位元組的iv這2個用途不同的值。因此，從同一個traffic secret，以將標籤換成`"key"`與`"iv"`的HKDF-Expand-Label，衍生出`[sender]_write_key`與`[sender]_write_iv`。

> ```c
> [sender]_write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
> [sender]_write_iv  = HKDF-Expand-Label(Secret, "iv", "", iv_length)
> ```
>
> 來源：[RFC 9846 §7.3 Traffic Key Calculation](https://datatracker.ietf.org/doc/html/rfc9846#section-7.3)

### 實作

實作`trafficKeys`函式，從traffic secret一次取出金鑰與iv。由於context為空，傳給`hkdfExpandLabel`的是`nil`。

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

nonce（number used once）是在加密中與金鑰搭配使用的值。即使以同一把金鑰加密多筆資料，只要改變nonce，就能產生不同的加密結果。

在AEAD中，不可重複使用相同的金鑰與nonce組合。因此，TLS必須為每筆記錄準備不同的nonce。另一方面，接收者要解密記錄，傳送者與接收者必須能各自產生相同的nonce。

因此，TLS 1.3使用每筆記錄的序號來產生nonce。傳送者與接收者各自在內部管理加密記錄的序號，每處理一筆記錄就加1。TLS是從依TCP順序抵達的位元組序列中取出記錄，因此在正常的通訊中，傳送者與接收者的序號會一致。
因此，即使不傳送nonce本身，雙方也能計算出相同的nonce。

TLS 1.3將從traffic secret衍生的固定iv與序號組合，產生每筆記錄的nonce。具體的產生方法定義於[RFC 9846 §5.3](https://datatracker.ietf.org/doc/html/rfc9846#section-5.3)。簡單來說，就是以下2個步驟。

1. 在8位元組的序號左側補上4位元組的零，使其與iv同為12位元組
2. 計算補成12位元組的序號與iv的XOR

$$
\mathit{nonce} = \mathit{iv} \oplus (\texttt{00000000} \parallel \mathit{seq})
$$

<p class="math-note"><span>iv：12位元組的固定值</span><span>seq：8位元組的序號</span><span>00000000：補在左側的4位元組零</span></p>

### 實作

要產生nonce，必須跨記錄記住每處理一筆記錄就會改變的序號。因此，將保護單一方向記錄所用的值，整合放在名為`recordProtection`的結構體中。`recordProtection`持有的是內含金鑰的`cipher.AEAD`、iv、序號這3項。

金鑰、iv、序號在傳送方向與接收方向分別管理。本書會為傳送與接收各建立一個`recordProtection`，各自計算自己的序號。

`newRecordProtection`從traffic secret取出金鑰與iv，建立`recordProtection`。由於序號從0開始，`seq`維持Go的零值。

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

準備從iv與序號產生nonce的`nextNonce`方法。`nextNonce`會將序號XOR到複製iv而得的12位元組的末尾8位元組以產生nonce，並將序號推進1。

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

TLS 1.3以TLSCiphertext的5位元組標頭作為AAD。

> ```c
> additional_data = TLSCiphertext.opaque_type ||
>                   TLSCiphertext.legacy_record_version ||
>                   TLSCiphertext.length
> ```
>
> 來源：[RFC 9846 §5.2 Record Payload Protection](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)

![RFC 8448中伺服器記錄的標頭。5位元組的標頭成為AAD，length的02 a2是658位元組密文與16位元組認證標籤的合計](./img/12.svg)

將標頭作為AAD，是因為標頭雖然必須不加密地傳送，卻是希望能偵測竄改的資料。

接收者在解密之前，必須讀取標頭的`length`，得知透過TCP抵達的位元組序列中到哪裡為止是一筆記錄。因此，傳送者無法加密標頭。另一方面，明文的標頭可能遭到路徑上的攻擊者改寫。只要將標頭放入AAD，當標頭遭到改寫時，接收者就會因認證標籤驗證失敗而察覺竄改。

### 實作

`additionalData`函式從記錄的種別、版本、長度組裝5位元組的標頭，作為AAD回傳。傳送時的種別為`0x17`，版本為`0x0303`。接收時，直接傳入收到的標頭值。若將收到的值替換為固定值，即使標頭遭到竄改，也不會反映在認證標籤的驗證上。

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

## 實作解密與加密

實作使用`Open`的`decrypt`，以及使用`Seal`的`encrypt`。`decrypt`接收含有標頭與密文的`TLSPlaintext`，回傳解密後的`tlsInnerPlaintext`。`encrypt`接收資料的種別與內容，回傳密文與認證標籤。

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

AAD的`length`是密文與認證標籤合計的長度。`decrypt`使用接收記錄的`Length`，`encrypt`則在TLSInnerPlaintext的長度上加上認證標籤的長度（`Overhead()`，AES-GCM為16位元組）。`Open`在認證標籤驗證失敗時，不會回傳明文，而是回傳錯誤。

## 本頁撰寫的程式碼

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
