# 認證加密

本頁將探討偵測密文竄改的機制，以及TLS 1.3用於保護記錄的認證加密（AEAD）。

## 竄改的問題

透過加密，可以讓第三者無法讀取資料的內容。然而，僅靠加密，無法保證資料在途中沒有被改寫。

例如在串流加密中，密文是明文與金鑰串流的XOR。攻擊者只要知道明文某個位置的值，就能藉由反轉密文中對應的位元，把解密後的明文改成想要的值。攻擊者即使不知道金鑰也能進行這種改寫，而接收者即使看了解密後的明文，也無法察覺遭到改寫。

要偵測竄改，除了加密之外，還需要確認收到的資料與傳送時相同的機制。只要使用傳送者與接收者共享的秘密金鑰，就能為資料附上第三者難以正確產生的檢查用值。

## 訊息鑑別碼（MAC）

使用共享的金鑰為資料附上檢查用值的機制，就是MAC（Message Authentication Code：訊息鑑別碼）。圖1是使用MAC偵測竄改的流程。

![傳送者與接收者以相同金鑰計算MAC值並進行比較的流程](./img/7.svg)

*以MAC偵測竄改*

傳送者從訊息與金鑰計算MAC值，附加在訊息上傳送。接收者以收到的訊息與相同的金鑰重新計算MAC值，並與收到的MAC值比較。如果訊息遭到改寫，通常MAC值會不一致，因此能偵測到竄改。由於攻擊者不知道金鑰，要為改寫後的訊息產生正確的MAC值，在計算上是困難的。

MAC並不是特定演算法的名稱，而是使用金鑰來鑑別訊息之機制的總稱。表1是已標準化的代表性MAC及其使用場景。

| MAC | 定義的文件 | 使用場景 |
|---|---|---|
| HMAC | [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104) | TLS 1.2與TLS 1.3、SSH、IPsec、JWT的`HS256`、AWS的API請求簽章 |
| KMAC | [NIST SP 800-185](https://csrc.nist.gov/pubs/sp/800/185/final) | 為使用SHA-3的系統而標準化，但使用案例仍少 |
| CMAC | [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)、[RFC 4493](https://datatracker.ietf.org/doc/html/rfc4493) | LTE與5G通訊的完整性保護、Bluetooth Low Energy的配對、IPsec |
| GMAC | [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) | IPsec或MACsec中不加密、只進行鑑別的設定 |
| Poly1305 | [RFC 8439 §2.5](https://datatracker.ietf.org/doc/html/rfc8439#section-2.5) | 作為ChaCha20-Poly1305的一部分，用於TLS 1.2與TLS 1.3、SSH、WireGuard |

*已標準化的代表性MAC*

### 使用單純雜湊值的驗證是危險的

在軟體發布中，有時發布者會將檔案的雜湊值作為檢查碼公開，讓使用者與下載檔案的雜湊值比較，確認檔案是否遭到竄改。以這種方法偵測竄改，前提是公開的檢查碼本身是可信的。例如，攻擊者即使能改寫發布的檔案，也無法改寫透過另一條可信管道取得的檢查碼，在這種情況下，兩者的比較才有用。

另一方面，在未受保護的通訊通道上，只把雜湊值與訊息一起傳送，是無法偵測竄改的。攻擊者可以在改寫訊息後，計算改寫後訊息的雜湊值並重新附上，因此接收者無法察覺竄改。這是因為雜湊函式沒有金鑰，任何人都能計算出相同的值。MAC藉由在輸入中加入只有傳送者與接收者知道的金鑰，讓攻擊者無法產生正確的MAC值。

## 認證加密（AEAD）

將加密與竄改偵測一體進行的機制，就是AEAD（Authenticated Encryption with Associated Data：認證加密）。

AEAD除了加密之外，還會產生認證標籤，用來驗證資料沒有遭到竄改。認證標籤扮演相當於MAC值的角色。圖2是AEAD加密與驗證的流程。

![傳送者以金鑰與nonce加密明文，從密文與AAD計算認證標籤後傳送，接收者進行相同計算並比較認證標籤的流程](./img/8.svg)

*AEAD加密與驗證的流程*

傳送者使用金鑰與nonce加密明文。接著，傳送者從金鑰與nonce、密文、AAD（Additional Authenticated Data：附加認證資料）計算認證標籤，附加在密文上傳送。接收者使用金鑰與nonce、收到的密文、AAD來驗證認證標籤。計算認證標籤時使用密文還是明文，依演算法而異。AES-GCM與ChaCha20-Poly1305如圖2所示，是從密文計算認證標籤。

AEAD的輸入與輸出定義於[RFC 5116 §2](https://datatracker.ietf.org/doc/html/rfc5116#section-2)。RFC 5116定義了認證加密與認證解密這2種AEAD處理。認證加密的輸入是表2的4項。AAD不會被加密，只用於計算認證標籤。

| 輸入 | 意義 |
|---|---|
| 金鑰 | 傳送者與接收者共享的秘密金鑰 |
| nonce | 在同一把金鑰下絕不再次使用的值。不必保密 |
| 明文 | 要加密的資料 |
| AAD | 不加密，但列為竄改偵測對象的資料。不必保密 |

*AEAD認證加密的輸入*

與MAC相同，AEAD也不是特定演算法的名稱。AEAD是具有RFC 5116的輸入與輸出、同時進行加密與竄改偵測之演算法的總稱。AES-GCM與ChaCha20-Poly1305等演算法都屬於AEAD。

## TLS 1.3與AEAD

在TLS 1.3中，加密與竄改偵測必須使用AEAD（[RFC 9846 §5.2](https://datatracker.ietf.org/doc/html/rfc9846#section-5.2)）。TLS 1.3定義的加密套件是表3的5種（[RFC 9846 §B.4](https://datatracker.ietf.org/doc/html/rfc9846#appendix-B.4)）。

| 加密套件 | AEAD演算法 | 加密方式 | 鑑別（MAC） |
|---|---|---|---|
| `TLS_AES_128_GCM_SHA256` | AES-128-GCM | AES-128（CTR模式） | GHASH（GCM） |
| `TLS_AES_256_GCM_SHA384` | AES-256-GCM | AES-256（CTR模式） | GHASH（GCM） |
| `TLS_CHACHA20_POLY1305_SHA256` | ChaCha20-Poly1305 | ChaCha20 | Poly1305 |
| `TLS_AES_128_CCM_SHA256` | AES-128-CCM | AES-128（CTR模式） | CBC-MAC（CCM） |
| `TLS_AES_128_CCM_8_SHA256` | AES-128-CCM（認證標籤8位元組） | AES-128（CTR模式） | CBC-MAC（CCM） |

*TLS 1.3定義的加密套件*

[RFC 9846 §9.1](https://datatracker.ietf.org/doc/html/rfc9846#section-9.1)要求支援TLS 1.3的應用程式必須實作`TLS_AES_128_GCM_SHA256`，並建議實作`TLS_AES_256_GCM_SHA384`與`TLS_CHACHA20_POLY1305_SHA256`。本書將讓`TLS_AES_128_GCM_SHA256`可以使用。

## 實作

在`aead.go`中撰寫接收金鑰、回傳AES-GCM之`cipher.AEAD`的`newAESGCM`。要在Go中使用AES-GCM，需組合標準函式庫的`crypto/aes`與`crypto/cipher`。

1. 以`crypto/aes`的`aes.NewCipher`，從金鑰建立AES區塊加密。
2. 以`crypto/cipher`的`cipher.NewGCM`，將AES區塊加密包裝成GCM模式。

`cipher.NewGCM`回傳的`cipher.AEAD`，是進行認證加密與認證解密的介面。`cipher.AEAD`方法的用法，將在[記錄的加密與解密](/zh-tw/05_aead/protection)中說明。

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

本書在內部產生長度正確的金鑰再傳入，因此`aes.NewCipher`與`cipher.NewGCM`的錯誤以`panic`處理。接收一般輸入的實作，也需要考慮將錯誤回傳給呼叫端的設計。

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
