# 從加密記錄中取出訊息

在ServerHello之後，伺服器會將EncryptedExtensions、Certificate、CertificateVerify、Finished這4個交握訊息放入加密記錄送來。本頁將在`conn.go`中撰寫用戶端讀取並解密加密記錄，再從中逐一取出交握訊息的處理。

## 加密記錄與交握訊息

用戶端會逐一接收伺服器送來的交握訊息，一邊確認內容一邊推進交握。不過，在通訊通道上流動的資料，是放在加密記錄之中的。因此，需要讀取記錄、解密，再取出交握訊息的處理。

從解密後的記錄取出訊息時的問題，在於記錄的邊界與交握訊息的邊界並不一致。[RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)允許在一筆記錄中放入多個訊息，也允許將一個訊息分割到多筆記錄中。

### 記錄大小的上限

[RFC 9846 §5.1](https://datatracker.ietf.org/doc/html/rfc9846#section-5.1)規定，一筆記錄能放入的明文長度最多為2<sup>14</sup>位元組（16,384位元組）。另一方面，交握訊息本體的長度以標頭的3位元組表示，因此最多可以寫到2<sup>24</sup> − 1位元組（16,777,215位元組）。排列傳送伺服器憑證與中繼憑證的Certificate，有時會超過16,384位元組。這時伺服器會將Certificate分成2筆以上的記錄傳送。圖1是將20,000位元組的Certificate分成2筆記錄傳送的例子。上色的2個方塊，合起來是一個Certificate。

![Certificate橫跨2筆記錄的例子。記錄2從Certificate的後半開始，開頭沒有交握的標頭](./img/10.svg)

*Certificate橫跨2筆記錄的例子*

記錄2的開頭沒有交握訊息的標頭，而是從Certificate的中途開始。由於加密與認證標籤的驗證是以記錄為單位進行，用戶端會在讀取完整的記錄後再解密。另一方面，解密後的記錄中，有時只包含交握訊息的一部分。

## 實作

### 要建立之物的全貌

讀取記錄的`ReadRecord`、解密的`decrypt`、剖析交握訊息的`UnmarshalHandshake`，都已經實作過了。本頁將組合這些函式，把接收處理分成2個階段。`readAndDecryptRecord`讀取一筆記錄並解密，`readHandshake`則把解密後的資料累積在緩衝區中，逐一切出交握訊息。兩者都要處理TCP連線與接收狀態，因此做成`Conn`結構體的方法。

圖2表示本頁要建立的方法與既有函式之間的關係。框起來的2個是本頁要建立的`Conn`方法，灰色的3個是既有的函式。實線箭頭表示資料傳遞的方向，虛線箭頭表示哪個方法呼叫哪個函式。

```mermaid
flowchart BT
    TCP["TCP連線"] -->|位元組序列| RR["ReadRecord（record.go）<br/>讀取一筆記錄"]
    RR -->|記錄| RDR

    subgraph Conn["Conn（conn.go）"]
        RDR["readAndDecryptRecord<br/>若有金鑰則解密"] -->|解密後的記錄| RH["readHandshake<br/>切出一個訊息"]
    end

    RH -->|訊息| HS["交握的處理"]

    HS -.->|呼叫| RH
    RH -.->|呼叫| RDR
    RDR -.->|呼叫| RR
    RDR -.->|呼叫| DEC["decrypt（record_protection.go）<br/>以AEAD解密"]
    RH -.->|呼叫| UH["UnmarshalHandshake（handshake.go）<br/>剖析訊息"]
    classDef existing fill:#f3f3f3,stroke:#999,color:#555
    class RR,DEC,UH existing
```

*接收到的位元組序列成為交握訊息的過程*

### 表示連線的結構體

建立`conn.go`，定義表示TLS連線的`Conn`結構體。

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}
```

:::

`conn`欄位保存TCP連線，`handshakeBuf`欄位保存尚未切出的交握訊息位元組序列。

`in`欄位放入用來解密伺服器送來之記錄的`recordProtection`。`recordProtection`持有伺服器所傳送記錄用的金鑰與iv、序號，並以`decrypt`方法解密一筆記錄。不過，作為金鑰來源的`server_handshake_traffic_secret`，在收到ServerHello之前無法衍生。因此，`Conn`是在`in`欄位為`nil`的狀態下建立的。交握的處理會在衍生出`server_handshake_traffic_secret`時，將以`newRecordProtection`建立的`recordProtection`放入`in`欄位。也就是說，可以依`in`欄位是否為`nil`，判斷是否已進入解密記錄的階段。

### 讀取一筆記錄並解密

`readAndDecryptRecord`讀取一筆記錄，若有金鑰則解密，並以`TLSPlaintext`回傳。

::: code-group

```go [conn.go]
func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}
```

:::

本書會跳過為了與舊式中繼設備相容而傳送的change_cipher_spec記錄。`in`欄位為`nil`時，因為還沒有金鑰，直接回傳讀到的記錄。有金鑰時，以`decrypt`解密，並從TLSInnerPlaintext中的真正類型與內容重新建立`TLSPlaintext`。若有金鑰卻收到明文記錄，則視為錯誤。

### 切出交握訊息

`readHandshake`取出一個交握訊息，回傳剖析後的`Handshake`，以及要累積到transcript的位元組序列`raw`。

::: code-group

```go [conn.go]
func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}
```

:::

交握訊息的標頭是由1位元組的類型與3位元組的本體長度組成的4位元組。`hasCompleteHandshake`使用標頭所示的本體長度，確認緩衝區開頭是否已備齊整個訊息。`readHandshake`依以下順序處理。

1. 以`hasCompleteHandshake`確認`handshakeBuf`中是否已備齊整個訊息。若已備齊，進入4。
2. 以`readAndDecryptRecord`讀取一筆記錄，若有金鑰則解密。若類型不是handshake，則回傳錯誤。
3. 將記錄的內容附加到`handshakeBuf`的末尾，回到1。
4. 從`handshakeBuf`的開頭切出`n`位元組作為`raw`，並將該部分從緩衝區移除。
5. 以`UnmarshalHandshake`剖析`raw`，回傳`msg`與`raw`。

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
├── conn.go
├── extensions.go
├── handshake.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [conn.go]
package tls13

import (
	"fmt"
	"net"
)

type Conn struct {
	conn         net.Conn
	in           *recordProtection
	handshakeBuf []byte
}

func (c *Conn) readAndDecryptRecord() (rec *TLSPlaintext, err error) {
	for {
		rec, err = ReadRecord(c.conn)
		if err != nil {
			return nil, err
		}
		if rec.Type != ContentTypeChangeCipherSpec {
			break
		}
	}
	if c.in == nil {
		return rec, nil
	}
	if rec.Type != ContentTypeApplicationData {
		return nil, fmt.Errorf("tls13: unexpected plaintext record type %d", rec.Type)
	}
	inner, err := c.in.decrypt(rec)
	if err != nil {
		return nil, err
	}
	return NewTLSPlaintext(inner.contentType, inner.content), nil
}

func (c *Conn) readHandshake() (msg *Handshake, raw []byte, err error) {
	for !hasCompleteHandshake(c.handshakeBuf) {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return nil, nil, err
		}
		switch rec.Type {
		case ContentTypeHandshake:
			c.handshakeBuf = append(c.handshakeBuf, rec.Payload...)
		case ContentTypeAlert:
			return nil, nil, fmt.Errorf("tls13: received alert record: % x", rec.Payload)
		default:
			return nil, nil, fmt.Errorf("tls13: unexpected record type %d during handshake", rec.Type)
		}
	}
	n := 4 + handshakeBodyLen(c.handshakeBuf)
	raw = c.handshakeBuf[:n]
	c.handshakeBuf = c.handshakeBuf[n:]
	msg, err = UnmarshalHandshake(raw)
	if err != nil {
		return nil, nil, err
	}
	return msg, raw, nil
}

func hasCompleteHandshake(buf []byte) (ok bool) {
	return len(buf) >= 4 && len(buf) >= 4+handshakeBodyLen(buf)
}

func handshakeBodyLen(buf []byte) (bodyLen int) {
	return int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
}
```

:::
