# 實作Alert

目前的用戶端連伺服器送來的正常結束通知也會當作錯誤處理。本頁實作Alert，以便區分連線的正常結束與TLS的錯誤。我們在`Read`方法中接收Alert，並在`Close`方法中通知結束。

## Alert協定

Alert是TLS用來向對方傳達錯誤或連線結束的訊息。

> ```rust
> enum { warning(1), fatal(2), (255) } AlertLevel;
>
> enum {
>     close_notify(0),
>     unexpected_message(10),
>     bad_record_mac(20),
>     /* （中略） */
>     decrypt_error(51),
>     /* （中略） */
>     (255)
> } AlertDescription;
>
> struct {
>     AlertLevel level;
>     AlertDescription description;
> } Alert;
> ```
>
> 來源：[RFC 9846 §6 Alert Protocol](https://datatracker.ietf.org/doc/html/rfc9846#section-6)

Alert是以各1位元組分別表示等級與種別、合計2位元組的訊息。`level`是為了與TLS 1.2以前的版本相容而保留的，TLS 1.3以`description`判斷警示的處理方式。種別有很多種，這裡分成傳達正常結束的`close_notify`，以及其他的錯誤通知來處理。

之所以需要`close_notify`，是因為僅憑TCP連線中斷，無法判斷對方是否已正確結束傳送。

> The client and the server must share knowledge that the connection is ending in order to avoid a truncation attack.
> <br><br>
> 譯）為了避免截斷攻擊，用戶端與伺服器必須彼此知道連線即將結束。
>
> 來源：[RFC 9846 §6.1 Closure Alerts](https://datatracker.ietf.org/doc/html/rfc9846#section-6.1)

若通訊路徑上的攻擊者在途中切斷TCP連線，接收端可能不會察覺還有剩餘的資料，而誤以為通訊已正常結束。像這樣在途中截斷資料的攻擊稱為截斷攻擊。`close_notify`受到TLS保護，因此攻擊者無法偽造正確的結束通知。在TLS中，正常結束時由傳送端送出`close_notify`，讓接收端能確認是正常結束。

## 實作

### 實作讀寫Alert的處理

在`alert.go`中實作表示Alert的`alert`結構體與讀寫用的函式，並在`common.go`中新增種別的常數。本書中定義常數的種別只有`close_notify`。

::: code-group

```go [alert.go]
type alert struct {
	level       uint8
	description alertDescription
}

func (a *alert) Error() string {
	return fmt.Sprintf("tls13: received alert: level %d, description %d", a.level, a.description)
}

func (a *alert) marshal() []byte {
	return []byte{a.level, byte(a.description)}
}

func unmarshalAlert(payload []byte) (*alert, error) {
	if len(payload) != 2 {
		return nil, errors.New("tls13: malformed alert")
	}
	return &alert{level: payload[0], description: alertDescription(payload[1])}, nil
}
```

```go [common.go]
// @see https://datatracker.ietf.org/doc/html/rfc9846#section-6
type alertDescription uint8

const closeNotify alertDescription = 0

const alertLevelWarning = 1
```

:::

為`alert`結構體實作`Error`方法，使其滿足`error`介面。如此一來，就能把收到的警示作為錯誤回傳給呼叫端。

### 實作在Read中接收警示的處理

在`Read`方法的`switch`中加入alert的處理。收到的警示由`alertError`方法轉換為`io.EOF`或錯誤。

::: code-group

```go [conn.go]
func (c *Conn) Read(p []byte) (n int, err error) {
	for len(c.appDataBuf) == 0 {
		// ...
		switch rec.Type {
		case ContentTypeApplicationData:
			c.appDataBuf = rec.Payload
		case ContentTypeHandshake:
		case ContentTypeAlert: // [!code ++]
			return 0, c.alertError(rec.Payload) // [!code ++]
		default:
			return 0, fmt.Errorf("tls13: unexpected record type %d", rec.Type)
		}
	}
	// ...
}

func (c *Conn) alertError(payload []byte) error { // [!code ++]
	alert, err := unmarshalAlert(payload) // [!code ++]
	if err != nil { // [!code ++]
		return err // [!code ++]
	} // [!code ++]
	if alert.description == closeNotify { // [!code ++]
		return io.EOF // [!code ++]
	} // [!code ++]
	return alert // [!code ++]
} // [!code ++]
```

:::

`alertError`將`close_notify`轉換為`io.EOF`。在收發應用資料的過程中送達的`close_notify`，表示伺服器不會再傳送資料。`io.Reader`以`io.EOF`表示資料的結尾，因此`Read`方法也將其視為正常結束。其他的警示則將`*alert`作為錯誤回傳。

### 實作在Close中傳送close_notify的處理

修改`Close`方法，使其先傳送`close_notify`再關閉TCP連線。

::: code-group

```go [conn.go]
func (c *Conn) Close() error {
	if c.out != nil { // [!code ++]
		alert := &alert{level: alertLevelWarning, description: closeNotify} // [!code ++]
		c.writeRecord(NewTLSPlaintext(ContentTypeAlert, alert.marshal())) // [!code ++]
	} // [!code ++]
	return c.conn.Close()
}
```

:::

`writeRecord`以設定在`out`欄位中的金鑰將警示加密後傳送。`out`為`nil`時代表尚未設定傳送用的金鑰，因此本書的`Close`方法不傳送警示，直接關閉TCP連線。使用AES-128-GCM且不加填充時，加密後的`close_notify`記錄是5位元組的標頭、2位元組的警示、1位元組的種別、16位元組的認證標籤，合計24位元組。

## 執行

不修改`cmd/main.go`，直接執行。

::: code-group

```sh [終端機]
$ go run ./cmd https://example.com
HTTP/1.1 200 OK
Content-Type: text/html
...
<!doctype html><html lang="en"><head><title>Example Domain</title>...
```

:::

HTTP請求加上了`Connection: close`，因此伺服器傳送完回應後就會關閉連線。收到伺服器送來的`close_notify`時，`Read`方法回傳`io.EOF`，`io.Copy`不回傳錯誤，正常結束複製。最後，以`defer`註冊的`Close`方法傳送用戶端的`close_notify`並關閉TCP連線。

在[實作流程](/zh-tw/01_overview/roadmap)中設定為目標的`tls13.Dial`與`Write`、`Read`、`Close`都已齊備。現在已能使用自製的TLS 1.3用戶端從Web伺服器取得HTML。

## 本頁撰寫的程式碼

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── alert.go
├── bytes.go
├── certificate.go
├── client.go
├── client_hello.go
├── common.go
├── conn.go
├── extensions.go
├── handshake.go
├── handshake_client.go
├── key_schedule.go
├── record.go
├── record_protection.go
└── server_hello.go
```

```go [conn.go]
package tls13

import (
	"fmt"
	"io"
	"net"
)

type Conn struct {
	conn         net.Conn
	config       *Config
	in, out      *recordProtection
	handshakeBuf []byte
	appDataBuf   []byte
}

func (c *Conn) Write(p []byte) (n int, err error) {
	for n < len(p) {
		end := min(n+maxPlaintextLen, len(p))
		if err := c.writeRecord(NewTLSPlaintext(ContentTypeApplicationData, p[n:end])); err != nil {
			return n, err
		}
		n = end
	}
	return n, nil
}

func (c *Conn) Close() error {
	if c.out != nil {
		alert := &alert{level: alertLevelWarning, description: closeNotify}
		c.writeRecord(NewTLSPlaintext(ContentTypeAlert, alert.marshal()))
	}
	return c.conn.Close()
}

func (c *Conn) Read(p []byte) (n int, err error) {
	for len(c.appDataBuf) == 0 {
		rec, err := c.readAndDecryptRecord()
		if err != nil {
			return 0, err
		}
		switch rec.Type {
		case ContentTypeApplicationData:
			c.appDataBuf = rec.Payload
		case ContentTypeHandshake:
		case ContentTypeAlert:
			return 0, c.alertError(rec.Payload)
		default:
			return 0, fmt.Errorf("tls13: unexpected record type %d", rec.Type)
		}
	}
	n = copy(p, c.appDataBuf)
	c.appDataBuf = c.appDataBuf[n:]
	return n, nil
}

func (c *Conn) alertError(payload []byte) error {
	alert, err := unmarshalAlert(payload)
	if err != nil {
		return err
	}
	if alert.description == closeNotify {
		return io.EOF
	}
	return alert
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

func (c *Conn) writeRecord(rec *TLSPlaintext) (err error) {
	if c.out != nil {
		rec = NewTLSPlaintext(ContentTypeApplicationData, c.out.encrypt(rec.Type, rec.Payload))
	}
	_, err = c.conn.Write(rec.Marshal())
	return err
}
```

```go [alert.go]
package tls13

import (
	"errors"
	"fmt"
)

type alert struct {
	level       uint8
	description alertDescription
}

func (a *alert) Error() string {
	return fmt.Sprintf("tls13: received alert: level %d, description %d", a.level, a.description)
}

func (a *alert) marshal() []byte {
	return []byte{a.level, byte(a.description)}
}

func unmarshalAlert(payload []byte) (*alert, error) {
	if len(payload) != 2 {
		return nil, errors.New("tls13: malformed alert")
	}
	return &alert{level: payload[0], description: alertDescription(payload[1])}, nil
}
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

// @see https://datatracker.ietf.org/doc/html/rfc9846#section-6
type alertDescription uint8

const closeNotify alertDescription = 0

const alertLevelWarning = 1

const maxPlaintextLen = 1 << 14

const maxPayloadLen = 1<<14 + 256
```

:::
