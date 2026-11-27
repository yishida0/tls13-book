# 實作憑證鏈驗證

本頁將讀取伺服器傳來的Certificate訊息，並實作驗證憑證鏈的處理。

::: danger 本書進行的驗證與不進行的驗證

本書的用戶端將憑證鏈的驗證交給Go的`crypto/x509`。`Verify`方法會進行基於[RFC 5280 §6](https://datatracker.ietf.org/doc/html/rfc5280#section-6)的認證路徑驗證，以及主機名稱的比對等。

不過，由於不進行以下2項確認，本書的用戶端有可能接受已撤銷的憑證，或不符合TLS 1.3要求的憑證。

- 確認憑證是否未被撤銷（[RFC 5280 §6.3](https://datatracker.ietf.org/doc/html/rfc5280#section-6.3)）
- 伺服器憑證中存在`keyUsage`擴充時，確認是否設定了`digitalSignature`（[RFC 9846 §4.5.1.2](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1.2)）

本書的目的是理解憑證驗證的基本流程。因此，撤銷的確認與`keyUsage`擴充的確認不予實作，而作為進一步學習的進階課題。

:::

## Certificate訊息的結構

傳送憑證鏈的Certificate訊息，其結構在RFC 9846中定義如下。
> ```rust
> struct {
>     opaque certificate_request_context<0..2^8-1>;
>     CertificateEntry certificate_list<0..2^24-1>;
> } Certificate;
> ```
>
> 來源：[RFC 9846 §4.5.1 Certificate](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.1)

`certificate_list`中以伺服器憑證為開頭，排列著DER格式的憑證。每個項目包含憑證本體與擴充，但本書會略過擴充。此外，在伺服器傳送的Certificate訊息中，`certificate_request_context`為空。

## 實作剖析Certificate的函式

建立`certificate.go`，實作剖析Certificate訊息本體的`unmarshalCertificate`。剖析時使用`bytes.go`中準備的輔助函式。

::: code-group

```go [certificate.go]
type certificate struct {
	certificateList [][]byte
}

func unmarshalCertificate(body []byte) (*certificate, error) {
	malformed := errors.New("tls13: malformed Certificate")

	_, rest, ok := readUint8Prefixed(body)
	if !ok {
		return nil, malformed
	}
	list, rest, ok := readUint24Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}

	cert := &certificate{}
	for len(list) > 0 {
		certData, r, ok := readUint24Prefixed(list)
		if !ok {
			return nil, malformed
		}
		_, r, ok = readUint16Prefixed(r)
		if !ok {
			return nil, malformed
		}
		cert.certificateList = append(cert.certificateList, append([]byte{}, certData...))
		list = r
	}
	return cert, nil
}
```

:::

`unmarshalCertificate`會略過`certificate_request_context`與各項目的擴充，從`certificate_list`中依序取出憑證的位元組序列。DER格式憑證的解析交給`x509.ParseCertificate`，因此這裡只進行依照長度前綴取出位元組序列的處理。

## 將憑證鏈驗證納入狀態機

Certificate訊息的處理，分為讀取收到內容的處理，以及驗證憑證鏈的處理。以`ReadCertificate`讀取憑證，以`VerifyCertificate`進行驗證。

### 在結構體中新增欄位

在`ClientHandshakeState`中，新增指定受信任根憑證的`roots`，以及保存收到的憑證與驗證結果的2個欄位。`roots`為`nil`時，使用OS中受信任的根憑證。`PeerCertificates`與`VerifiedChains`設為公開，以便從`cmd/main.go`顯示其內容。

::: code-group

```go [handshake_client.go]
type ClientHandshakeState struct {
	c          *Conn
	serverName string
	roots      *x509.CertPool // [!code ++]

	// ...

	PeerCertificates []*x509.Certificate // [!code ++]
	VerifiedChains   [][]*x509.Certificate // [!code ++]
}
```

:::

### 實作將EncryptedExtensions累積到transcript的處理

本書不使用EncryptedExtensions的內容，因此從`ReadEncryptedExtensions`中刪除顯示處理，改為將收到的訊息加入transcript。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) ReadEncryptedExtensions() error {
	// ...
	if msg.HandshakeType != TypeEncryptedExtensions {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeEncryptedExtensions, msg.HandshakeType)
	}
	fmt.Printf("EncryptedExtensions: %d bytes\n", len(msg.Body)) // [!code --]
	fmt.Print(hex.Dump(msg.Body)) // [!code --]
	hs.transcript.write(raw)
	return nil
}
```

:::

### 實作從Certificate取出憑證的處理

在`ReadCertificate`中，剖析Certificate訊息並取出憑證清單。以`x509.ParseCertificate`將各憑證的DER格式位元組序列轉換為`x509.Certificate`，並儲存到`PeerCertificates`欄位。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) ReadCertificate() error {
	// ...
	if msg.HandshakeType != TypeCertificate {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificate, msg.HandshakeType)
	}
	fmt.Printf("Certificate: %d bytes\n", len(msg.Body)) // [!code --]
	fmt.Print(hex.Dump(msg.Body)) // [!code --]
	certificate, err := unmarshalCertificate(msg.Body) // [!code ++]
	if err != nil { // [!code ++]
		return err // [!code ++]
	} // [!code ++]
	if len(certificate.certificateList) == 0 { // [!code ++]
		return errors.New("tls13: server sent no certificates") // [!code ++]
	} // [!code ++]
	certs := make([]*x509.Certificate, len(certificate.certificateList)) // [!code ++]
	for i, der := range certificate.certificateList { // [!code ++]
		if certs[i], err = x509.ParseCertificate(der); err != nil { // [!code ++]
			return err // [!code ++]
		} // [!code ++]
	} // [!code ++]
	hs.PeerCertificates = certs // [!code ++]
	hs.transcript.write(raw)
	return nil
}
```

:::

### 實作驗證憑證鏈的方法

在`VerifyCertificate`中，使用儲存在`PeerCertificates`中的憑證來驗證憑證鏈。

驗證使用`crypto/x509`。在`x509.VerifyOptions`的`DNSName`指定連線目標的主機名稱，在`Roots`指定受信任根憑證的集合。`Roots`為`nil`時，使用OS中受信任的根憑證。伺服器傳來的第2張以後的憑證，加入`Intermediates`。

在此基礎上，呼叫第1張伺服器憑證的`Verify`方法。`crypto/x509`會驗證簽章、有效期間、主機名稱、憑證的用途等。

`Verify`方法會回傳1條以上驗證成功的憑證鏈。每條憑證鏈都從伺服器憑證開始，以受信任的憑證結束。`VerifyCertificate`將回傳的憑證鏈儲存到`VerifiedChains`欄位。

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) VerifyCertificate() error {
	certs := hs.PeerCertificates
	opts := x509.VerifyOptions{
		DNSName:       hs.serverName,
		Roots:         hs.roots,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return fmt.Errorf("tls13: certificate verification failed: %w", err)
	}
	hs.VerifiedChains = chains
	return nil
}
```

:::

::: info 不傳送中繼憑證的伺服器

如果伺服器沒有傳送驗證所需的中繼憑證，而用戶端也沒有持有該憑證，就無法建構憑證鏈，驗證會失敗。不過，瀏覽器或OS具有取得缺少的中繼憑證，或以手邊保存的憑證補足的機制。因此，即使是本書的用戶端，依OS不同，驗證也可能成功。這類行為上的差異，在筆者的文章「中間証明書に対する対応が各アプリケーションで異なる話」（中繼憑證的處理方式因應用程式而異）[^ishida2024-intermediate]與「macOS版cURLはcURLと証明書検証の仕様が異なる」（macOS版cURL的憑證驗證規格與cURL不同）[^ishida2024-macos-curl]中有所說明。

:::

## 本頁撰寫的程式碼

建立了`certificate.go`，並改寫了`handshake_client.go`。

::: code-group

```[tree]
.
├── cmd/
│   └── main.go
├── go.mod
├── aead.go
├── bytes.go
├── certificate.go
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

```go [certificate.go]
package tls13

import "errors"

type certificate struct {
	certificateList [][]byte
}

func unmarshalCertificate(body []byte) (*certificate, error) {
	malformed := errors.New("tls13: malformed Certificate")

	_, rest, ok := readUint8Prefixed(body)
	if !ok {
		return nil, malformed
	}
	list, rest, ok := readUint24Prefixed(rest)
	if !ok || len(rest) != 0 {
		return nil, malformed
	}

	cert := &certificate{}
	for len(list) > 0 {
		certData, r, ok := readUint24Prefixed(list)
		if !ok {
			return nil, malformed
		}
		_, r, ok = readUint16Prefixed(r)
		if !ok {
			return nil, malformed
		}
		cert.certificateList = append(cert.certificateList, append([]byte{}, certData...))
		list = r
	}
	return cert, nil
}
```

```go [handshake_client.go]
package tls13

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
)

type ClientHandshakeState struct {
	c          *Conn
	serverName string
	roots      *x509.CertPool

	transcript *transcript

	privateKey      *ecdh.PrivateKey
	serverPublicKey []byte
	sharedSecret    []byte

	clientHandshakeTrafficSecret []byte
	serverHandshakeTrafficSecret []byte
	handshakeSecret              []byte

	PeerCertificates []*x509.Certificate
	VerifiedChains   [][]*x509.Certificate
}

func NewClientHandshakeState(conn net.Conn, serverName string) *ClientHandshakeState {
	return &ClientHandshakeState{
		c:          &Conn{conn: conn},
		serverName: serverName,
		transcript: newTranscript(),
	}
}

func (hs *ClientHandshakeState) GenerateKeyPair() error {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hs.privateKey = privateKey
	return nil
}

func (hs *ClientHandshakeState) SendClientHello() error {
	var random [clientRandomLength]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}

	ch := NewClientHello(random, []Extension{
		SupportedVersionsExtension(),
		ServerNameExtension(hs.serverName),
		SignatureAlgorithmsExtension(),
		SupportedGroupsExtension(),
		KeyShareExtension(hs.privateKey.PublicKey().Bytes()),
	})
	h := NewHandshake(TypeClientHello, ch.Marshal())
	raw := h.Marshal()
	if _, err := hs.c.conn.Write(NewTLSPlaintext(ContentTypeHandshake, raw).Marshal()); err != nil {
		return err
	}
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) ReadServerHello() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeServerHello {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeServerHello, msg.HandshakeType)
	}
	sh, err := UnmarshalServerHello(msg.Body)
	if err != nil {
		return err
	}
	if sh.CipherSuite != TLS_AES_128_GCM_SHA256 {
		return fmt.Errorf("tls13: server selected unsupported cipher suite %#x", uint16(sh.CipherSuite))
	}
	if v, ok := sh.SelectedVersion(); !ok || v != TLS_VERSION_1_3 {
		return errors.New("tls13: server did not negotiate TLS 1.3")
	}
	group, serverPublicKey, ok := sh.KeyShare()
	if !ok {
		return errors.New("tls13: server did not send a key share")
	}
	if group != X25519 {
		return fmt.Errorf("tls13: server selected unsupported group %#x", uint16(group))
	}
	hs.serverPublicKey = serverPublicKey
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) ComputeSharedSecret() error {
	serverPub, err := ecdh.X25519().NewPublicKey(hs.serverPublicKey)
	if err != nil {
		return err
	}
	hs.sharedSecret, err = hs.privateKey.ECDH(serverPub)
	return err
}

func (hs *ClientHandshakeState) EstablishHandshakeKeys() {
	hs.handshakeSecret = deriveHandshakeSecret(hs.sharedSecret)
	transcriptHash := hs.transcript.sum()
	hs.clientHandshakeTrafficSecret = deriveSecret(hs.handshakeSecret, "c hs traffic", transcriptHash)
	hs.serverHandshakeTrafficSecret = deriveSecret(hs.handshakeSecret, "s hs traffic", transcriptHash)
	hs.c.in = newRecordProtection(hs.serverHandshakeTrafficSecret)
}

func (hs *ClientHandshakeState) ReadEncryptedExtensions() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeEncryptedExtensions {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeEncryptedExtensions, msg.HandshakeType)
	}
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) ReadCertificate() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeCertificate {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificate, msg.HandshakeType)
	}
	certificate, err := unmarshalCertificate(msg.Body)
	if err != nil {
		return err
	}
	if len(certificate.certificateList) == 0 {
		return errors.New("tls13: server sent no certificates")
	}
	certs := make([]*x509.Certificate, len(certificate.certificateList))
	for i, der := range certificate.certificateList {
		if certs[i], err = x509.ParseCertificate(der); err != nil {
			return err
		}
	}
	hs.PeerCertificates = certs
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) VerifyCertificate() error {
	certs := hs.PeerCertificates
	opts := x509.VerifyOptions{
		DNSName:       hs.serverName,
		Roots:         hs.roots,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return fmt.Errorf("tls13: certificate verification failed: %w", err)
	}
	hs.VerifiedChains = chains
	return nil
}

func (hs *ClientHandshakeState) ReadCertificateVerify() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeCertificateVerify {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeCertificateVerify, msg.HandshakeType)
	}
	fmt.Printf("CertificateVerify: %d bytes\n", len(msg.Body))
	fmt.Print(hex.Dump(msg.Body))
	hs.transcript.write(raw)
	return nil
}
```


:::

[^ishida2024-intermediate]: 石田優希, "中間証明書に対する対応が各アプリケーションで異なる話"（中繼憑證的處理方式因應用程式而異）, さくらのナレッジ, 2024. [Web](https://knowledge.sakura.ad.jp/38997/)

[^ishida2024-macos-curl]: 石田優希, "macOS版cURLはcURLと証明書検証の仕様が異なる"（macOS版cURL的憑證驗證規格與cURL不同）, さくらのナレッジ, 2024. [Web](https://knowledge.sakura.ad.jp/38985/)
