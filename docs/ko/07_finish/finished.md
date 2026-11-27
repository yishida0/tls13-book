# Finished 구현하기

[제6장](/ko/06_pki/pki)에서는 서버의 인증서 체인과 CertificateVerify의 서명을 검증했습니다. 이 장에서는 Finished로 핸드셰이크를 완료하고, 애플리케이션 데이터를 송수신하여 웹 서버에서 HTML을 가져옵니다. 마지막으로 패키지의 공개 API를 정리하고 TLS 1.3 클라이언트를 완성합니다. 이 페이지에서는 Finished로 키와 핸드셰이크의 내용을 확인하는 구조를 설명하고, 검증과 송신을 구현합니다.

## Finished 메시지의 구조

서버가 암호화하여 보내는 일련의 핸드셰이크 메시지 중 마지막이 Finished입니다. 메시지 본체는 `verify_data`라는 하나의 필드로 이루어지며, 해시 함수의 출력과 같은 길이(SHA-256이라면 32바이트)의 MAC 값이 들어 있습니다.

> ```rust
> struct {
>     opaque verify_data[Hash.length];
> } Finished;
> ```
>
> 출처: [RFC 9846 §4.5.3 Finished](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.3)

`verify_data`는 다음 절차로 계산합니다.

> ```rust
> finished_key =
>     HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
>
> verify_data =
>     HMAC(finished_key,
>          Transcript-Hash(Handshake Context,
>                          Certificate*, CertificateVerify*))
> ```
>
> 출처: [RFC 9846 §4.5.3 Finished](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5.3)

BaseKey에는 핸드셰이크용 traffic secret을 사용합니다. 서버의 Finished에서는 `server_handshake_traffic_secret`, 클라이언트의 Finished에서는 `client_handshake_traffic_secret`에서 `finished_key`를 유도합니다. HMAC의 입력은 transcript hash입니다. 서버의 Finished에서는 ClientHello부터 CertificateVerify까지, 클라이언트의 Finished에서는 서버의 Finished까지를 포함하여 계산합니다([RFC 9846 §4.5 Authentication Messages](https://datatracker.ietf.org/doc/html/rfc9846#section-4.5)).

## Finished는 무엇을 확인하는가

`finished_key`는 핸드셰이크용 traffic secret에서 유도합니다. 따라서 올바른 `verify_data`를 계산하려면 대응하는 traffic secret이 필요합니다. 또한 HMAC의 입력은 transcript hash이므로, 양쪽이 기록한 핸드셰이크 메시지가 다르면 검증에 실패합니다. Finished의 검증에서는 다음 2가지를 확인합니다.

1. 상대가 올바른 traffic secret을 유도했다는 것. 양쪽의 키 교환과 키 유도 결과가 일치한다
2. 검증 대상이 되는 핸드셰이크 메시지가 양쪽에서 일치한다는 것. 도중에 내용이 변조되지 않았다

CertificateVerify도 그때까지의 핸드셰이크 내용을 검증하는 메시지이지만, 역할은 다릅니다. CertificateVerify에서는 통신 상대가 인증서의 공개키에 대응하는 개인키로 서명하여, 그 개인키를 가지고 있음을 보여 줍니다. 한편 Finished는 키 교환의 공유 비밀에서 유도한 키로 MAC 값을 계산하여, 키 유도의 결과와 핸드셰이크의 내용이 일치함을 확인합니다.

## 애플리케이션 키로의 전환

클라이언트와 서버는 Finished를 교환하고 검증하여 핸드셰이크를 완료하면, 애플리케이션 데이터를 송수신할 수 있게 됩니다.

애플리케이션 데이터의 보호에는 핸드셰이크 키와는 별도의 애플리케이션 키를 사용합니다. 애플리케이션 키는 Key Schedule에서 Handshake Secret 다음 단계에 있는 Main Secret으로부터 `client_application_traffic_secret_0`과 `server_application_traffic_secret_0`을 유도하여 만듭니다. 두 traffic secret의 유도에 사용하는 transcript hash에는 서버의 Finished까지를 포함하고, 클라이언트의 Finished는 포함하지 않습니다.

클라이언트 측의 절차를 나열하면 다음과 같습니다.

1. 서버의 Finished를 검증하고 transcript에 쌓는다
2. 클라이언트의 Finished를 계산하고 핸드셰이크 키로 암호화하여 보낸다
3. Main Secret으로 진행하여 애플리케이션 키를 유도한다

## 구현

### verify_data 계산하기

`key_schedule.go`에 traffic secret과 transcript hash로부터 `verify_data`를 계산하는 함수를 추가합니다. HKDF-Expand-Label에는 제4장에서 구현한 `hkdfExpandLabel`을, HMAC에는 `crypto/hmac`을 사용합니다.

::: code-group

```go [key_schedule.go]
func finishedVerifyData(trafficSecret, transcriptHash []byte) []byte {
	finishedKey := hkdfExpandLabel(trafficSecret, "finished", nil, sha256.Size)
	mac := hmac.New(sha256.New, finishedKey)
	mac.Write(transcriptHash)
	return mac.Sum(nil)
}
```

:::

서버의 Finished를 검증할 때도, 클라이언트의 Finished를 만들 때도 넘기는 traffic secret이 다를 뿐 계산은 같습니다.

### 서버의 Finished 검증하기

`handshake_client.go`에 `ReadServerFinished` 메서드를 추가합니다. 수신한 `verify_data`와 클라이언트가 계산한 기댓값을 비교합니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) ReadServerFinished() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeFinished {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeFinished, msg.HandshakeType)
	}
	want := finishedVerifyData(hs.serverHandshakeTrafficSecret, hs.transcript.sum())
	if !hmac.Equal(msg.Body, want) {
		return errors.New("tls13: invalid server Finished")
	}
	hs.transcript.write(raw)
	return nil
}
```

:::

비교에는 `hmac.Equal`을 사용합니다. 일반적인 바이트열 비교에서는 일치하는 앞부분의 길이에 따라 처리 시간이 달라지는 경우가 있습니다. `hmac.Equal`은 길이가 같은 바이트열을 상수 시간에 비교하므로, 비교 결과 이외의 정보가 처리 시간으로부터 새어 나가는 것을 막을 수 있습니다.

서버의 Finished의 계산 대상은 CertificateVerify까지의 transcript입니다. 따라서 `ReadServerFinished`는 서명을 검증할 때와 마찬가지로, 받은 Finished를 transcript에 추가하기 전에 `verify_data`를 검증합니다.

### 송신용 키 갖게 하기

클라이언트의 Finished는 핸드셰이크 키로 암호화하여 보내는 첫 번째 메시지입니다. `Conn`에 송신용 `recordProtection`을 넣는 `out` 필드를 추가합니다.

::: code-group

```go [conn.go]
type Conn struct {
	conn         net.Conn
	in           *recordProtection // [!code --]
	in, out      *recordProtection // [!code ++]
	handshakeBuf []byte
}
```

:::

`in` 필드는 서버에서 도착하는 레코드의 복호화에, `out` 필드는 클라이언트가 보내는 레코드의 암호화에 사용합니다. TLS에서는 송신과 수신에서 별도의 키와 시퀀스 번호를 관리하므로, `recordProtection`도 방향마다 준비합니다.

레코드를 보내는 `writeRecord` 메서드를 `conn.go`에 추가합니다. `writeRecord`는 `out` 필드를 보고, 키가 있으면 레코드를 암호화하여 보냅니다.

::: code-group

```go [conn.go]
func (c *Conn) writeRecord(rec *TLSPlaintext) (err error) {
	if c.out != nil {
		rec = NewTLSPlaintext(ContentTypeApplicationData, c.out.encrypt(rec.Type, rec.Payload))
	}
	_, err = c.conn.Write(rec.Marshal())
	return err
}
```

:::

`writeRecord` 메서드는 `out` 필드가 `nil`이면 레코드를 평문 그대로 보내고, 키가 설정되어 있으면 `encrypt`로 암호화하여 보냅니다. 암호화한 레코드는 안쪽에 본래의 종류를 가지며, 바깥쪽 종류는 application_data가 됩니다. 수신 측의 `readAndDecryptRecord`와 마찬가지로 송신 측도 키의 유무에 따라 처리를 전환합니다.

ClientHello를 보내는 `SendClientHello`도 TCP 연결에 직접 쓰는 것을 그만두고, `writeRecord`로 보내도록 바꿉니다. ClientHello를 보내는 시점에서는 `out` 필드가 `nil`이므로, ClientHello는 평문 그대로 전송됩니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) SendClientHello() error {
	// ...
	if _, err := hs.c.conn.Write(NewTLSPlaintext(ContentTypeHandshake, raw).Marshal()); err != nil { // [!code --]
	if err := hs.c.writeRecord(NewTLSPlaintext(ContentTypeHandshake, raw)); err != nil { // [!code ++]
		return err
	}
	hs.transcript.write(raw)
	return nil
}
```

:::

### 클라이언트의 Finished 보내기

클라이언트의 Finished는 `client_handshake_traffic_secret`으로 만든 `verify_data`를, 같은 비밀에서 만든 키로 암호화하여 보냅니다. Finished의 본체는 `verify_data` 그 자체이므로, `finishedVerifyData`의 반환값을 그대로 `NewHandshake`에 넘깁니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) WriteClientFinished() error {
	msg := NewHandshake(TypeFinished, finishedVerifyData(hs.clientHandshakeTrafficSecret, hs.transcript.sum()))
	hs.c.out = newRecordProtection(hs.clientHandshakeTrafficSecret)
	return hs.c.writeRecord(NewTLSPlaintext(ContentTypeHandshake, msg.Marshal()))
}
```

:::

`WriteClientFinished`는 `client_handshake_traffic_secret`에서 만든 `recordProtection`을 `out` 필드에 설정하고, `writeRecord`로 Finished를 보냅니다. Finished는 암호화되며, 레코드의 안쪽 종류는 handshake, 바깥쪽 종류는 application_data가 됩니다.

### 애플리케이션 키로 전환하기

Main Secret은 `EstablishHandshakeKeys`가 `handshakeSecret` 필드에 저장한 Handshake Secret으로부터 유도합니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) SwitchToApplicationKeys() {
	mainSecret := deriveMainSecret(hs.handshakeSecret)
	transcriptHash := hs.transcript.sum()
	hs.c.in = newRecordProtection(deriveSecret(mainSecret, "s ap traffic", transcriptHash))
	hs.c.out = newRecordProtection(deriveSecret(mainSecret, "c ap traffic", transcriptHash))
}
```

:::

`SwitchToApplicationKeys`는 `deriveMainSecret`으로 Main Secret을 유도하고, `s ap traffic`과 `c ap traffic` 레이블로 서버용과 클라이언트용 traffic secret을 유도합니다. 여기서 사용하는 transcript hash는 서버의 Finished까지를 포함한 값입니다. 각 traffic secret에서 만든 `recordProtection`으로 `Conn`의 `in`과 `out`을 교체하여, 레코드의 보호를 애플리케이션 키로 전환합니다.

### Handshake()에 모든 단계 나열하기

필요한 처리가 갖추어졌으므로, 핸드셰이크 전체를 하나의 메서드로 정리합니다.

::: code-group

```go [handshake_client.go]
func (hs *ClientHandshakeState) Handshake() error {
	if err := hs.GenerateKeyPair(); err != nil {
		return err
	}
	if err := hs.SendClientHello(); err != nil {
		return err
	}
	if err := hs.ReadServerHello(); err != nil {
		return err
	}
	if err := hs.ComputeSharedSecret(); err != nil {
		return err
	}
	hs.EstablishHandshakeKeys()
	if err := hs.ReadEncryptedExtensions(); err != nil {
		return err
	}
	if err := hs.ReadCertificate(); err != nil {
		return err
	}
	if err := hs.VerifyCertificate(); err != nil {
		return err
	}
	if err := hs.ReadCertificateVerify(); err != nil {
		return err
	}
	if err := hs.VerifyCertificateVerify(); err != nil {
		return err
	}
	if err := hs.ReadServerFinished(); err != nil {
		return err
	}
	if err := hs.WriteClientFinished(); err != nil {
		return err
	}
	hs.SwitchToApplicationKeys()
	return nil
}
```

:::

각 메서드는 제1장의 핸드셰이크 그림에 따라 나열되어 있습니다. `Handshake` 메서드가 오류 없이 반환되면 핸드셰이크는 완료입니다.

## 이 페이지에서 작성한 코드

`key_schedule.go`, `conn.go`, `handshake_client.go`를 수정했습니다.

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

```go [key_schedule.go]
package tls13

import (
	"crypto/hkdf"
	"crypto/hmac"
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

func finishedVerifyData(trafficSecret, transcriptHash []byte) []byte {
	finishedKey := hkdfExpandLabel(trafficSecret, "finished", nil, sha256.Size)
	mac := hmac.New(sha256.New, finishedKey)
	mac.Write(transcriptHash)
	return mac.Sum(nil)
}
```

```go [conn.go]
package tls13

import (
	"fmt"
	"net"
)

type Conn struct {
	conn         net.Conn
	in, out      *recordProtection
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

func (c *Conn) writeRecord(rec *TLSPlaintext) (err error) {
	if c.out != nil {
		rec = NewTLSPlaintext(ContentTypeApplicationData, c.out.encrypt(rec.Type, rec.Payload))
	}
	_, err = c.conn.Write(rec.Marshal())
	return err
}
```

```go [handshake_client.go]
package tls13

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/x509"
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

	PeerCertificates                []*x509.Certificate
	VerifiedChains                  [][]*x509.Certificate
	PeerCertificateVerify           *CertificateVerify
	certificateVerifyTranscriptHash []byte
}

func NewClientHandshakeState(conn net.Conn, serverName string, roots *x509.CertPool) *ClientHandshakeState {
	return &ClientHandshakeState{
		c:          &Conn{conn: conn},
		serverName: serverName,
		roots:      roots,
		transcript: newTranscript(),
	}
}

func (hs *ClientHandshakeState) Handshake() error {
	if err := hs.GenerateKeyPair(); err != nil {
		return err
	}
	if err := hs.SendClientHello(); err != nil {
		return err
	}
	if err := hs.ReadServerHello(); err != nil {
		return err
	}
	if err := hs.ComputeSharedSecret(); err != nil {
		return err
	}
	hs.EstablishHandshakeKeys()
	if err := hs.ReadEncryptedExtensions(); err != nil {
		return err
	}
	if err := hs.ReadCertificate(); err != nil {
		return err
	}
	if err := hs.VerifyCertificate(); err != nil {
		return err
	}
	if err := hs.ReadCertificateVerify(); err != nil {
		return err
	}
	if err := hs.VerifyCertificateVerify(); err != nil {
		return err
	}
	if err := hs.ReadServerFinished(); err != nil {
		return err
	}
	if err := hs.WriteClientFinished(); err != nil {
		return err
	}
	hs.SwitchToApplicationKeys()
	return nil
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
	if err := hs.c.writeRecord(NewTLSPlaintext(ContentTypeHandshake, raw)); err != nil {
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
	cv, err := UnmarshalCertificateVerify(msg.Body)
	if err != nil {
		return err
	}
	hs.PeerCertificateVerify = cv
	hs.certificateVerifyTranscriptHash = hs.transcript.sum()
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) VerifyCertificateVerify() error {
	return hs.PeerCertificateVerify.Verify(hs.PeerCertificates[0], hs.certificateVerifyTranscriptHash)
}

func (hs *ClientHandshakeState) ReadServerFinished() error {
	msg, raw, err := hs.c.readHandshake()
	if err != nil {
		return err
	}
	if msg.HandshakeType != TypeFinished {
		return fmt.Errorf("tls13: expected handshake message %d, got %d", TypeFinished, msg.HandshakeType)
	}
	want := finishedVerifyData(hs.serverHandshakeTrafficSecret, hs.transcript.sum())
	if !hmac.Equal(msg.Body, want) {
		return errors.New("tls13: invalid server Finished")
	}
	hs.transcript.write(raw)
	return nil
}

func (hs *ClientHandshakeState) WriteClientFinished() error {
	msg := NewHandshake(TypeFinished, finishedVerifyData(hs.clientHandshakeTrafficSecret, hs.transcript.sum()))
	hs.c.out = newRecordProtection(hs.clientHandshakeTrafficSecret)
	return hs.c.writeRecord(NewTLSPlaintext(ContentTypeHandshake, msg.Marshal()))
}

func (hs *ClientHandshakeState) SwitchToApplicationKeys() {
	mainSecret := deriveMainSecret(hs.handshakeSecret)
	transcriptHash := hs.transcript.sum()
	hs.c.in = newRecordProtection(deriveSecret(mainSecret, "s ap traffic", transcriptHash))
	hs.c.out = newRecordProtection(deriveSecret(mainSecret, "c ap traffic", transcriptHash))
}
```

:::
