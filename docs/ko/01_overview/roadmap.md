# 구현 흐름

## 목표로 하는 형태

이 책에서는 TLS 1.3 클라이언트를 하나의 Go 모듈로 구현합니다. 루트에 `tls13` 패키지를 두고, TLS에 관한 처리를 모두 이 패키지에 모읍니다.

Go 표준의 `crypto/tls`와 마찬가지로, 복잡한 TLS 처리를 의식하지 않고 `Dial`로 대상에 접속하기만 하면 TLS 연결을 수립하고, 그 후에는 `Write`나 `Read`를 호출하기만 하면 암호화 통신을 할 수 있는 패키지를 목표로 합니다.
`Dial`이 반환하는 `Conn`은 `io.Writer`와 `io.Reader`를 만족하므로 `fmt.Fprintf`나 `io.Copy`에 그대로 전달할 수 있습니다.

::: code-group

```go [패키지 사용 예시]
conn, err := tls13.Dial("tcp", "example.com:443", &tls13.Config{
	ServerName: "example.com",
})
if err != nil {
	return err
}
defer conn.Close()

fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
io.Copy(os.Stdout, conn)
```
:::

완성된 라이브러리에서 공개하는 것은 `Dial` 함수와 `Config` 구조체, `Dial`이 반환하는 `Conn`뿐입니다. 그 밖의 타입, 함수, 상수는 모두 소문자로 시작하는 이름으로 만들어 패키지 안에 가둡니다.

다만 이 책에서는 구현 도중에 `cmd/main.go`에서 동작을 확인하기 위해, 동작 확인에 사용하는 타입, 함수, 상수만 일시적으로 공개합니다. 그래서 도중의 코드에는 대문자로 시작하는 이름으로 되어 있는 것이 있습니다. 일시적으로 공개한 것은 [공개 API 정리하기](/ko/07_finish/cleanup) 페이지에서 한꺼번에 비공개로 바꿉니다.

## 최종 파일 트리

완성 시의 파일 트리는 다음과 같습니다.

```[tree]
.
├── cmd/
│   └── main.go            tls13 패키지를 사용하는 코드를 작성하는 곳
├── go.mod
├── common.go              상수(ContentType, HandshakeType 등)
├── bytes.go               바이트열 읽기/쓰기 헬퍼
├── record.go              TLSPlaintext / TLSCiphertext
├── handshake.go           Handshake 메시지의 공통 부분
├── extensions.go          ClientHello에 붙이는 확장
├── client_hello.go        ClientHello
├── server_hello.go        ServerHello
├── key_schedule.go        HKDF에 의한 키 유도
├── aead.go                AES-GCM 초기화
├── record_protection.go   레코드의 암호화와 복호화
├── certificate.go         Certificate / CertificateVerify와 그 검증
├── alert.go               Alert
├── handshake_client.go    핸드셰이크 상태 기계
├── conn.go                Conn(레코드와 메시지 읽기/쓰기, Write / Read / Close)
└── client.go              Dial
```
