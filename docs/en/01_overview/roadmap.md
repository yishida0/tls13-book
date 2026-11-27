# Implementation Roadmap

## What We Are Aiming For

In this book, we implement a TLS 1.3 client as a single Go module. We put the `tls13` package at the root and gather all TLS-related processing into this package.

Like Go's standard `crypto/tls`, we aim for a package that hides the complex TLS processing: you establish a TLS connection simply by connecting to the target with `Dial`, and after that you can communicate over an encrypted channel just by calling `Write` and `Read`.
The `Conn` returned by `Dial` satisfies `io.Writer` and `io.Reader`, so you can pass it directly to `fmt.Fprintf` and `io.Copy`.

::: code-group

```go [Using the package]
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

The finished library exports only the `Dial` function, the `Config` struct, and the `Conn` returned by `Dial`. All other types, functions, and constants are given names that start with a lowercase letter and are kept inside the package.

However, because this book checks the behavior from `cmd/main.go` partway through the implementation, we temporarily export only the types, functions, and constants used for those checks. For this reason, some names in the intermediate code start with an uppercase letter. The temporarily exported items are all made unexported on the [Polishing the Public API](/en/07_finish/cleanup) page.

## The Final File Tree

The file tree of the finished project looks like this.

```[tree]
.
├── cmd/
│   └── main.go            where we write code that uses the tls13 package
├── go.mod
├── common.go              constants (ContentType, HandshakeType, etc.)
├── bytes.go               helpers for reading and writing byte sequences
├── record.go              TLSPlaintext / TLSCiphertext
├── handshake.go           common part of Handshake messages
├── extensions.go          extensions attached to ClientHello
├── client_hello.go        ClientHello
├── server_hello.go        ServerHello
├── key_schedule.go        key derivation with HKDF
├── aead.go                AES-GCM initialization
├── record_protection.go   record encryption and decryption
├── certificate.go         Certificate / CertificateVerify and their verification
├── alert.go               Alert
├── handshake_client.go    the handshake state machine
├── conn.go                Conn (reading and writing records and messages, Write / Read / Close)
└── client.go              Dial
```
