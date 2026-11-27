# 实现流程

## 目标形态

本书将TLS 1.3客户端实现为一个Go模块。在根目录放置`tls13`包，把与TLS相关的处理全部集中到这个包中。

本书的目标是做成与Go标准的`crypto/tls`一样的包：使用者无需关心复杂的TLS处理，只需用`Dial`连接目标即可建立TLS连接，之后只需调用`Write`和`Read`就能进行加密通信。
`Dial`返回的`Conn`满足`io.Writer`和`io.Reader`，因此可以直接传给`fmt.Fprintf`和`io.Copy`。

::: code-group

```go [使用包时的示意]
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

完成后的库对外公开的只有`Dial`函数、`Config`结构体以及`Dial`返回的`Conn`。其他的类型、函数和常量都使用以小写字母开头的名称，封闭在包的内部。

不过，本书在实现过程中需要从`cmd/main.go`确认运行情况，因此只有用于确认运行的类型、函数和常量会暂时公开。所以在中途的代码中，有些名称是以大写字母开头的。暂时公开的内容将在[整理公开API](/zh-cn/07_finish/cleanup)一页中统一改为非公开。

## 最终的文件树

完成时的文件树如下所示。

```[tree]
.
├── cmd/
│   └── main.go            编写使用tls13包的代码的地方
├── go.mod
├── common.go              常量（ContentType、HandshakeType 等）
├── bytes.go               字节序列读写的辅助函数
├── record.go              TLSPlaintext / TLSCiphertext
├── handshake.go           Handshake消息的公共部分
├── extensions.go          附加在ClientHello上的扩展
├── client_hello.go        ClientHello
├── server_hello.go        ServerHello
├── key_schedule.go        基于HKDF的密钥派生
├── aead.go                AES-GCM的初始化
├── record_protection.go   记录的加密与解密
├── certificate.go         Certificate / CertificateVerify 及其验证
├── alert.go               Alert
├── handshake_client.go    握手的状态机
├── conn.go                Conn（记录和消息的读写，Write / Read / Close）
└── client.go              Dial
```
