# 實作流程

## 目標樣貌

本書將TLS 1.3用戶端實作成一個Go模組。在根目錄放置`tls13`套件，所有與TLS相關的處理都集中在這個套件中。

我們的目標是做出一個套件：就像Go標準的`crypto/tls`一樣，不必在意複雜的TLS處理，只要以`Dial`連線到目標就能建立TLS連線，之後只要呼叫`Write`或`Read`就能進行加密通訊。
`Dial`回傳的`Conn`滿足`io.Writer`與`io.Reader`，因此可以直接傳給`fmt.Fprintf`或`io.Copy`。

::: code-group

```go [使用套件時的示意]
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

完成後的函式庫只公開`Dial`函式、`Config`結構體，以及`Dial`回傳的`Conn`。其他的型別、函式與常數，全部以小寫字母開頭命名，封裝在套件內部。

不過，本書在實作過程中會從`cmd/main.go`確認運作，因此只有用來確認運作的型別、函式與常數會暫時公開。所以在中途的程式碼中，有些名稱是以大寫字母開頭。暫時公開的項目，會在[整理公開API](/zh-tw/07_finish/cleanup)這一頁統一改為不公開。

## 最終的檔案樹

完成時的檔案樹如下。

```[tree]
.
├── cmd/
│   └── main.go            撰寫使用tls13套件之程式碼的地方
├── go.mod
├── common.go              常數（ContentType、HandshakeType 等）
├── bytes.go               讀寫位元組序列的輔助函式
├── record.go              TLSPlaintext / TLSCiphertext
├── handshake.go           Handshake訊息的共通部分
├── extensions.go          附加在ClientHello上的擴充
├── client_hello.go        ClientHello
├── server_hello.go        ServerHello
├── key_schedule.go        以HKDF進行金鑰衍生
├── aead.go                AES-GCM的初始化
├── record_protection.go   記錄的加密與解密
├── certificate.go         Certificate / CertificateVerify 及其驗證
├── alert.go               Alert
├── handshake_client.go    交握的狀態機
├── conn.go                Conn（記錄與訊息的讀寫、Write / Read / Close）
└── client.go              Dial
```
