# 環境建置

本書使用Go來實作TLS 1.3用戶端。

## 安裝Go

本書的程式碼可在Go 1.24以上的版本執行。本書使用包含安全性修正的Go 1.27.3。可以用以下指令安裝。若不使用套件管理工具，請依照[官方安裝說明](https://go.dev/doc/install)使用安裝程式。

::: code-group

```powershell [Windows]
winget install GoLang.Go
```

```sh [macOS]
brew install go
```

```sh [Linux]
curl -LO https://go.dev/dl/go1.27.3.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.27.3.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> $HOME/.profile
source $HOME/.profile
```

:::

## 確認版本

在終端機（Windows為PowerShell）中執行以下指令，若顯示`go1.24`以上的版本，就準備完成了。

```sh
$ go version
go version go1.27.3 darwin/arm64
```

## 建立專案

本書撰寫的程式碼全部放在一個Go模組中。建立專案用的目錄，並在其中執行`go mod init`。

```sh
$ mkdir tls13
$ cd tls13
$ go mod init tls13
go: creating new go.mod: module tls13
```

產生`go.mod`後，模組就準備完成了。之後各頁出現的指令，全部都在這個目錄中執行。

## 程式碼格式化與import整理

本書在為既有檔案新增程式碼的片段中，有時會省略`import`的變更。使用Go的擴充功能，存檔時就會自動進行程式碼格式化與import整理，因此建議事先設定好。

使用VS Code時，請安裝[Go擴充功能（`golang.go`）](https://marketplace.visualstudio.com/items?itemName=golang.Go)。使用其他編輯器時，請參考Go官方語言伺服器[gopls的文件](https://go.dev/gopls/)，設定為存檔時進行程式碼格式化與import整理。

## 確認運作

確認Go能夠正常運作。執行檔的進入點放在`cmd/`目錄中，因此建立`cmd/main.go`。

::: code-group

```go [cmd/main.go]
package main

import "fmt"

func main() {
	fmt.Println("Hello, TLS!")
}
```

:::

在專案目錄中執行。

```sh
$ go run ./cmd
Hello, TLS!
```

若顯示`Hello, TLS!`，環境建置就完成了。此時的目錄結構如下。

```[tree]
.
├── cmd/
│   └── main.go
└── go.mod
```
