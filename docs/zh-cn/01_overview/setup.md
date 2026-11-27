# 环境搭建

本书使用Go实现TLS 1.3客户端。

## 安装Go

本书的代码可在Go 1.24及以上版本中运行。本书使用包含安全修复的Go 1.27.3。可以用以下命令安装。如果不使用包管理器，请按照[官方安装说明](https://go.dev/doc/install)使用安装程序进行安装。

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

## 确认版本

在终端（Windows下为PowerShell）中执行以下命令，如果显示`go1.24`及以上的版本，就准备就绪了。

```sh
$ go version
go version go1.27.3 darwin/arm64
```

## 创建项目

本书编写的代码全部放在一个Go模块中。创建项目用的目录，并在其中执行`go mod init`。

```sh
$ mkdir tls13
$ cd tls13
$ go mod init tls13
go: creating new go.mod: module tls13
```

生成`go.mod`后，模块就准备好了。之后各页中出现的命令全部在这个目录中执行。

## 代码格式化与import整理

本书有时会在向现有文件添加代码的片段中省略`import`的变更。使用Go的扩展后，保存时会自动进行代码格式化和import整理，建议事先配置好。

使用VS Code时，请安装[Go扩展（`golang.go`）](https://marketplace.visualstudio.com/items?itemName=golang.Go)。使用其他编辑器时，请参考Go官方语言服务器[gopls的文档](https://go.dev/gopls/)，将其设置为保存时进行代码格式化和import整理。

## 确认运行

确认Go能够运行。可执行文件的入口点放在`cmd/`目录中，因此创建`cmd/main.go`。

::: code-group

```go [cmd/main.go]
package main

import "fmt"

func main() {
	fmt.Println("Hello, TLS!")
}
```

:::

在项目的目录中运行。

```sh
$ go run ./cmd
Hello, TLS!
```

显示`Hello, TLS!`即表示环境搭建完成。此时的目录结构如下。

```[tree]
.
├── cmd/
│   └── main.go
└── go.mod
```
