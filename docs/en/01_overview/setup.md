# Setup

In this book, we implement a TLS 1.3 client in Go.

## Installing Go

The code in this book works with Go 1.24 or later. This book uses Go 1.27.3, which includes security fixes. You can install it with the following commands. If you do not use a package manager, follow the [official installation instructions](https://go.dev/doc/install) and use the installer.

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

## Checking the Version

Run the following in a terminal (PowerShell on Windows). If it shows `go1.24` or later, you are ready.

```sh
$ go version
go version go1.27.3 darwin/arm64
```

## Creating the Project

All the code we write in this book goes into a single Go module. Create a directory for the project and run `go mod init` inside it.

```sh
$ mkdir tls13
$ cd tls13
$ go mod init tls13
go: creating new go.mod: module tls13
```

Once `go.mod` has been created, the module is ready. Run all the commands that appear on later pages inside this directory.

## Formatting Code and Organizing Imports

In this book, snippets that add code to an existing file sometimes omit the changes to `import`. With a Go extension, your editor formats the code and organizes the imports automatically on save, so we recommend setting this up in advance.

If you use VS Code, install the [Go extension (`golang.go`)](https://marketplace.visualstudio.com/items?itemName=golang.Go). If you use another editor, refer to the [gopls documentation](https://go.dev/gopls/) for Go's official language server and configure your editor to format code and organize imports on save.

## Checking That It Works

Check that Go works. We put the entry point of the executable in the `cmd/` directory, so create `cmd/main.go`.

::: code-group

```go [cmd/main.go]
package main

import "fmt"

func main() {
	fmt.Println("Hello, TLS!")
}
```

:::

Run it in the project directory.

```sh
$ go run ./cmd
Hello, TLS!
```

If `Hello, TLS!` is printed, the setup is complete. At this point, the directory structure is as follows.

```[tree]
.
├── cmd/
│   └── main.go
└── go.mod
```
