# 개발 환경 구축

이 책에서는 Go를 사용해 TLS 1.3 클라이언트를 구현합니다.

## Go 설치

이 책의 코드는 Go 1.24 이상에서 동작합니다. 이 책에서는 보안 수정이 포함된 Go 1.27.3을 사용합니다. 다음 명령으로 설치할 수 있습니다. 패키지 매니저를 사용하지 않는 경우에는 [공식 설치 안내](https://go.dev/doc/install)에 따라 설치 프로그램을 이용합니다.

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

## 버전 확인

터미널(Windows는 PowerShell)에서 다음을 실행해 `go1.24` 이상이 표시되면 준비가 끝난 것입니다.

```sh
$ go version
go version go1.27.3 darwin/arm64
```

## 프로젝트 만들기

이 책에서 작성하는 코드는 모두 하나의 Go 모듈에 넣습니다. 프로젝트용 디렉터리를 만들고, 그 안에서 `go mod init`을 실행합니다.

```sh
$ mkdir tls13
$ cd tls13
$ go mod init tls13
go: creating new go.mod: module tls13
```

`go.mod`가 생성되면 모듈 준비가 끝난 것입니다. 이후 페이지에 나오는 명령은 모두 이 디렉터리 안에서 실행합니다.

## 코드 포맷과 import 정리

이 책에서는 기존 파일에 코드를 추가하는 코드 조각에서 `import`의 변경을 생략하는 경우가 있습니다. Go 확장 기능을 사용하면 저장할 때 코드 포맷과 import 정리가 자동으로 이루어지므로, 미리 설정해 두는 것을 추천합니다.

VS Code를 사용하는 경우에는 [Go 확장(`golang.go`)](https://marketplace.visualstudio.com/items?itemName=golang.Go)을 설치하십시오. 다른 에디터를 사용하는 경우에는 Go의 공식 언어 서버인 [gopls 문서](https://go.dev/gopls/)를 참고해, 저장할 때 코드 포맷과 import 정리가 이루어지도록 설정하십시오.

## 동작 확인

Go가 동작하는지 확인합니다. 실행 파일의 엔트리 포인트는 `cmd/` 디렉터리에 두므로 `cmd/main.go`를 만듭니다.

::: code-group

```go [cmd/main.go]
package main

import "fmt"

func main() {
	fmt.Println("Hello, TLS!")
}
```

:::

프로젝트 디렉터리에서 실행합니다.

```sh
$ go run ./cmd
Hello, TLS!
```

`Hello, TLS!`가 표시되면 개발 환경 구축이 끝난 것입니다. 이 시점의 디렉터리 구성은 다음과 같습니다.

```[tree]
.
├── cmd/
│   └── main.go
└── go.mod
```
