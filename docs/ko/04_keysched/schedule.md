# HKDF와 Key Schedule

[제3장](/ko/03_kex/hello)에서는 ClientHello와 ServerHello를 교환하고, X25519를 이용한 키 교환으로 서버와 같은 32바이트의 공유 비밀을 계산했습니다.

제4장에서는 이 공유 비밀을 바탕으로 통신 암호화에 사용할 키를 유도합니다. 이를 위해 사용하는 것이 HKDF와 Key Schedule입니다. HKDF는 키 재료로부터 새로운 키 재료를 유도하는 함수이고, Key Schedule은 TLS 1.3이 HKDF를 어떤 순서로 사용해 어떤 키를 만들지를 정한 것입니다. 이 장에서는 이러한 구조를 배우고 구현해 나갑니다.

## 공유 비밀을 그대로 키로 쓸 수 없는 이유

키 교환으로 얻은 공유 비밀을 그대로 AES의 키로 쓰면 암호화 통신을 시작할 수 있을 것처럼 보입니다. 하지만 공유 비밀을 그대로 키로 사용하는 것은 적절하지 않습니다. 주로 다음 세 가지 문제가 있기 때문입니다.

::: danger 문제점 1: 출력에 편향이 있다
키 교환으로 얻는 공유 비밀은 타원 곡선 위의 점의 좌표 등, 수학적인 계산으로 얻는 값입니다. 그래서 모든 비트열이 같은 확률로 나타난다고 할 수 없습니다. 예를 들어 X25519의 출력은 2<sup>255</sup> − 19 미만의 값을 32바이트로 나타내기 때문에 최상위 비트는 반드시 0이 됩니다. 암호 알고리즘의 키로 적합한 비트열을 얻으려면 이러한 편향을 고려해야 합니다.
:::

::: danger 문제점 2: 키 길이가 맞지 않는다
공유 비밀의 길이는 키 교환 방식에 따라 정해지며, 암호 알고리즘이 필요로 하는 키 길이와 일치한다고 할 수 없습니다. 예를 들어 X25519의 출력은 32바이트이지만, `TLS_AES_128_GCM_SHA256`에서 사용하는 AES의 키는 16바이트입니다. 다른 암호 알고리즘에서는 또 다른 길이의 키가 필요할 수도 있습니다. 공유 비밀로부터 용도에 맞는 길이의 키를 생성하는 구조가 필요합니다.
:::

::: danger 문제점 3: 통신에 필요한 키가 하나가 아니다
한 번의 키 교환으로 얻는 공유 비밀은 하나이지만, TLS에서는 통신 방향이나 단계마다 서로 다른 키를 사용합니다. 예를 들어 통신 방향은 "클라이언트에서 서버로"와 "서버에서 클라이언트로"의 두 가지, 단계는 "핸드셰이크"와 "애플리케이션 데이터"의 두 가지입니다. 이 조합만으로도 네 종류의 암호 키가 필요합니다. 하나의 공유 비밀로부터 각 용도에 맞는 키를 안전하게 나누어 만들어야 합니다.
:::

게다가 TLS에서는 키 유도에 핸드셰이크의 내용도 포함시켜, 키를 키 교환뿐만 아니라 통신 상대와 협상한 내용에도 결부시킵니다. 이러한 처리는 공유 비밀만으로는 실현할 수 없습니다.

## KDF(Key Derivation Function: 키 유도 함수)

그래서 사용하는 것이 KDF(Key Derivation Function: 키 유도 함수)입니다. KDF는 공유 비밀 등의 키 재료로부터 암호화에 사용할 키나, 다음 키 유도에 사용할 키 재료를 생성하기 위한 함수입니다.

TLS 1.3에서는 KDF로 HKDF(HMAC-based Extract-and-Expand Key Derivation Function)를 사용합니다. HKDF를 사용하면 하나의 공유 비밀로부터 필요한 길이의 키 재료를 용도별로 유도할 수 있습니다.

## HKDF(HMAC-based Extract-and-Expand Key Derivation Function)

HKDF는 [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869)에서 정의된 키 유도 함수입니다. HMAC이라는, 해시 함수를 이용한 메시지 인증 코드의 구조를 토대로 하고 있습니다.

HKDF의 처리는 HKDF-Extract와 HKDF-Expand의 2단계로 나뉩니다. Extract에서 입력의 편향을 고르게 하여 의사 난수 키를 만들고, Expand에서 그 키로부터 필요한 길이의 키 재료를 꺼냅니다.

### HKDF-Extract

HKDF-Extract는 공유 비밀 등의 입력으로부터 암호학적으로 다루기 쉬운 의사 난수 키(PRK: Pseudorandom Key)를 생성하는 처리입니다.

키 교환으로 얻는 공유 비밀은 충분히 예측하기 어려운 값이라 하더라도, 비트열로서 균일하게 분포한다고 할 수 없습니다. HKDF-Extract는 입력에 포함된 예측 불가능성을 고정 길이의 의사 난수 키로 모으는 역할을 합니다. 이 처리를 Extract(추출)라고 부릅니다. 단, 원래 입력에 없는 예측 불가능성을 새로 만들어 내는 것은 아닙니다.

$$
\mathrm{PRK} = \text{HKDF-Extract}(\mathit{salt}, \mathrm{IKM})
$$

<p class="math-note"><span>salt: 생략 가능한 값</span><span>IKM: 키 재료(이 책에서는 공유 비밀 등)</span><span>PRK: 의사 난수 키</span></p>

### HKDF-Expand

HKDF-Expand는 Extract에서 생성한 PRK로부터 필요한 길이의 키 재료를 유도하는 처리입니다.

`info`에는 키의 용도를 구별하는 정보를 넘기고, `L`에는 필요한 바이트 수를 지정합니다. 이렇게 하면 같은 PRK로부터도 "클라이언트 송신용", "서버 송신용"과 같이 용도마다 서로 다른 키 재료를 만들 수 있습니다. 필요한 길이로 늘린다는 뜻에서 Expand(확장)라고 부릅니다.

$$
\mathrm{OKM} = \text{HKDF-Expand}(\mathrm{PRK}, \mathit{info}, L)
$$

<p class="math-note"><span>info: 용도를 구별하는 정보</span><span>L: 꺼낼 바이트 수</span><span>OKM: 유도한 키 재료</span></p>

## HKDF-Expand-Label과 Derive-Secret

TLS 1.3에서는 HKDF-Extract와 HKDF-Expand에 더해, TLS 1.3용인 HKDF-Expand-Label과 Derive-Secret이라는 함수를 사용합니다. HKDF-Expand-Label과 Derive-Secret은 HKDF-Expand에 넘길 정보를 TLS 1.3에서 정한 형식으로 정리하기 위한 함수입니다.

[RFC 9846 §7.1](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)에서는 다음과 같이 정의되어 있습니다.

> ```c
> HKDF-Expand-Label(Secret, Label, Context, Length) =
>     HKDF-Expand(Secret, HkdfLabel, Length)
>
> Where HkdfLabel is specified as:
>
> struct {
>     uint16 length = Length;
>     opaque label<7..255> = "tls13 " + Label;
>     opaque context<0..255> = Context;
> } HkdfLabel;
>
> Derive-Secret(Secret, Label, Messages) =
>     HKDF-Expand-Label(Secret, Label,
>                       Transcript-Hash(Messages), Hash.length)
> ```
>
> 출처: [RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label은 `Label`의 앞에 `tls13 `을 붙이고, `Context`나 출력 길이와 함께 `HkdfLabel`이라는 구조로 묶어 HKDF-Expand에 넘깁니다. 이렇게 하면 어떤 용도의 키 재료를 유도하는지 구별할 수 있습니다.

Derive-Secret은 HKDF-Expand-Label의 `Context`에 핸드셰이크 메시지의 해시값(Transcript Hash)을 지정하는 함수입니다. 즉, 키 재료를 유도할 때 그때까지 교환한 핸드셰이크 메시지의 내용을 반영할 수 있습니다. Transcript Hash에 대해서는 뒤에서 설명합니다.

## Key Schedule

Key Schedule(키 스케줄)은 HKDF-Extract나 Derive-Secret을 어떤 순서로, 무엇을 재료로 하여 호출할지를 정한 것입니다. TLS 1.3에서는 그 흐름이 하나의 유도 트리로 규정되어 있습니다.

### 유도 트리의 전체 모습

RFC 9846에서는 Key Schedule 전체를 다음 그림으로 나타내고 있습니다.

> ```
>                  0
>                  |
>                  v
>      PSK -->  HKDF-Extract = Early Secret
>                  |
>                  +-----> Derive-Secret(.,
>                  |                     "ext binder" |
>                  |                     "res binder",
>                  |                     "")
>                  |              = binder_key
>                  |
>                  +-----> Derive-Secret(., "c e traffic",
>                  |                     ClientHello)
>                  |              = client_early_traffic_secret
>                  |
>                  +-----> Derive-Secret(., "e exp master",
>                  |                     ClientHello)
>                  |              = early_exporter_secret
>                  v
>             Derive-Secret(., "derived", "")
>                  |
>   asymmetric     v
>    shared --> HKDF-Extract = Handshake Secret
>    secret        |
>                  +-----> Derive-Secret(., "c hs traffic",
>                  |                     ClientHello...ServerHello)
>                  |              = client_handshake_traffic_secret
>                  |
>                  +-----> Derive-Secret(., "s hs traffic",
>                  |                     ClientHello...ServerHello)
>                  |              = server_handshake_traffic_secret
>                  v
>             Derive-Secret(., "derived", "")
>                  |
>                  v
>         0 --> HKDF-Extract = Main Secret
>                  |
>                  +-----> Derive-Secret(., "c ap traffic",
>                  |                     ClientHello...server Finished)
>                  |              = client_application_traffic_secret_0
>                  |
>                  +-----> Derive-Secret(., "s ap traffic",
>                  |                     ClientHello...server Finished)
>                  |              = server_application_traffic_secret_0
>                  |
>                  +-----> Derive-Secret(., "exp master",
>                  |                     ClientHello...server Finished)
>                  |              = exporter_secret
>                  |
>                  +-----> Derive-Secret(., "res master",
>                                        ClientHello...client Finished)
>                                 = resumption_secret
> ```
>
> 출처: [RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

RFC 9846의 그림은 위에서 아래로 처리가 진행됩니다. 각 단계의 HKDF-Extract에는 위에서 오는 값을 salt로, 왼쪽에서 오는 값을 IKM으로 넘깁니다. 오른쪽으로 뻗는 가지는 그 단계의 비밀로부터 용도별 비밀을 유도하는 처리입니다. `Derive-Secret(., ...)`의 `.`에는 가지가 갈라지는 지점에 있는 비밀이 들어갑니다.

이 책에서는 PSK를 사용하지 않으므로 Early Secret에서 오른쪽으로 뻗는 가지는 사용하지 않습니다. 필요한 경로만 뽑아 보면 그림 1과 같습니다.

```mermaid
flowchart TD
    Z1[/"32바이트의 0"/] -->|"salt"| X1["HKDF-Extract"]
    Z1 -->|"IKM"| X1
    X1 --> ES[/"Early Secret"/]
    ES --> DD1["Derive-Secret(.,<br/>#quot;derived#quot;, #quot;#quot;)"]
    DD1 --> D1[/"salt"/]
    D1 -->|"salt"| X2["HKDF-Extract"]
    DHE[/"ECDHE의 공유 비밀"/] -->|"IKM"| X2
    X2 --> HS[/"Handshake Secret"/]
    HS --> DC["Derive-Secret(.,<br/>#quot;c hs traffic#quot;,<br/>ClientHello...ServerHello)"]
    DC --> CHTS[/"client_handshake_<br/>traffic_secret"/]
    HS --> DS["Derive-Secret(.,<br/>#quot;s hs traffic#quot;,<br/>ClientHello...ServerHello)"]
    DS --> SHTS[/"server_handshake_<br/>traffic_secret"/]
    HS --> DD2["Derive-Secret(.,<br/>#quot;derived#quot;, #quot;#quot;)"]
    DD2 --> D2[/"salt"/]
    D2 -->|"salt"| X3["HKDF-Extract"]
    Z2[/"32바이트의 0"/] -->|"IKM"| X3
    X3 --> MS[/"Main Secret"/]
    MS --> DCA["Derive-Secret(.,<br/>#quot;c ap traffic#quot;,<br/>ClientHello...server Finished)"]
    DCA --> CATS[/"client_application_<br/>traffic_secret_0"/]
    MS --> DSA["Derive-Secret(.,<br/>#quot;s ap traffic#quot;,<br/>ClientHello...server Finished)"]
    DSA --> SATS[/"server_application_<br/>traffic_secret_0"/]

&#x20;   classDef traffic fill:#fde2b8,stroke:#d08a2c
&#x20;   class CHTS,SHTS,CATS,SATS traffic
```

*이 책에서 사용하는 Key Schedule의 경로*

그림 1에서 색을 칠한 네 개가 이 책에서 유도하는 traffic secret입니다.

PSK를 사용하지 않는 경우, 첫 번째 HKDF-Extract에는 salt와 IKM 모두에 0을 넘깁니다. 그래서 Early Secret은 매번 같은 값이 되고, 다음 Handshake Secret을 유도할 때의 salt도 일정해집니다. 반면 IKM에는 키 교환으로 계산한 공유 비밀을 넘기므로 Handshake Secret은 연결마다 다른 값이 됩니다.

### traffic secret

traffic secret은 통신 암호화에 사용하는 대칭키나 IV(초기화 벡터)를 유도하기 위한 비밀 값입니다. traffic secret 자체를 그대로 AES의 키로 사용하는 것은 아닙니다.

이 책에서는 통신 방향과 단계에 따라 표 1의 네 종류의 traffic secret을 유도합니다.

| 비밀 | 용도 |
|---|---|
| `client_handshake_traffic_secret` | 핸드셰이크 후반의 클라이언트→서버 |
| `server_handshake_traffic_secret` | 핸드셰이크 후반의 서버→클라이언트 |
| `client_application_traffic_secret_0` | 애플리케이션 데이터의 클라이언트→서버 |
| `server_application_traffic_secret_0` | 애플리케이션 데이터의 서버→클라이언트 |

*이 책에서 사용하는 네 개의 traffic secret*

### Transcript Hash

그림 1의 가지에는 `Derive-Secret(., "c hs traffic", ClientHello...ServerHello)`처럼 레이블과 함께 핸드셰이크 메시지의 범위가 지정되어 있습니다. 이 범위의 메시지를 연결해 해시한 값이 Transcript Hash입니다.

$$
\text{Transcript-Hash} = \text{SHA-256}(\text{ClientHello} \parallel \text{ServerHello} \parallel \cdots)
$$

해시 대상에는 각 핸드셰이크 메시지의 종류와 길이를 포함하지만, TLS 레코드의 헤더는 포함하지 않습니다. 이 책에서 사용하는 `TLS_AES_128_GCM_SHA256`에서는 해시 함수로 SHA-256을 사용합니다.

Transcript Hash를 키 유도에 포함시키면, 유도되는 비밀은 공유 비밀뿐만 아니라 실제로 교환한 핸드셰이크 메시지에도 결부됩니다. 도중에 메시지가 변조되어 클라이언트와 서버가 인식하는 내용이 어긋나면, 유도하는 비밀이나 이후의 검증 결과도 일치하지 않게 됩니다. 이 구조는 핸드셰이크의 변조를 검출하는 데 중요한 역할을 합니다.
