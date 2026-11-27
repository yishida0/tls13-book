# HKDF與Key Schedule

在[第3章](/zh-tw/03_kex/hello)中，我們交換了ClientHello與ServerHello，並透過X25519金鑰交換計算出與伺服器相同的32位元組共享秘密。

第4章將以這個共享秘密為基礎，衍生出用於加密通訊的金鑰。為此使用的是HKDF與Key Schedule。HKDF是從金鑰材料衍生出新金鑰材料的函式，Key Schedule則規定了TLS 1.3以什麼順序使用HKDF、產生哪些金鑰。本章將學習這些機制並加以實作。

## 共享秘密無法直接作為金鑰的理由

把金鑰交換得到的共享秘密直接當作AES的金鑰，似乎就能開始加密通訊。然而，直接把共享秘密當作金鑰並不恰當。主要原因有以下3個問題。

::: danger 問題點1：輸出有偏差
金鑰交換得到的共享秘密，是橢圓曲線上點的座標等經由數學計算得到的值。因此，並不保證所有位元串都以相同機率出現。例如，X25519的輸出是以32位元組表示小於2<sup>255</sup> − 19的值，因此最高位元必定為0。要得到適合作為加密演算法金鑰的位元串，就必須考慮這類偏差。
:::

::: danger 問題點2：金鑰長度不符
共享秘密的長度由金鑰交換方式決定，不一定與加密演算法所需的金鑰長度一致。例如，X25519的輸出是32位元組，但`TLS_AES_128_GCM_SHA256`使用的AES金鑰是16位元組。其他加密演算法有時還需要不同長度的金鑰。因此需要一套從共享秘密產生符合用途長度之金鑰的機制。
:::

::: danger 問題點3：通訊所需的金鑰不只一把
一次金鑰交換得到的共享秘密只有一個，但TLS會依通訊方向與階段使用不同的金鑰。例如，通訊方向有「用戶端到伺服器」與「伺服器到用戶端」2種，階段有「交握」與「應用程式資料」2種。光是這些組合就需要4種加密金鑰。必須從一個共享秘密，安全地分別產生符合各用途的金鑰。
:::

此外，TLS在衍生金鑰時也會納入交握的內容，使金鑰不只與金鑰交換綁定，也與和通訊對象協商的內容綁定。這樣的處理僅靠共享秘密無法實現。

## KDF（Key Derivation Function：金鑰衍生函式）

因此要使用的是KDF（Key Derivation Function：金鑰衍生函式）。KDF是從共享秘密等金鑰材料，產生用於加密的金鑰，或用於下一次金鑰衍生之金鑰材料的函式。

TLS 1.3使用HKDF（HMAC-based Extract-and-Expand Key Derivation Function）作為KDF。使用HKDF，就能從一個共享秘密，依用途衍生出所需長度的金鑰材料。

## HKDF（HMAC-based Extract-and-Expand Key Derivation Function）

HKDF是[RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869)中定義的金鑰衍生函式。它以HMAC這種利用雜湊函式的訊息鑑別碼機制為基礎。

HKDF的處理分為HKDF-Extract與HKDF-Expand兩個階段。Extract會消除輸入的偏差，產生偽隨機金鑰；Expand則從中取出所需長度的金鑰材料。

### HKDF-Extract

HKDF-Extract是從共享秘密等輸入，產生在密碼學上易於處理的偽隨機金鑰（PRK：Pseudorandom Key）的處理。

金鑰交換得到的共享秘密，即使是足夠難以預測的值，作為位元串也不一定是均勻分布的。HKDF-Extract的作用是將輸入中所含的難以預測性，彙整成固定長度的偽隨機金鑰。這個處理稱為Extract（擷取）。不過，它並不會產生原本輸入中沒有的難以預測性。

$$
\mathrm{PRK} = \text{HKDF-Extract}(\mathit{salt}, \mathrm{IKM})
$$

<p class="math-note"><span>salt：可省略的值</span><span>IKM：金鑰的材料（本書中為共享秘密等）</span><span>PRK：偽隨機金鑰</span></p>

### HKDF-Expand

HKDF-Expand是從Extract產生的PRK，衍生出所需長度之金鑰材料的處理。

`info`傳入區分金鑰用途的資訊，`L`指定所需的位元組數。如此一來，即使來自同一個PRK，也能依「用戶端傳送用」「伺服器傳送用」等用途產生不同的金鑰材料。由於是展開成所需的長度，因此稱為Expand（展開）。

$$
\mathrm{OKM} = \text{HKDF-Expand}(\mathrm{PRK}, \mathit{info}, L)
$$

<p class="math-note"><span>info：區分用途的資訊</span><span>L：要取出的位元組數</span><span>OKM：衍生出的金鑰材料</span></p>

## HKDF-Expand-Label與Derive-Secret

TLS 1.3除了HKDF-Extract與HKDF-Expand之外，還會使用TLS 1.3專用的HKDF-Expand-Label與Derive-Secret函式。HKDF-Expand-Label與Derive-Secret是將傳給HKDF-Expand的資訊整理成TLS 1.3所規定格式的函式。

[RFC 9846 §7.1](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)中的定義如下。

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
> 來源：[RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label會在`Label`的開頭加上`tls13 `，與`Context`及輸出長度一起整理成名為`HkdfLabel`的結構，再傳給HKDF-Expand。如此一來，就能區分要衍生的是哪種用途的金鑰材料。

Derive-Secret是將交握訊息的雜湊值（Transcript Hash）指定為HKDF-Expand-Label之`Context`的函式。也就是說，金鑰材料的衍生能夠反映到目前為止交換過的交握訊息內容。Transcript Hash稍後會說明。

## Key Schedule

Key Schedule（金鑰排程）規定了以什麼順序、以什麼為材料呼叫HKDF-Extract與Derive-Secret。在TLS 1.3中，這個流程被規定為一棵衍生樹。

### 衍生樹的全貌

RFC 9846以下圖呈現整個Key Schedule。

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
> 來源：[RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

RFC 9846的圖中，處理由上往下進行。各段的HKDF-Extract會以來自上方的值作為salt、來自左方的值作為IKM。向右延伸的分支，是從該段的秘密衍生出各用途之秘密的處理。`Derive-Secret(., ...)`的`.`會填入分支起點的秘密。

本書不使用PSK，因此不會用到從Early Secret向右延伸的分支。只擷取所需的路徑，就如圖1所示。

```mermaid
flowchart TD
    Z1[/"32位元組的零"/] -->|"salt"| X1["HKDF-Extract"]
    Z1 -->|"IKM"| X1
    X1 --> ES[/"Early Secret"/]
    ES --> DD1["Derive-Secret(.,<br/>#quot;derived#quot;, #quot;#quot;)"]
    DD1 --> D1[/"salt"/]
    D1 -->|"salt"| X2["HKDF-Extract"]
    DHE[/"ECDHE的共享秘密"/] -->|"IKM"| X2
    X2 --> HS[/"Handshake Secret"/]
    HS --> DC["Derive-Secret(.,<br/>#quot;c hs traffic#quot;,<br/>ClientHello...ServerHello)"]
    DC --> CHTS[/"client_handshake_<br/>traffic_secret"/]
    HS --> DS["Derive-Secret(.,<br/>#quot;s hs traffic#quot;,<br/>ClientHello...ServerHello)"]
    DS --> SHTS[/"server_handshake_<br/>traffic_secret"/]
    HS --> DD2["Derive-Secret(.,<br/>#quot;derived#quot;, #quot;#quot;)"]
    DD2 --> D2[/"salt"/]
    D2 -->|"salt"| X3["HKDF-Extract"]
    Z2[/"32位元組的零"/] -->|"IKM"| X3
    X3 --> MS[/"Main Secret"/]
    MS --> DCA["Derive-Secret(.,<br/>#quot;c ap traffic#quot;,<br/>ClientHello...server Finished)"]
    DCA --> CATS[/"client_application_<br/>traffic_secret_0"/]
    MS --> DSA["Derive-Secret(.,<br/>#quot;s ap traffic#quot;,<br/>ClientHello...server Finished)"]
    DSA --> SATS[/"server_application_<br/>traffic_secret_0"/]

&#x20;   classDef traffic fill:#fde2b8,stroke:#d08a2c
&#x20;   class CHTS,SHTS,CATS,SATS traffic
```

*本書使用的Key Schedule路徑*

圖1中上色的4個，就是本書要衍生的traffic secret。

不使用PSK時，第一個HKDF-Extract的salt與IKM都傳入零。因此，Early Secret每次都是相同的值，衍生下一個Handshake Secret時的salt也是固定的。另一方面，IKM傳入的是金鑰交換計算出的共享秘密，因此Handshake Secret在每次連線時都是不同的值。

### traffic secret

traffic secret是用來衍生加密通訊所用之對稱金鑰與IV（初始化向量）的秘密值。traffic secret本身並不會直接作為AES的金鑰使用。

本書會依通訊方向與階段，衍生出表1的4種traffic secret。

| 秘密 | 用途 |
|---|---|
| `client_handshake_traffic_secret` | 交握後半段的用戶端→伺服器 |
| `server_handshake_traffic_secret` | 交握後半段的伺服器→用戶端 |
| `client_application_traffic_secret_0` | 應用程式資料的用戶端→伺服器 |
| `server_application_traffic_secret_0` | 應用程式資料的伺服器→用戶端 |

*本書使用的4個traffic secret*

### Transcript Hash

圖1的分支中，像`Derive-Secret(., "c hs traffic", ClientHello...ServerHello)`這樣，與標籤一起指定了交握訊息的範圍。將這個範圍內的訊息串接後計算雜湊得到的值，就是Transcript Hash。

$$
\text{Transcript-Hash} = \text{SHA-256}(\text{ClientHello} \parallel \text{ServerHello} \parallel \cdots)
$$

雜湊的對象包含各交握訊息的種別與長度，但不包含TLS記錄的標頭。本書使用的`TLS_AES_128_GCM_SHA256`以SHA-256作為雜湊函式。

將Transcript Hash納入金鑰衍生，衍生出的秘密就不只與共享秘密綁定，也與實際交換的交握訊息綁定。若訊息在途中遭到竄改，使用戶端與伺服器所認知的內容不一致，衍生出的秘密與後續的驗證結果也會不一致。這個機制在偵測交握遭竄改這件事上扮演重要的角色。
