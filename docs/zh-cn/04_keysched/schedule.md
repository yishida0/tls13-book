# HKDF与Key Schedule

在[第3章](/zh-cn/03_kex/hello)中，我们交换了ClientHello和ServerHello，并通过X25519密钥交换计算出了与服务器相同的32字节共享秘密。

第4章将以这个共享秘密为基础，派生出用于加密通信的密钥。为此要用到的是HKDF和Key Schedule。HKDF是从密钥材料派生出新密钥材料的函数，Key Schedule则规定了TLS 1.3以什么顺序使用HKDF、生成哪些密钥。本章将学习这些机制，并加以实现。

## 不能直接把共享秘密用作密钥的原因

把密钥交换得到的共享秘密直接用作AES的密钥，看起来似乎就能开始加密通信了。但是，直接把共享秘密用作密钥并不合适。主要是因为存在以下3个问题。

::: danger 问题1：输出存在偏差
密钥交换得到的共享秘密，是椭圆曲线上点的坐标等通过数学计算得到的值。因此，并不能保证所有比特串都以相同的概率出现。例如，X25519的输出用32字节表示小于2<sup>255</sup> − 19的值，因此最高位比特一定为0。要得到适合作为加密算法密钥的比特串，就必须考虑这种偏差。
:::

::: danger 问题2：密钥长度不匹配
共享秘密的长度由密钥交换方式决定，不一定与加密算法所需的密钥长度一致。例如，X25519的输出是32字节，而`TLS_AES_128_GCM_SHA256`中使用的AES密钥是16字节。换成别的加密算法，还可能需要其他长度的密钥。因此需要一种机制，从共享秘密生成符合用途的长度的密钥。
:::

::: danger 问题3：通信所需的密钥不止一个
一次密钥交换得到的共享秘密只有一个，但TLS会根据通信方向和阶段使用不同的密钥。例如，通信方向有“客户端到服务器”和“服务器到客户端”两种，阶段有“握手”和“应用数据”两种。仅这些组合就需要4种加密密钥。必须从一个共享秘密出发，安全地分别生成适合各个用途的密钥。
:::

此外，TLS在派生密钥时还会纳入握手的内容，使密钥不仅与密钥交换绑定，还与同通信对方协商的内容绑定。这样的处理仅靠共享秘密是无法实现的。

## KDF（Key Derivation Function：密钥派生函数）

这时要用到的就是KDF（Key Derivation Function：密钥派生函数）。KDF是从共享秘密等密钥材料，生成用于加密的密钥或用于下一次密钥派生的密钥材料的函数。

TLS 1.3使用HKDF（HMAC-based Extract-and-Expand Key Derivation Function）作为KDF。使用HKDF，就能从一个共享秘密按用途派生出所需长度的密钥材料。

## HKDF（HMAC-based Extract-and-Expand Key Derivation Function）

HKDF是[RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869)中定义的密钥派生函数。它以HMAC这种利用哈希函数的消息认证码机制为基础。

HKDF的处理分为HKDF-Extract和HKDF-Expand两个阶段。Extract消除输入的偏差，生成伪随机密钥；Expand再从中取出所需长度的密钥材料。

### HKDF-Extract

HKDF-Extract是从共享秘密等输入，生成在密码学上易于处理的伪随机密钥（PRK：Pseudorandom Key）的处理。

密钥交换得到的共享秘密即使是足够难以预测的值，作为比特串也不一定是均匀分布的。HKDF-Extract的作用是把输入中包含的不可预测性，汇聚到固定长度的伪随机密钥中。这一处理称为Extract（提取）。不过，它并不会凭空产生原始输入中没有的不可预测性。

$$
\mathrm{PRK} = \text{HKDF-Extract}(\mathit{salt}, \mathrm{IKM})
$$

<p class="math-note"><span>salt：可省略的值</span><span>IKM：密钥材料（本书中为共享秘密等）</span><span>PRK：伪随机密钥</span></p>

### HKDF-Expand

HKDF-Expand是从Extract生成的PRK，派生出所需长度的密钥材料的处理。

`info`传入区分密钥用途的信息，`L`指定所需的字节数。这样，即使是同一个PRK，也能按“客户端发送用”“服务器发送用”等用途生成不同的密钥材料。由于是扩展到所需的长度，所以称为Expand（扩展）。

$$
\mathrm{OKM} = \text{HKDF-Expand}(\mathrm{PRK}, \mathit{info}, L)
$$

<p class="math-note"><span>info：区分用途的信息</span><span>L：取出的字节数</span><span>OKM：派生出的密钥材料</span></p>

## HKDF-Expand-Label与Derive-Secret

TLS 1.3除了HKDF-Extract和HKDF-Expand之外，还使用TLS 1.3专用的HKDF-Expand-Label和Derive-Secret这两个函数。HKDF-Expand-Label和Derive-Secret是把传给HKDF-Expand的信息整理成TLS 1.3规定格式的函数。

[RFC 9846 §7.1](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)中的定义如下。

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
> 来源：[RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

HKDF-Expand-Label在`Label`前面加上`tls13 `，与`Context`和输出长度一起汇总成名为`HkdfLabel`的结构，传给HKDF-Expand。这样就能区分派生的是哪种用途的密钥材料。

Derive-Secret是在HKDF-Expand-Label的`Context`中指定握手消息哈希值（Transcript Hash）的函数。也就是说，密钥材料的派生可以反映此前交换的握手消息的内容。Transcript Hash稍后说明。

## Key Schedule

Key Schedule（密钥调度）规定了以什么顺序、以什么为材料调用HKDF-Extract和Derive-Secret。在TLS 1.3中，这一流程被规定为一棵派生树。

### 派生树的全貌

RFC 9846用下图展示了Key Schedule的全貌。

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
> 来源：[RFC 9846 §7.1 Key Schedule](https://datatracker.ietf.org/doc/html/rfc9846#section-7.1)

RFC 9846的图中，处理从上往下进行。各级的HKDF-Extract把来自上方的值作为salt、来自左侧的值作为IKM传入。向右延伸的分支，是从该级的秘密派生出各用途秘密的处理。`Derive-Secret(., ...)`中的`.`代表位于分支起点的秘密。

本书不使用PSK，因此不使用从Early Secret向右延伸的分支。只抽取需要的路径，就得到图1。

```mermaid
flowchart TD
    Z1[/"32字节的零"/] -->|"salt"| X1["HKDF-Extract"]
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
    Z2[/"32字节的零"/] -->|"IKM"| X3
    X3 --> MS[/"Main Secret"/]
    MS --> DCA["Derive-Secret(.,<br/>#quot;c ap traffic#quot;,<br/>ClientHello...server Finished)"]
    DCA --> CATS[/"client_application_<br/>traffic_secret_0"/]
    MS --> DSA["Derive-Secret(.,<br/>#quot;s ap traffic#quot;,<br/>ClientHello...server Finished)"]
    DSA --> SATS[/"server_application_<br/>traffic_secret_0"/]

&#x20;   classDef traffic fill:#fde2b8,stroke:#d08a2c
&#x20;   class CHTS,SHTS,CATS,SATS traffic
```

*本书使用的Key Schedule路径*

图1中着色的4个，就是本书要派生的traffic secret。

不使用PSK时，第一次HKDF-Extract的salt和IKM都传入零。因此，Early Secret每次都是相同的值，派生下一个Handshake Secret时使用的salt也是固定的。另一方面，IKM传入的是密钥交换计算出的共享秘密，因此Handshake Secret在每次连接时都是不同的值。

### traffic secret

traffic secret是用于派生加密通信所用的对称密钥和IV（初始化向量）的秘密值。traffic secret本身并不会直接用作AES的密钥。

本书根据通信方向和阶段，派生表1中的4种traffic secret。

| 秘密 | 用途 |
|---|---|
| `client_handshake_traffic_secret` | 握手后半段的客户端→服务器 |
| `server_handshake_traffic_secret` | 握手后半段的服务器→客户端 |
| `client_application_traffic_secret_0` | 应用数据的客户端→服务器 |
| `server_application_traffic_secret_0` | 应用数据的服务器→客户端 |

*本书使用的4个traffic secret*

### Transcript Hash

图1的分支中，像`Derive-Secret(., "c hs traffic", ClientHello...ServerHello)`这样，在标签之外还指定了握手消息的范围。把这个范围内的消息连接起来并计算哈希得到的值，就是Transcript Hash。

$$
\text{Transcript-Hash} = \text{SHA-256}(\text{ClientHello} \parallel \text{ServerHello} \parallel \cdots)
$$

哈希的对象包含各握手消息的类型和长度，但不包含TLS记录的头部。本书使用的`TLS_AES_128_GCM_SHA256`以SHA-256作为哈希函数。

把Transcript Hash纳入密钥派生后，派生出的秘密不仅与共享秘密绑定，还与实际交换的握手消息绑定。如果消息在途中被篡改，导致客户端和服务器所认知的内容不一致，那么派生出的秘密以及后续的验证结果也会不一致。这一机制在检测握手篡改方面发挥着重要作用。
