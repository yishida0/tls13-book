# 专栏：伪随机数生成器

## 关于伪随机数生成器

PRNG（Pseudo-Random Number Generator：伪随机数生成器）是从称为种子的初始值出发，通过确定的计算生成看起来像随机数的数列的算法。NIST SP 800-22对PRNG的定义如下。

> A deterministic algorithm which, given a truly random binary sequence of length k, outputs a binary sequence of length l >> k which appears to be random. The input to the generator is called the seed, while the output is called a pseudorandom bit sequence.
> <br><br>
> 译）一种确定性算法，给定长度为k的真随机比特序列，输出长度为l（l >> k）、看起来是随机的比特序列。生成器的输入称为种子，输出称为伪随机比特序列。
>
> 来源：[NIST SP 800-22 Rev. 1a §1.2 Definitions](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=19)

是确定性算法，以及能从长度为k的种子输出长得多的长度为l的数列，这是PRNG的两个性质。

![放入相同种子的伪随机数生成器两次返回比种子更长的相同输出的情形](./img/3.svg)

*伪随机数生成器的两个性质*

这两个性质对流密码都不可或缺。相同的种子一定产生相同的数列，因此发送方和接收方能从相同的密钥生成相同的密钥流。能从短种子生成长数列，因此即使是16字节的密钥，也能生成与明文等长的密钥流，不必重复使用密钥。

表1是编程语言标准库中PRNG的例子。

| PRNG | 使用示例 |
|---|---|
| 线性同余法[^knuth1997] | Java的`java.util.Random` |
| 梅森旋转算法[^matsumoto1998] | Python的`random`模块 |
| xorshift128+[^vigna2017] | JavaScript引擎V8的`Math.random` |

*PRNG的例子*

## 关于密码学安全的伪随机数生成器

PRNG的输出即使看起来像随机数，也不一定能用于密码。表1中的PRNG都不是密码用途的。例如，在梅森旋转算法中，攻击者能从连续的624个输出恢复内部状态，并计算出之后的所有输出。在Go中，`math/rand`包也不是密码用途的，密码要使用`crypto/rand`包。

CSPRNG（Cryptographically Secure Pseudo-Random Number Generator：密码学安全的伪随机数生成器）是可用于密码的PRNG。表2是CSPRNG的例子。

| CSPRNG | 使用示例 |
|---|---|
| ChaCha20 | Linux的`getrandom`、OpenBSD的`arc4random` |
| NIST SP 800-90A中规定的生成器 | OpenSSL的`RAND_bytes` |
| AES-CTR | AES-GCM的密钥流 |

*CSPRNG的例子*

CSPRNG除了PRNG的两个性质之外，还具有以下两个性质。

### 1. 无法预测下一位

下一位检验[^yao1982]是检验知道输出前k位的攻击者能否预测第k+1位的检验。
CSPRNG的第一个性质是通过下一位检验。
通过下一位检验是指，如图2所示，对攻击者而言，不存在以高于1/2的概率猜中第k+1位是1还是0的现实方法。

![攻击者即使知道输出的前12位，也猜不中下一位的情形](./img/4.svg)

*下一位检验*

SP 800-22也要求用于密码的伪随机数无法预测下一个输出。

> Random and pseudorandom numbers generated for cryptographic applications should be unpredictable. In the case of PRNGs, if the seed is unknown, the next output number in the sequence should be unpredictable in spite of any knowledge of previous random numbers in the sequence. This property is known as forward unpredictability.
> <br><br>
> 译）为密码应用而生成的随机数和伪随机数应当是不可预测的。对于PRNG，如果种子未知，那么无论对数列中之前的随机数了解多少，数列的下一个输出都应当是不可预测的。这一性质称为前向不可预测性（forward unpredictability）。
>
> 来源：[NIST SP 800-22 Rev. 1a §1.1.2 Unpredictability](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=13)

在AES-GCM中，AES是生成密钥流的CSPRNG。AES-GCM的密钥流是用AES加密每次加1的计数器，再把输出连接起来得到的。

$$
\mathit{keystream} = \mathrm{AES}(\mathit{key}, \mathit{ctr}) \parallel \mathrm{AES}(\mathit{key}, \mathit{ctr}+1) \parallel \cdots
$$

<p class="math-note"><span>keystream：密钥流</span><span>key：密钥</span><span>ctr：每次加1的计数器</span></p>

目前尚未发现从AES的输出求出密钥或后续输出的现实方法。攻击者即使像推测HTTP响应开头那样推测出明文的一部分、得到密钥流的一部分，也无法预测其余的密钥流。

### 2. 能抵抗状态泄露扩展攻击

PRNG的输出是由内部状态计算出的值。内部状态在每次输出时变为下一个值。状态泄露扩展攻击[^kelsey1998]是攻击者以泄露的内部状态为线索求出其他输出的攻击。对状态泄露扩展攻击的抵抗有两种：保护泄露之前的输出，以及保护泄露之后的输出。

DRBG（Deterministic Random Bit Generator：确定性随机比特生成器）是NIST SP 800-90A为密码用途规定的PRNG。SP 800-90A中两种抵抗的定义如下。

> Backtracking resistance means that a compromise of the DRBG internal state has no effect on the security of prior outputs.
>
> （中略）
>
> Prediction resistance means that a compromise of the DRBG internal state has no effect on the security of future DRBG outputs.
> <br><br>
> 译）backtracking resistance是指，即使DRBG的内部状态遭到泄露，也不影响泄露之前的输出的安全性。（中略）prediction resistance是指，即使DRBG的内部状态遭到泄露，也不影响泄露之后的DRBG输出的安全性。
>
> 来源：[NIST SP 800-90A Rev. 1 §8.8 Prediction Resistance and Backtracking Resistance](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf#page=32)

图3是能抵抗状态泄露扩展攻击的PRNG的例子。内部状态的更新是无法逆向推算的计算，因此即使内部状态3泄露，攻击者也无法倒推求出输出1和输出2。攻击者能从内部状态3计算出输出3，但内部状态4是在内部状态3中混入难以预测的值得到的值，因此无法求出输出4及之后的输出。

![即使内部状态3泄露，也无法倒推求出输出1和输出2，也无法求出混入难以预测的值之后的输出4的情形](./img/5.svg)

*对状态泄露扩展攻击的抵抗*

操作系统的CSPRNG采用的机制是，把从硬件收集的难以预测的值不断混入内部状态。

在流密码中，密钥和计数器本身就是内部状态。内部状态泄露等同于密钥泄露，因此攻击者也能解密过去的密文。对状态泄露扩展攻击的抵抗有意义的，是用于生成密钥或随机数的CSPRNG。

## TLS中使用CSPRNG的值

本书的客户端使用CSPRNG的值是表3中的3个。

| 值 | 生成方式 |
|---|---|
| ClientHello和ServerHello的`random` | 从操作系统的CSPRNG读取 |
| X25519的私钥 | 从操作系统的CSPRNG读取 |
| 加密记录的密钥流 | 以密钥和nonce为种子，用AES或ChaCha20生成 |

*TLS中使用CSPRNG的值*

RFC 9846在汇总面向实现者注意事项的附录C中指出，生成`random`或私钥这样的随机数需要CSPRNG。

> TLS requires a cryptographically secure pseudorandom number generator (CSPRNG).
> <br><br>
> 译）TLS需要密码学安全的伪随机数生成器（CSPRNG）。
>
> 来源：[RFC 9846 §C.1 Random Number Generation and Seeding](https://datatracker.ietf.org/doc/html/rfc9846#appendix-C.1)

`random`是以明文发送的值，但如表3所示，它是从与私钥相同的操作系统CSPRNG读取的值。对于能从输出求出内部状态的生成器，攻击者有时能从`random`一直计算到私钥。

密钥流需要发送方和接收方从相同的密钥和nonce重新生成相同的值，因此它不是由操作系统的CSPRNG生成，而是用AES或ChaCha20生成的值。

本书的客户端用`crypto/rand`包生成`random`和私钥，并使用AES-GCM加密记录。

[^knuth1997]: D. E. Knuth, "The Art of Computer Programming, Volume 2: Seminumerical Algorithms", 3rd ed., Addison-Wesley, 1997.

[^matsumoto1998]: M. Matsumoto, T. Nishimura, "Mersenne Twister: A 623-Dimensionally Equidistributed Uniform Pseudo-Random Number Generator", ACM Transactions on Modeling and Computer Simulation, 1998. [DOI](https://doi.org/10.1145/272991.272995)

[^vigna2017]: S. Vigna, "Further Scramblings of Marsaglia's xorshift Generators", Journal of Computational and Applied Mathematics, 2017. [DOI](https://doi.org/10.1016/j.cam.2016.11.006)

[^yao1982]: A. C. Yao, "Theory and Application of Trapdoor Functions", 23rd Annual Symposium on Foundations of Computer Science, 1982. [DOI](https://doi.org/10.1109/SFCS.1982.45)

[^kelsey1998]: J. Kelsey, B. Schneier, D. Wagner, C. Hall, "Cryptanalytic Attacks on Pseudorandom Number Generators", Fast Software Encryption, 1998. [DOI](https://doi.org/10.1007/3-540-69710-1_12)
