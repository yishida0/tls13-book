# 專欄：偽隨機數產生器

## 關於偽隨機數產生器

PRNG（Pseudo-Random Number Generator：偽隨機數產生器）是從稱為種子的初始值，以固定的計算產生看似隨機的數列的演算法。NIST SP 800-22對PRNG的定義如下。

> A deterministic algorithm which, given a truly random binary sequence of length k, outputs a binary sequence of length l >> k which appears to be random. The input to the generator is called the seed, while the output is called a pseudorandom bit sequence.
> <br><br>
> 譯）一種確定性演算法，給定長度為k的真隨機位元序列後，輸出長度為l（l >> k）、看似隨機的位元序列。產生器的輸入稱為種子，輸出稱為偽隨機位元序列。
>
> 來源：[NIST SP 800-22 Rev. 1a §1.2 Definitions](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=19)

PRNG的兩個性質是：它是確定性演算法，以及能從長度k的種子輸出長得多的長度l的數列。

![將相同種子輸入偽隨機數產生器後，兩次都回傳比種子更長的相同輸出的樣子](./img/3.svg)

*偽隨機數產生器的兩個性質*

這兩個性質對串流加密都不可或缺。相同的種子一定會產生相同的數列，因此傳送端與接收端能從相同的金鑰產生相同的金鑰串流。能從短種子產生長數列，因此即使只有16位元組的金鑰，也能產生與明文等長的金鑰串流，不必重複使用金鑰。

表1是程式語言標準函式庫中PRNG的例子。

| PRNG | 使用例 |
|---|---|
| 線性同餘法[^knuth1997] | Java的`java.util.Random` |
| 梅森旋轉演算法[^matsumoto1998] | Python的`random`模組 |
| xorshift128+[^vigna2017] | JavaScript引擎V8的`Math.random` |

*PRNG的例子*

## 關於密碼學安全偽隨機數產生器

PRNG的輸出即使看似隨機，也不一定能用於密碼。表1中的PRNG都不是密碼用途的。例如，在梅森旋轉演算法中，攻擊者能從連續624個輸出還原內部狀態，並計算出之後的所有輸出。在Go中，`math/rand`套件也不是密碼用途的，密碼用途要使用`crypto/rand`套件。

CSPRNG（Cryptographically Secure Pseudo-Random Number Generator：密碼學安全偽隨機數產生器）是可用於密碼的PRNG。表2是CSPRNG的例子。

| CSPRNG | 使用例 |
|---|---|
| ChaCha20 | Linux的`getrandom`、OpenBSD的`arc4random` |
| NIST SP 800-90A所定義的產生器 | OpenSSL的`RAND_bytes` |
| AES-CTR | AES-GCM的金鑰串流 |

*CSPRNG的例子*

CSPRNG除了PRNG的兩個性質之外，還具備以下兩個性質。

### 1. 無法預測下一個位元

次位元檢定[^yao1982]是檢驗知道輸出前k位元的攻擊者，能否預測第k+1位元的檢定。
CSPRNG的第一個性質，是通過次位元檢定。
通過次位元檢定，是指如圖2所示，對攻擊者而言，沒有實際可行的方法能以高於1/2的機率猜中第k+1位元是1還是0。

![攻擊者即使知道輸出的前12位元，也猜不中下一個位元的樣子](./img/4.svg)

*次位元檢定*

SP 800-22也要求密碼用途的偽隨機數無法預測下一個輸出。

> Random and pseudorandom numbers generated for cryptographic applications should be unpredictable. In the case of PRNGs, if the seed is unknown, the next output number in the sequence should be unpredictable in spite of any knowledge of previous random numbers in the sequence. This property is known as forward unpredictability.
> <br><br>
> 譯）為密碼用途產生的隨機數與偽隨機數應該是無法預測的。就PRNG而言，如果種子未知，那麼無論對數列中先前的隨機數了解多少，數列的下一個輸出都應該無法預測。這個性質稱為前向不可預測性（forward unpredictability）。
>
> 來源：[NIST SP 800-22 Rev. 1a §1.1.2 Unpredictability](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=13)

在AES-GCM中，AES是產生金鑰串流的CSPRNG。AES-GCM的金鑰串流，是以AES加密每次加1的計數器，再將輸出串接起來的結果。

$$
\mathit{keystream} = \mathrm{AES}(\mathit{key}, \mathit{ctr}) \parallel \mathrm{AES}(\mathit{key}, \mathit{ctr}+1) \parallel \cdots
$$

<p class="math-note"><span>keystream：金鑰串流</span><span>key：金鑰</span><span>ctr：每次加1的計數器</span></p>

目前尚未找到能從AES的輸出求出金鑰或後續輸出的實際可行方法。即使攻擊者像推測HTTP回應的開頭那樣推測出部分明文，得到部分金鑰串流，也無法預測其餘的金鑰串流。

### 2. 能抵抗狀態侵害擴展攻擊

PRNG的輸出是從內部狀態計算出的值。內部狀態在每次輸出時都會變成下一個值。狀態侵害擴展攻擊[^kelsey1998]是攻擊者以外洩的內部狀態為線索，求出其他輸出的攻擊。對狀態侵害擴展攻擊的抵抗力分為兩種：保護外洩之前的輸出，以及保護外洩之後的輸出。

DRBG（Deterministic Random Bit Generator：確定性隨機位元產生器）是NIST SP 800-90A為密碼用途所定義的PRNG。SP 800-90A中這兩種抵抗力的定義如下。

> Backtracking resistance means that a compromise of the DRBG internal state has no effect on the security of prior outputs.
>
> （中略）
>
> Prediction resistance means that a compromise of the DRBG internal state has no effect on the security of future DRBG outputs.
> <br><br>
> 譯）backtracking resistance是指，即使DRBG的內部狀態遭到侵害，也不會影響侵害之前的輸出的安全性。（中略）prediction resistance是指，即使DRBG的內部狀態遭到侵害，也不會影響侵害之後DRBG輸出的安全性。
>
> 來源：[NIST SP 800-90A Rev. 1 §8.8 Prediction Resistance and Backtracking Resistance](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf#page=32)

圖3是能抵抗狀態侵害擴展攻擊的PRNG的例子。內部狀態的更新是無法反向回推的計算，因此即使內部狀態3外洩，攻擊者也無法回推求出輸出1與輸出2。攻擊者能從內部狀態3計算出輸出3，但內部狀態4是在內部狀態3中混入難以預測的值所得到的值，因此攻擊者無法求出輸出4之後的輸出。

![即使內部狀態3外洩，也無法回推求出輸出1與輸出2，也無法求出混入難以預測的值之後的輸出4的樣子](./img/5.svg)

*對狀態侵害擴展攻擊的抵抗力*

OS的CSPRNG採用持續將從硬體收集到的難以預測的值混入內部狀態的機制。

在串流加密中，金鑰與計數器本身就是內部狀態。內部狀態外洩就等於金鑰外洩，因此攻擊者也能解密過去的密文。對狀態侵害擴展攻擊的抵抗力有意義的，是用來產生金鑰或隨機數的CSPRNG。

## TLS中使用CSPRNG的值

本書的用戶端使用CSPRNG的值，是表3中的三個。

| 值 | 產生方式 |
|---|---|
| ClientHello與ServerHello的`random` | 從OS的CSPRNG讀取 |
| X25519的私密金鑰 | 從OS的CSPRNG讀取 |
| 加密記錄的金鑰串流 | 以金鑰與nonce為種子，用AES或ChaCha20產生 |

*TLS中使用CSPRNG的值*

RFC 9846在整理給實作者的注意事項的附錄C中指出，產生`random`或私密金鑰這類隨機數需要CSPRNG。

> TLS requires a cryptographically secure pseudorandom number generator (CSPRNG).
> <br><br>
> 譯）TLS需要密碼學安全偽隨機數產生器（CSPRNG）。
>
> 來源：[RFC 9846 §C.1 Random Number Generation and Seeding](https://datatracker.ietf.org/doc/html/rfc9846#appendix-C.1)

`random`是以明文傳送的值，但如表3所示，它是從與私密金鑰相同的OS的CSPRNG讀取的值。若產生器能從輸出求出內部狀態，攻擊者有時就能從`random`一路計算出私密金鑰。

金鑰串流必須由傳送端與接收端從相同的金鑰與nonce重新產生相同的值，因此它不是用OS的CSPRNG，而是用AES或ChaCha20產生的值。

本書的用戶端以`crypto/rand`套件產生`random`與私密金鑰，並使用AES-GCM加密記錄。

[^knuth1997]: D. E. Knuth, "The Art of Computer Programming, Volume 2: Seminumerical Algorithms", 3rd ed., Addison-Wesley, 1997.

[^matsumoto1998]: M. Matsumoto, T. Nishimura, "Mersenne Twister: A 623-Dimensionally Equidistributed Uniform Pseudo-Random Number Generator", ACM Transactions on Modeling and Computer Simulation, 1998. [DOI](https://doi.org/10.1145/272991.272995)

[^vigna2017]: S. Vigna, "Further Scramblings of Marsaglia's xorshift Generators", Journal of Computational and Applied Mathematics, 2017. [DOI](https://doi.org/10.1016/j.cam.2016.11.006)

[^yao1982]: A. C. Yao, "Theory and Application of Trapdoor Functions", 23rd Annual Symposium on Foundations of Computer Science, 1982. [DOI](https://doi.org/10.1109/SFCS.1982.45)

[^kelsey1998]: J. Kelsey, B. Schneier, D. Wagner, C. Hall, "Cryptanalytic Attacks on Pseudorandom Number Generators", Fast Software Encryption, 1998. [DOI](https://doi.org/10.1007/3-540-69710-1_12)
