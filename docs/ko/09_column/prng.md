# 칼럼: 의사 난수 생성기

## 의사 난수 생성기에 대해

PRNG(Pseudo-Random Number Generator: 의사 난수 생성기)는 시드라고 부르는 초깃값으로부터 정해진 계산으로 난수처럼 보이는 수열을 만드는 알고리즘입니다. NIST SP 800-22는 PRNG를 다음과 같이 정의합니다.

> A deterministic algorithm which, given a truly random binary sequence of length k, outputs a binary sequence of length l >> k which appears to be random. The input to the generator is called the seed, while the output is called a pseudorandom bit sequence.
> <br><br>
> 번역) 길이 k의 진짜 난수 비트열을 주면, 난수처럼 보이는 길이 l(l >> k)의 비트열을 출력하는 결정론적 알고리즘. 생성기에 대한 입력을 시드, 출력을 의사 난수 비트열이라고 부른다.
>
> 출처: [NIST SP 800-22 Rev. 1a §1.2 Definitions](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=19)

결정론적 알고리즘이라는 것과, 길이 k의 시드로부터 훨씬 긴 길이 l의 수열을 출력할 수 있다는 것이 PRNG의 두 가지 성질입니다.

![같은 시드를 넣은 의사 난수 생성기가 시드보다 긴 같은 출력을 두 번 돌려주는 모습](./img/3.svg)

*의사 난수 생성기의 두 가지 성질*

두 성질은 모두 스트림 암호에 없어서는 안 됩니다. 같은 시드에서는 반드시 같은 수열이 나오므로, 송신 측과 수신 측은 같은 키로부터 같은 키 스트림을 만들 수 있습니다. 짧은 시드로부터 긴 수열을 만들 수 있으므로, 16바이트의 키로부터도 평문과 같은 길이의 키 스트림을 만들 수 있어 키를 반복해서 사용하지 않아도 됩니다.

표 1은 프로그래밍 언어의 표준 라이브러리에 있는 PRNG의 예입니다.

| PRNG | 사용 예 |
|---|---|
| 선형 합동법[^knuth1997] | Java의 `java.util.Random` |
| 메르센 트위스터[^matsumoto1998] | Python의 `random` 모듈 |
| xorshift128+[^vigna2017] | JavaScript 엔진 V8의 `Math.random` |

*PRNG의 예*

## 암호학적으로 안전한 의사 난수 생성기에 대해

PRNG의 출력은 난수처럼 보이더라도 암호에 사용할 수 있다고는 할 수 없습니다. 표 1의 PRNG는 모두 암호용이 아닙니다. 예를 들어 메르센 트위스터에서는 공격자가 연속된 624개의 출력으로부터 내부 상태를 복원할 수 있고, 그 이후의 출력을 모두 계산할 수 있습니다. Go에서도 `math/rand` 패키지는 암호용이 아니며, 암호에는 `crypto/rand` 패키지를 사용합니다.

CSPRNG(Cryptographically Secure Pseudo-Random Number Generator: 암호학적 의사 난수 생성기)는 암호에 사용할 수 있는 PRNG입니다. 표 2는 CSPRNG의 예입니다.

| CSPRNG | 사용 예 |
|---|---|
| ChaCha20 | Linux의 `getrandom`, OpenBSD의 `arc4random` |
| NIST SP 800-90A에서 정한 생성기 | OpenSSL의 `RAND_bytes` |
| AES-CTR | AES-GCM의 키 스트림 |

*CSPRNG의 예*

CSPRNG에는 PRNG의 두 가지 성질에 더해, 다음 두 가지 성질이 있습니다.

### 1. 다음 비트를 예측할 수 없다

다음 비트 검정[^yao1982]은 출력의 앞쪽 k비트를 알고 있는 공격자가 k+1번째 비트를 예측할 수 있는지를 조사하는 검정입니다.
CSPRNG의 첫 번째 성질은 다음 비트 검정에 합격하는 것입니다.
다음 비트 검정에 합격한다는 것은, 그림 2와 같이 공격자에게 k+1번째 비트가 1인지 0인지를 1/2보다 높은 확률로 맞히는 현실적인 방법이 없다는 것입니다.

![공격자가 출력의 앞쪽 12비트를 알고 있어도 다음 비트를 맞힐 수 없는 모습](./img/4.svg)

*다음 비트 검정*

SP 800-22도 암호에 사용하는 의사 난수에 대해, 다음 출력을 예측할 수 없을 것을 요구합니다.

> Random and pseudorandom numbers generated for cryptographic applications should be unpredictable. In the case of PRNGs, if the seed is unknown, the next output number in the sequence should be unpredictable in spite of any knowledge of previous random numbers in the sequence. This property is known as forward unpredictability.
> <br><br>
> 번역) 암호에 사용하기 위해 생성하는 난수와 의사 난수는 예측할 수 없는 것이어야 한다. PRNG의 경우, 시드를 모르면 수열의 앞선 난수를 아무리 알고 있어도 수열의 다음 출력은 예측할 수 없는 것이어야 한다. 이 성질을 전방 예측 불가능성(forward unpredictability)이라고 부른다.
>
> 출처: [NIST SP 800-22 Rev. 1a §1.1.2 Unpredictability](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=13)

AES-GCM에서는 AES가 키 스트림을 만드는 CSPRNG가 됩니다. AES-GCM의 키 스트림은 1씩 증가하는 카운터를 AES로 암호화하고, 출력을 이어 붙인 것입니다.

$$
\mathit{keystream} = \mathrm{AES}(\mathit{key}, \mathit{ctr}) \parallel \mathrm{AES}(\mathit{key}, \mathit{ctr}+1) \parallel \cdots
$$

<p class="math-note"><span>keystream: 키 스트림</span><span>key: 키</span><span>ctr: 1씩 증가하는 카운터</span></p>

AES의 출력으로부터 키나 이어지는 출력을 구하는 현실적인 방법은 발견되지 않았습니다. 공격자는 HTTP 응답의 앞부분처럼 평문의 일부를 추측해 키 스트림의 일부를 얻더라도, 나머지 키 스트림을 예측할 수 없습니다.

### 2. 상태 침해 확장 공격에 대한 내성이 있다

PRNG의 출력은 내부 상태로부터 계산한 값입니다. 내부 상태는 출력할 때마다 다음 값으로 바뀝니다. 상태 침해 확장 공격[^kelsey1998]은 유출된 내부 상태를 단서로 공격자가 다른 출력을 구하는 공격입니다. 상태 침해 확장 공격에 대한 내성에는 유출 이전의 출력을 지키는 것과 유출 이후의 출력을 지키는 것의 두 가지가 있습니다.

DRBG(Deterministic Random Bit Generator: 결정론적 난수 비트 생성기)는 NIST SP 800-90A가 암호용으로 정한 PRNG입니다. SP 800-90A에서의 두 가지 내성의 정의는 다음과 같습니다.

> Backtracking resistance means that a compromise of the DRBG internal state has no effect on the security of prior outputs.
>
> (중략)
>
> Prediction resistance means that a compromise of the DRBG internal state has no effect on the security of future DRBG outputs.
> <br><br>
> 번역) backtracking resistance란 DRBG의 내부 상태가 침해되더라도 침해 이전 출력의 안전성에 영향을 주지 않는 것이다. (중략) prediction resistance란 DRBG의 내부 상태가 침해되더라도 침해 이후 DRBG 출력의 안전성에 영향을 주지 않는 것이다.
>
> 출처: [NIST SP 800-90A Rev. 1 §8.8 Prediction Resistance and Backtracking Resistance](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf#page=32)

그림 3은 상태 침해 확장 공격에 대한 내성을 갖는 PRNG의 예입니다. 내부 상태의 갱신은 거꾸로 거슬러 올라갈 수 없는 계산이므로, 내부 상태 3이 유출되더라도 공격자는 출력 1과 출력 2를 거슬러 올라가 구할 수 없습니다. 공격자는 내부 상태 3으로부터 출력 3을 계산할 수 있지만, 내부 상태 4는 내부 상태 3에 예측하기 어려운 값을 섞은 값이므로 출력 4 이후는 구할 수 없습니다.

![내부 상태 3이 유출되더라도 출력 1과 출력 2는 거슬러 올라가 구할 수 없고, 예측하기 어려운 값을 섞은 후의 출력 4도 구할 수 없는 모습](./img/5.svg)

*상태 침해 확장 공격에 대한 내성*

OS의 CSPRNG는 하드웨어에서 모은 예측하기 어려운 값을 내부 상태에 계속 섞는 구조로 되어 있습니다.

스트림 암호에서는 키와 카운터가 그대로 내부 상태입니다. 내부 상태가 유출되는 것은 키가 유출되는 것과 같으므로, 공격자는 과거의 암호문도 복호화할 수 있습니다. 상태 침해 확장 공격에 대한 내성이 의미를 갖는 것은 키나 난수를 만들기 위한 CSPRNG입니다.

## TLS에서 CSPRNG를 사용하는 값

이 책의 클라이언트가 CSPRNG를 사용하는 값은 표 3의 세 가지입니다.

| 값 | 만드는 방법 |
|---|---|
| ClientHello와 ServerHello의 `random` | OS의 CSPRNG에서 읽는다 |
| X25519의 개인키 | OS의 CSPRNG에서 읽는다 |
| 레코드를 암호화하는 키 스트림 | 키와 nonce를 시드로 삼아 AES나 ChaCha20으로 만든다 |

*TLS에서 CSPRNG를 사용하는 값*

RFC 9846은 구현자를 위한 주의 사항을 정리한 부록 C에서, `random`이나 개인키 같은 난수를 만들려면 CSPRNG가 필요하다고 설명합니다.

> TLS requires a cryptographically secure pseudorandom number generator (CSPRNG).
> <br><br>
> 번역) TLS는 암호학적 의사 난수 생성기(CSPRNG)를 필요로 한다.
>
> 출처: [RFC 9846 §C.1 Random Number Generation and Seeding](https://datatracker.ietf.org/doc/html/rfc9846#appendix-C.1)

`random`은 평문으로 보내는 값이지만, 표 3에 있는 대로 개인키와 같은 OS의 CSPRNG에서 읽은 값입니다. 출력으로부터 내부 상태를 구할 수 있는 생성기에서는 공격자가 `random`으로부터 개인키까지 계산할 수 있는 경우가 있습니다.

키 스트림은 송신 측과 수신 측이 같은 키와 nonce로부터 같은 값을 다시 만들어야 하므로, OS의 CSPRNG가 아니라 AES나 ChaCha20으로 만드는 값입니다.

이 책의 클라이언트는 `random`과 개인키를 `crypto/rand` 패키지로 만들고, 레코드의 암호화에 AES-GCM을 사용합니다.

[^knuth1997]: D. E. Knuth, "The Art of Computer Programming, Volume 2: Seminumerical Algorithms", 3rd ed., Addison-Wesley, 1997.

[^matsumoto1998]: M. Matsumoto, T. Nishimura, "Mersenne Twister: A 623-Dimensionally Equidistributed Uniform Pseudo-Random Number Generator", ACM Transactions on Modeling and Computer Simulation, 1998. [DOI](https://doi.org/10.1145/272991.272995)

[^vigna2017]: S. Vigna, "Further Scramblings of Marsaglia's xorshift Generators", Journal of Computational and Applied Mathematics, 2017. [DOI](https://doi.org/10.1016/j.cam.2016.11.006)

[^yao1982]: A. C. Yao, "Theory and Application of Trapdoor Functions", 23rd Annual Symposium on Foundations of Computer Science, 1982. [DOI](https://doi.org/10.1109/SFCS.1982.45)

[^kelsey1998]: J. Kelsey, B. Schneier, D. Wagner, C. Hall, "Cryptanalytic Attacks on Pseudorandom Number Generators", Fast Software Encryption, 1998. [DOI](https://doi.org/10.1007/3-540-69710-1_12)
