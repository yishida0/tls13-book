# Column: Pseudorandom Number Generators

## About Pseudorandom Number Generators

A PRNG (Pseudo-Random Number Generator) is an algorithm that produces a sequence of numbers that looks random, using a fixed computation starting from an initial value called the seed. NIST SP 800-22 defines a PRNG as follows.

> A deterministic algorithm which, given a truly random binary sequence of length k, outputs a binary sequence of length l >> k which appears to be random. The input to the generator is called the seed, while the output is called a pseudorandom bit sequence.
>
> Source: [NIST SP 800-22 Rev. 1a §1.2 Definitions](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=19)

Being a deterministic algorithm, and being able to output a sequence of length l that is much longer than the seed of length k, are the two properties of a PRNG.

![A PRNG given the same seed twice returns the same output, longer than the seed, both times](./img/3.svg)

*The two properties of a PRNG*

Both properties are essential for stream ciphers. Because the same seed always produces the same sequence, the sender and the receiver can create the same keystream from the same key. Because a long sequence can be produced from a short seed, even a 16-byte key can produce a keystream as long as the plaintext, so the key never has to be reused.

Table 1 lists examples of PRNGs found in the standard libraries of programming languages.

| PRNG | Example of use |
|---|---|
| Linear congruential generator[^knuth1997] | Java's `java.util.Random` |
| Mersenne Twister[^matsumoto1998] | Python's `random` module |
| xorshift128+[^vigna2017] | `Math.random` in the V8 JavaScript engine |

*Examples of PRNGs*

## About Cryptographically Secure Pseudorandom Number Generators

Even if the output of a PRNG looks random, it is not necessarily usable for cryptography. None of the PRNGs in Table 1 are meant for cryptography. For example, with the Mersenne Twister, an attacker can recover the internal state from 624 consecutive outputs and compute all subsequent outputs. In Go as well, the `math/rand` package is not meant for cryptography; for cryptography we use the `crypto/rand` package.

A CSPRNG (Cryptographically Secure Pseudo-Random Number Generator) is a PRNG that can be used for cryptography. Table 2 lists examples of CSPRNGs.

| CSPRNG | Example of use |
|---|---|
| ChaCha20 | Linux's `getrandom`, OpenBSD's `arc4random` |
| Generators defined in NIST SP 800-90A | OpenSSL's `RAND_bytes` |
| AES-CTR | The keystream of AES-GCM |

*Examples of CSPRNGs*

In addition to the two properties of a PRNG, a CSPRNG has the following two properties.

### 1. The Next Bit Cannot Be Predicted

The next-bit test[^yao1982] checks whether an attacker who knows the first k bits of the output can predict bit k+1.
The first property of a CSPRNG is that it passes the next-bit test.
Passing the next-bit test means that, as in Figure 2, the attacker has no practical way to guess whether bit k+1 is 1 or 0 with a probability higher than 1/2.

![Even if the attacker knows the first 12 bits of the output, the attacker cannot guess the next bit](./img/4.svg)

*The next-bit test*

SP 800-22 also requires that pseudorandom numbers used for cryptography make the next output unpredictable.

> Random and pseudorandom numbers generated for cryptographic applications should be unpredictable. In the case of PRNGs, if the seed is unknown, the next output number in the sequence should be unpredictable in spite of any knowledge of previous random numbers in the sequence. This property is known as forward unpredictability.
>
> Source: [NIST SP 800-22 Rev. 1a §1.1.2 Unpredictability](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-22r1a.pdf#page=13)

In AES-GCM, AES serves as the CSPRNG that produces the keystream. The AES-GCM keystream is formed by encrypting a counter that increases by 1 with AES and concatenating the outputs.

$$
\mathit{keystream} = \mathrm{AES}(\mathit{key}, \mathit{ctr}) \parallel \mathrm{AES}(\mathit{key}, \mathit{ctr}+1) \parallel \cdots
$$

<p class="math-note"><span>keystream: the keystream</span><span>key: the key</span><span>ctr: a counter that increases by 1</span></p>

No practical method has been found to derive the key or the subsequent output from the output of AES. Even if an attacker guesses part of the plaintext, such as the beginning of an HTTP response, and obtains part of the keystream, the attacker cannot predict the rest of the keystream.

### 2. Resistance to State Compromise Extension Attacks

The output of a PRNG is a value computed from its internal state. The internal state changes to the next value each time the PRNG produces output. A state compromise extension attack[^kelsey1998] is an attack in which an attacker uses a leaked internal state as a clue to derive other outputs. Resistance to state compromise extension attacks has two parts: protecting the outputs before the leak and protecting the outputs after the leak.

A DRBG (Deterministic Random Bit Generator) is a PRNG that NIST SP 800-90A defines for cryptographic use. SP 800-90A defines the two kinds of resistance as follows.

> Backtracking resistance means that a compromise of the DRBG internal state has no effect on the security of prior outputs.
>
> (snip)
>
> Prediction resistance means that a compromise of the DRBG internal state has no effect on the security of future DRBG outputs.
>
> Source: [NIST SP 800-90A Rev. 1 §8.8 Prediction Resistance and Backtracking Resistance](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf#page=32)

Figure 3 shows an example of a PRNG that is resistant to state compromise extension attacks. The update of the internal state is a computation that cannot be reversed, so even if internal state 3 leaks, the attacker cannot work backward to derive output 1 and output 2. The attacker can compute output 3 from internal state 3, but internal state 4 is internal state 3 with a hard-to-predict value mixed in, so output 4 and later cannot be derived.

![Even if internal state 3 leaks, output 1 and output 2 cannot be derived backward, and output 4, produced after a hard-to-predict value is mixed in, cannot be derived either](./img/5.svg)

*Resistance to state compromise extension attacks*

An OS CSPRNG is designed to keep mixing hard-to-predict values collected from hardware into its internal state.

In a stream cipher, the key and the counter are themselves the internal state. Leaking the internal state is the same as leaking the key, so the attacker can also decrypt past ciphertext. Resistance to state compromise extension attacks matters for CSPRNGs that are used to create keys and random numbers.

## Values in TLS That Use a CSPRNG

The values for which this book's client uses a CSPRNG are the three in Table 3.

| Value | How it is created |
|---|---|
| `random` in ClientHello and ServerHello | Read from the OS CSPRNG |
| X25519 private key | Read from the OS CSPRNG |
| Keystream that encrypts records | Produced with AES or ChaCha20, using the key and nonce as the seed |

*Values in TLS that use a CSPRNG*

In Appendix C, which collects notes for implementers, RFC 9846 states that a CSPRNG is required to create random values such as `random` and private keys.

> TLS requires a cryptographically secure pseudorandom number generator (CSPRNG).
>
> Source: [RFC 9846 §C.1 Random Number Generation and Seeding](https://datatracker.ietf.org/doc/html/rfc9846#appendix-C.1)

`random` is a value sent in plaintext, but as Table 3 shows, it is read from the same OS CSPRNG as the private key. With a generator whose internal state can be derived from its output, an attacker may be able to compute even the private key from `random`.

The keystream is a value produced with AES or ChaCha20 rather than the OS CSPRNG, because the sender and the receiver need to recreate the same value from the same key and nonce.

This book's client creates `random` and the private key with the `crypto/rand` package, and uses AES-GCM to encrypt records.

[^knuth1997]: D. E. Knuth, "The Art of Computer Programming, Volume 2: Seminumerical Algorithms", 3rd ed., Addison-Wesley, 1997.

[^matsumoto1998]: M. Matsumoto, T. Nishimura, "Mersenne Twister: A 623-Dimensionally Equidistributed Uniform Pseudo-Random Number Generator", ACM Transactions on Modeling and Computer Simulation, 1998. [DOI](https://doi.org/10.1145/272991.272995)

[^vigna2017]: S. Vigna, "Further Scramblings of Marsaglia's xorshift Generators", Journal of Computational and Applied Mathematics, 2017. [DOI](https://doi.org/10.1016/j.cam.2016.11.006)

[^yao1982]: A. C. Yao, "Theory and Application of Trapdoor Functions", 23rd Annual Symposium on Foundations of Computer Science, 1982. [DOI](https://doi.org/10.1109/SFCS.1982.45)

[^kelsey1998]: J. Kelsey, B. Schneier, D. Wagner, C. Hall, "Cryptanalytic Attacks on Pseudorandom Number Generators", Fast Software Encryption, 1998. [DOI](https://doi.org/10.1007/3-540-69710-1_12)
