# Symmetric Encryption

In [Chapter 4](/en/04_keysched/schedule), we implemented HKDF and the Key Schedule and derived traffic secrets from the shared secret. In this chapter, we use keys made from the traffic secrets to decrypt the encrypted records that the server sends after ServerHello. We learn about symmetric encryption, authenticated encryption (AEAD), which detects tampering, and the structure of encrypted records, and we implement the processing that decrypts records.

## Symmetric Encryption Scheme

Symmetric encryption is a scheme in which the sender and the receiver use the same secret key to encrypt and decrypt data. It is built from repeated lightweight operations such as substitution, shifts, and XOR, and it can be computed quickly, so it is well suited to protecting large amounts of data. In TLS 1.3, key exchange and the Key Schedule prepare a symmetric key, and that symmetric key is used to encrypt and decrypt records.

![Symmetric encryption scheme](./img/1.svg)

*Symmetric encryption scheme*

### Thinking About a Simple Symmetric Cipher

There are many symmetric encryption algorithms. As a simple example to start with, let's consider a cipher that uses XOR (exclusive OR).

$$
\begin{cases}
c = m \oplus s \\
m = c \oplus s
\end{cases}
$$

<p class="math-note"><span>c: ciphertext</span><span>m: plaintext</span><span>s: key</span><span>⊕: XOR</span></p>

If we take the plaintext $m$ to be `0x41`, the character code of the letter A, and the key $s$ to be `0x58`, the ciphertext $c$ is `0x19`. XOR flips the plaintext bits at the positions where the key bits are 1. XORing the ciphertext `0x19` with the same key `0x58` once more flips the bits at the same positions again, and we get back the plaintext `0x41`. If the sender and the receiver have the same key, the receiver can decrypt the ciphertext that the sender encrypted.

![Computation that encrypts to 0x19 by XORing 0x41 and 0x58, and decrypts to 0x41 by XORing 0x19 and 0x58](./img/6.svg)

Symmetric ciphers used in practice fall broadly into two kinds: block ciphers and stream ciphers. A stream cipher also makes the ciphertext by XORing with the plaintext, as in the example in this section. The difference is that it creates a keystream as long as the plaintext from a short key, a nonce, and so on, and XORs that keystream with the plaintext. A block cipher encrypts by combining not only XOR but also processing such as substitution.

### Block Ciphers

A block cipher is a scheme that splits the plaintext into fixed-length blocks and encrypts it block by block. Within each block, it uses the key to mix (scramble) the data many times.

A representative algorithm is AES. AES is a cipher standardized by NIST (National Institute of Standards and Technology), and its specification is defined in [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final).

AES converts a 128-bit plaintext block into a ciphertext block of the same length. There are three key lengths, 128, 192, and 256 bits, and depending on the key length it repeats 10, 12, or 14 rounds of mixing.

Figure 2 shows AES encrypting block by block. AES is only responsible for encrypting a single 128-bit block with the key. Splitting the plaintext into blocks and lining up the encrypted blocks is the job of whatever uses AES.

![Block-by-block encryption with AES](./img/9.svg)

*Block-by-block encryption with AES*

### Stream Ciphers

A stream cipher is a scheme that encrypts the plaintext in order from the beginning. It creates a byte string called a keystream from the key, a nonce, and so on, and XORs it with the plaintext to produce the ciphertext. The keystream is created with a cryptographically secure pseudorandom number generator (CSPRNG), using the key and other values as the seed.

A representative algorithm is ChaCha20. ChaCha20 is a cipher designed by Daniel J. Bernstein, and its specification is defined in [RFC 8439](https://datatracker.ietf.org/doc/html/rfc8439).

ChaCha20 creates 64 bytes of keystream from a 256-bit key, a 96-bit nonce (a value used only once), and a 32-bit counter. It repeats this while incrementing the counter by 1, extending the keystream to the length of the plaintext. Because the counter is 32 bits, the keystream that can be created from one key and nonce pair is 2<sup>32</sup> blocks × 64 bytes, that is, at most 2<sup>38</sup> bytes. To encrypt data longer than that, a different nonce is used to create another keystream. Figure 3 shows how this keystream is created: the key, nonce, and counter are fed into the pseudorandom number generator as the seed, and the keystream is generated while the counter is updated.

![Illustration of stream cipher operation](./img/2.svg)

*Generating a keystream with a counter*

AES, a block cipher, can also be used as a pseudorandom number generator that creates a keystream. AES-GCM, which this book uses, encrypts a counter that increases by 1 with AES and concatenates the outputs to form the keystream. This way of using AES, encrypting a counter to create a keystream, is called CTR mode (Counter Mode).

## Do Not Reuse Keys

In secure symmetric encryption, the same keystream must not be used repeatedly. First, we look at the problem that arises when the same key is used repeatedly in a simple XOR cipher, and then we explain how stream ciphers prevent it.

### Known-Plaintext Attacks

An attack in which the attacker knows pairs of plaintext and ciphertext and tries to recover the key or other secrets from that information is called a known-plaintext attack. A simple XOR cipher is weak against known-plaintext attacks. Because XORing the same value twice returns the original, the attacker can recover the key just by computing the XOR of the plaintext and the ciphertext.

$$
s = m \oplus c
$$

<p class="math-note"><span>s: key</span><span>m: plaintext</span><span>c: ciphertext</span></p>

It is not unusual for an attacker to be able to guess part of the plaintext. For example, an HTTP response begins in a fixed format, such as `HTTP/1.1 200 OK\r\n`. As Figure 4 shows, the attacker guesses the plaintext corresponding to the first 17 bytes of the ciphertext and can recover the key from the XOR of that plaintext and the ciphertext.

![Computation that recovers a key made by repeating 13 37 42 aa from the XOR of the guessed plaintext and the ciphertext](./img/3.svg)

*Known-plaintext attack*

Figure 4 uses a key that repeats the 4 bytes `13 37 42 aa`. In this case, once the attacker knows the first 4 bytes of the key, the attacker can decrypt all the rest of the response as well.

In this way, if a simple XOR cipher uses the same keystream repeatedly, learning just part of the plaintext may let other ciphertexts be decrypted too. Figure 5 is an example in which the data is split into 32-byte pieces and each piece is encrypted with the same 32-byte key. Using the key recovered from plaintext 1, the attacker can also decrypt ciphertexts 2 through 4.

![An attack that decrypts all four blocks encrypted with the same key, using the key recovered from plaintext 1](./img/4.svg)

*Decrypting everything because of key reuse*

### The One-Time Pad and Stream Ciphers

So what if a key is used only once? Even if the attacker recovers the key with a known-plaintext attack, that key cannot be used to decrypt other ciphertexts.

The cipher that uses this idea is the one-time pad. The one-time pad is an XOR cipher that uses truly random numbers as long as the plaintext as the key and never uses a key a second time.

The prototype of the one-time pad is a cipher for which Gilbert Vernam obtained a patent[^vernam1919] in 1919. Claude Shannon proved, in his 1949 paper "Communication Theory of Secrecy Systems"[^shannon1949], that the ciphertext of a one-time pad leaks no information at all about the plaintext.

However, the one-time pad has a problem: the sender and the receiver must share in advance a key as long as the data. This is not practical for Internet communication, which exchanges large amounts of data.

So we use stream ciphers, which generate a long keystream from a short key. Instead of the true random numbers of the one-time pad, a stream cipher encrypts the plaintext with a keystream generated from the key.

The keystream is generated to the same length as the plaintext, and a different part of it is used for each position being encrypted. As Figure 6 shows, even if the attacker guesses plaintext 1, all the attacker can recover is the keystream for the first 32 bytes. If the attacker cannot predict the keystream from byte 33 onward, ciphertexts 2 through 4 cannot be decrypted.

![Because the four blocks are encrypted with separate keystreams, the attacker can recover only the first keystream](./img/5.svg)

*A keystream that does not repeat*

However, not repeating the keystream is not enough. If the original key can be recovered from part of the keystream, the attacker can generate the rest of the keystream. A secure keystream must have the following two properties.

1. The original key cannot be recovered from part of the keystream
2. The continuation cannot be predicted from part of the keystream

AES-GCM, which this book uses, uses the output of AES as the keystream. No practical method is known for recovering the secret key from part of the AES output. The properties of the pseudorandom number generator needed to generate a keystream are summarized in [Column: Pseudorandom Number Generators](/en/09_column/prng).

Note that with AES-GCM, reusing the same key and nonce pair generates the same keystream. The symmetric key itself is used for multiple records, but the nonce must never be repeated under the same key.

[^vernam1919]: G. S. Vernam, "Secret Signaling System", U.S. Patent 1,310,719, 1919. [Google Patents](https://patents.google.com/patent/US1310719A/en)

[^shannon1949]: C. E. Shannon, "Communication Theory of Secrecy Systems", Bell System Technical Journal, vol. 28, no. 4, 1949. [DOI](https://doi.org/10.1002/j.1538-7305.1949.tb00928.x)
