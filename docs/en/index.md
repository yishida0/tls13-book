# Build Your Own TLS 1.3

TLS (Transport Layer Security) is a protocol that uses cryptography to provide confidentiality, integrity, and authentication for communication, and it is one of the foundational technologies of today's Internet.
Behind the fact that we can safely browse websites, use online banking, send and receive email, and do many other things over the Internet is the protection that TLS gives to our communication.

On the other hand, there are few opportunities to learn in detail how TLS works internally.
Understanding how TLS works also requires knowledge that spans several fields: not only cryptography, but also network protocols and how communication works.
For these reasons, it is not easy to grasp how TLS protects communication, or how much of the communication TLS actually protects.

Even so, understanding how TLS works is important for building and operating secure systems. It also deepens your knowledge of cryptography, networking, and security.

In this book, we implement a TLS 1.3 client from scratch in Go, and along the way we learn the structure of TLS, the flow of its processing, and the underlying technologies that support them.
Through the implementation, we aim to understand how TLS protects communication at the level of the protocol's internal behavior.

::: info Explanatory videos (in Japanese)
We plan to post explanatory videos of this book, recorded in Japanese, by March. The videos are in Japanese only. For other languages, please use YouTube's automatic translation of the subtitles.
:::

## Notes

- We implement only a TLS client.
- For cryptographic primitives, we rely on Go's standard packages.
- We assume you already know Go's basic syntax.
- Because this is an implementation for learning, some parts are written in ways you would not use in production code, such as crashing on errors with `panic`.
- We omit checks for conditions that cannot occur in this book's client. We do not omit checks on the data we receive.
- We do not cover test coverage; instead, we check the behavior by connecting to a real server.
- The examples connect to example.com, but you can replace it with any host that supports TLS 1.3.
- An LLM was used in part to write the text. If you notice an error, trust the primary sources such as the RFCs.
- This English edition was translated from the original Japanese edition using an LLM. If the meaning seems unclear or differs from the Japanese edition, the [Japanese edition](/) is authoritative.
- If you find typos or technical errors, we would appreciate it if you opened an [issue](https://github.com/yishida0/tls13-book/issues) or sent a [pull request](https://github.com/yishida0/tls13-book/pulls).
- The text and figures of this book are published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/deed.en), and the code under the [MIT License](https://github.com/yishida0/tls13-book/blob/main/LICENSE). The MIT License covers the source code in the repository's `listings/` directory and the code blocks in the text.
- Material quoted with its source, such as RFC text and figures from other people's materials, and material created by anyone other than the author, is not covered by this book's licenses. Such material follows the terms of its respective rights holders.

## Planned Updates

If my master's thesis does not keep me too busy, I plan to add the following to the Japanese edition by the end of December.

- More explanations of how the cryptographic techniques work

## Acknowledgments

This book was written as part of the activities of the Kawai Seminar at [Cybozu Labs Youth](https://labs.cybozu.co.jp/youth.html).

I am deeply grateful to Cybozu, Inc. and Cybozu Labs, Inc. for providing such a valuable opportunity to learn and develop, and to the mentors and alumni who advised me on the design and implementation.

In writing this book, I also referred to many resources, including RFCs, books, and articles. The resources I referred to are listed in [References](/en/references). I sincerely thank all the authors who have shared their valuable knowledge.
