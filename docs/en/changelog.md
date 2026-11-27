# Changelog

This page lists, newest first, the changes to this book that affect the code readers write or the setup steps. Fixes to typos and wording are not listed. All changes to this book can be found in the [GitHub commit history](https://github.com/yishida0/tls13-book/commits/main).

| Date | Target | Description |
|---|---|---|
| 2026-11-27 | [Polishing the Public API](/en/07_finish/cleanup) | We changed the error messages and output of the rewriting tool (`tool/main.go`) to English, shared by all language editions. The tool works the same way. |
| 2026-11-27 | Entire book | We published the [English](/en/), [Korean](/ko/), [Simplified Chinese](/zh-cn/), and [Traditional Chinese](/zh-tw/) editions. Their content is the same as the Japanese edition. |
| 2026-11-27 | Entire book | We revised the text and notation according to the article rules of the miyabi writing guidelines. We replaced demonstratives whose referents were unclear with specific words, added subjects to sentences that lacked them, and unified terminology and notation. The code written in this book and the page URLs do not change. |
| 2026-10-22 | [Setup](/en/01_overview/setup) | We changed the Go version used in this book from 1.25.0 to 1.27.3. Support for Go 1.25 has ended, so it does not receive the [fix to certificate verification in `crypto/x509`](https://pkg.go.dev/vuln/GO-2026-6809). We also changed the required version to 1.24 or later, the lowest version on which this book's code runs. The code written in this book does not change. |
| 2026-10-21 | [Implementing Certificate Chain Verification](/en/06_pki/verify), [Implementing CertificateVerify Verification](/en/06_pki/certverify) | We added, at the beginning of the two pages, the checks that this book's client does not perform. The client does not check certificate revocation, the `keyUsage` extension, or the combination of ECDSA curve and signature scheme. We also renamed the pages to match what they implement. The URLs have not changed. |
