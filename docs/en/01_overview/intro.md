# Introduction

## What the Internet Really Is

Today, not only computers but also cars, home appliances such as vacuum cleaners and washing machines, and even cities and infrastructure are connected to the Internet.

![Various devices connected to the Internet](../../01_overview/img/1.svg)

*Various devices connected to the Internet*

First, we need to know what the Internet really is.
The Internet is not a single entity that exists somewhere. It is a huge collection of computer networks, formed by countless computers connected to one another by wire or wirelessly.

The Internet is not run by a single organization. It exists because many organizations with different roles bring their own networks and connect them to one another.

![Organizations that take part in the Internet](./img/2.svg)

*Organizations that take part in the Internet*

::: danger A note on "about 80,000 organizations"
The figure "about 80,000 organizations" is based on the number of assigned AS numbers. Since some organizations hold more than one AS number, the figure is not exact.
:::

## You Cannot Trust Everyone on the Path

Many different organizations take part in the Internet freely. Therefore, you cannot necessarily trust every organization and every network device on the path.
Even individuals can obtain an AS number, so some of them may be operating networks with malicious intent.

Depending on the path to the destination, your communication may pass through network devices operated by malicious parties.

![The Internet, full of hidden dangers](../../01_overview/img/3.svg)

*The Internet, full of hidden dangers*

So what can happen when there are untrusted network devices on the path?

The first threat is eavesdropping on the communication. If you communicate in plaintext, network devices on the path can read the contents of the communication as they are.
For example, confidential information such as the ID and password you enter to log in to a website or your credit card number is fully exposed to the network devices on the path.

![Eavesdropping by a third party](./img/4.svg)

The next threat is tampering with the communication. An attacker who has inserted itself into the path can not only read the contents of the communication but also rewrite them.

![Tampering by a man-in-the-middle attack](./img/5.svg)

The third threat is impersonation of the peer. The party you are communicating with may not be the real server but a fake server prepared by an attacker.

Even if the communication can be encrypted and tampering can be detected, if the peer is a fake, you end up handing over your confidential information yourself.

![Communicating by impersonating a legitimate website](./img/6.svg)

## The Snowden Revelations

Some people may think, "Eavesdropping hardly ever happens in reality, does it?" However, there are cases that revealed large-scale eavesdropping on communications. A representative case is the Snowden revelations, which came to light in June 2013.

Edward Snowden, a former CIA (Central Intelligence Agency) officer who was at the time an employee of an NSA (National Security Agency) contractor, provided classified NSA documents to news organizations and exposed the NSA's large-scale surveillance activities. Based on the documents, the British newspaper The Guardian[^guardian-prism] and the American newspaper The Washington Post[^wapo-prism] reported that, under a program called PRISM, the NSA had been collecting communication data from major IT companies and others. Figure 4 is an internal NSA document that describes PRISM.

![NSA slide listing the companies and data collected by PRISM](../../01_overview/img/11.png)

*Internal NSA document describing what PRISM collects[^prism-slides]*

In October of the same year, The Washington Post also reported that the NSA had been intercepting communications on the links connecting the data centers of Google and Yahoo! to one another[^wapo-muscular].

The Snowden revelations spread the awareness that the contents of communication may be seen by someone. In 2014, the IETF published [RFC 7258](https://datatracker.ietf.org/doc/html/rfc7258), which regards pervasive monitoring as an attack and asks that mitigations against pervasive monitoring be considered when the IETF develops specifications.

The Snowden revelations are a special case at the national level, but they are a representative example showing that information really can be snooped on along the communication path. Malicious organizations are not the only danger; organizations we trust may also be secretly monitoring our communication. That is exactly why encrypting communication with TLS is important.

## What Is TLS?

TLS (Transport Layer Security) is what we use to communicate securely over such a dangerous Internet. The latest version is TLS 1.3, which the IETF standardized in 2018 as [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446). In July 2026, a revised version with corrections, [RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846), was published, and it is now the specification of TLS 1.3.

RFC 9846 states the goal of TLS as follows.

> The primary goal of TLS is to provide a secure channel between two communicating peers; the only requirement from the underlying transport is a reliable, in-order data stream.
>
> Source: [RFC 9846 §1 Introduction](https://datatracker.ietf.org/doc/html/rfc9846#section-1)

Following this quotation, RFC 9846 lists three properties that the secure channel should provide: authentication, confidentiality, and integrity. The three properties correspond to impersonation, eavesdropping, and tampering, respectively, and they are supposed to hold even in the presence of an attacker who has complete control of the network.

## Where Does TLS Operate?

In the TCP/IP model, TLS operates right at the boundary between the transport layer and the application layer. Because it is implemented on top of TCP, it is often treated as part of the application layer in the model, and it is sometimes informally called "layer 4.5." It does not map cleanly onto the OSI reference model, but it roughly corresponds to the session layer through the presentation layer (layers 5 to 6).

Therefore, only the messages of the layers above TLS are encrypted. The TCP and IP headers remain in plaintext, so the IP addresses and port numbers of the communicating parties are visible from the path.

## The History of TLS

TLS is the successor to SSL, and today TLS is the standard.

SSL was originally a protocol developed by Netscape. From TLS 1.0 onward, the IETF took over standardization, and the specifications are published as RFCs. Table 1 shows the specification and the current status of each version.

| Version | Specification | Year published | Current status |
| --- | --- | --- | --- |
| SSL 2.0 | (Specification by Netscape) | 1995 | Prohibited by [RFC 6176](https://datatracker.ietf.org/doc/html/rfc6176) (2011) |
| SSL 3.0 | [RFC 6101](https://datatracker.ietf.org/doc/html/rfc6101) (recorded as a historic document) | 1996 | Deprecated by [RFC 7568](https://datatracker.ietf.org/doc/html/rfc7568) (2015) |
| TLS 1.0 | [RFC 2246](https://datatracker.ietf.org/doc/html/rfc2246) | 1999 | Deprecated by [RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996) (2021) |
| TLS 1.1 | [RFC 4346](https://datatracker.ietf.org/doc/html/rfc4346) | 2006 | Deprecated by [RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996) (2021) |
| TLS 1.2 | [RFC 5246](https://datatracker.ietf.org/doc/html/rfc5246) | 2008 | In use (allowed) |
| TLS 1.3 | [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446), revised as [RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846) | 2018, 2026 | In use (latest, recommended) |

*Each version of SSL/TLS and its current status*

SSL 1.0 was never released to the public, because vulnerabilities were found during its design.

::: tip About the name "SSL"
Enabling TLS-encrypted communication on a website is sometimes called "SSL-enabling" the site, and the server certificate used with TLS is sometimes called an "SSL certificate." These names are a holdover from the SSL era and are still widely used, but SSL is almost never used on today's websites. Even when you see "SSL," you can safely assume that TLS is actually being used.
:::

## References

The sources of the logos used in the figures on this page are listed in [References](/en/references#logos-used-in-the-introduction-figures-english-version).

[^guardian-prism]: G. Greenwald, E. MacAskill, "NSA Prism program taps in to user data of Apple, Google and others", The Guardian, 2013. [Article](https://www.theguardian.com/world/2013/jun/06/us-tech-giants-nsa-data)

[^wapo-prism]: B. Gellman, L. Poitras, "U.S. intelligence mining data from nine U.S. Internet companies in broad secret program", The Washington Post, 2013. [Article](https://www.washingtonpost.com/investigations/us-intelligence-mining-data-from-nine-us-internet-companies-in-broad-secret-program/2013/06/06/3a0c0da8-cebf-11e2-8845-d970ccb04497_story.html)

[^prism-slides]: National Security Agency, "PRISM/US-984XN Overview", 2013. [Internet Archive](https://archive.org/details/NSA-PRISM-Slides)

[^wapo-muscular]: B. Gellman, A. Soltani, "NSA infiltrates links to Yahoo, Google data centers worldwide, Snowden documents say", The Washington Post, 2013. [Article](https://www.washingtonpost.com/world/national-security/nsa-infiltrates-links-to-yahoo-google-data-centers-worldwide-snowden-documents-say/2013/10/30/e51d661e-4166-11e3-8b74-d89d714ca4dd_story.html)
