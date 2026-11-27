# 引言

## 互联网的真面目

如今，不仅是计算机，汽车、扫地机、洗衣机等家电，乃至城市和基础设施都已连接到互联网。

![连接到互联网的各种设备](../../01_overview/img/1.svg)

*连接到互联网的各种设备*

首先，我们需要了解互联网的真面目。
互联网并不是存在于某处的单一实体。它是由无数计算机通过有线或无线方式相互连接而形成的、庞大的计算机网络的集合体。

互联网并不是由单一组织运营的。它是由角色各异的多种组织各自提供网络、相互连接而构成的。

![参与互联网的组织](./img/2.svg)

*参与互联网的组织*

::: danger 关于“约8万个组织”的补充说明
“约8万个组织”这一数字是基于AS号的分配数量得出的，由于存在拥有多个AS号的组织，这一数字并不准确。
:::

## 不能信任路径上的所有人

各种组织都可以自由地参与互联网。因此，路径上存在的所有组织和通信设备未必都值得信任。
由于个人也可以获取AS号，其中也可能存在怀有恶意运营网络的人。

根据到达通信对象的路径不同，通信也可能经过恶意者运营的通信设备。

![潜藏危险的互联网](../../01_overview/img/3.svg)

*潜藏危险的互联网*

那么，如果路径上存在不可信的通信设备，会发生什么呢？

首先能想到的是通信内容被窃听。如果以明文通信，路径上的通信设备就能直接读取通信内容。
例如，登录网站时输入的ID、密码、信用卡号等机密信息，会被路径上的通信设备看得一清二楚。

![第三方窃听](./img/4.svg)

其次是通信内容被篡改。插入到路径上的攻击者不仅能读取通信内容，还能改写通信内容。

![中间人攻击造成的篡改](./img/5.svg)

然后是通信对象被冒充。通信对象可能不是真正的服务器，而是攻击者准备的假服务器。

即使通信能够加密、能够检测到通信内容被篡改，如果对方是假冒的，也会亲手把机密信息交给对方。

![冒充正规网站进行通信](./img/6.svg)

## 斯诺登事件

也许有人会想：“窃听在现实中几乎不会发生吧？”然而，确实有事例表明通信窃听曾被大规模实施。其中最具代表性的是2013年6月曝光的斯诺登事件。

曾任CIA（Central Intelligence Agency：美国中央情报局）职员、当时是NSA（National Security Agency：美国国家安全局）外包企业员工的爱德华·斯诺登，向新闻机构提供了NSA的机密文件，揭露了NSA正在进行大规模监控活动。英国《卫报》[^guardian-prism]和美国《华盛顿邮报》[^wapo-prism]根据所提供的文件报道称，NSA在名为PRISM的计划下，从大型IT企业等处收集通信数据。图4是介绍PRISM的NSA内部资料。

![列出PRISM所收集的企业和数据的NSA幻灯片](../../01_overview/img/11.png)

*介绍PRISM收集内容的NSA内部资料[^prism-slides]*

此外，同年10月，《华盛顿邮报》报道称，NSA曾从连接Google和Yahoo!数据中心的线路上截获通信[^wapo-muscular]。

斯诺登事件让人们普遍认识到，通信内容有可能被他人看到。IETF于2014年发布了[RFC 7258](https://datatracker.ietf.org/doc/html/rfc7258)，将大规模监控视为攻击，并要求在IETF制定规范时考虑针对大规模监控的对策。

斯诺登事件虽然是国家层面的特殊事例，但它是表明信息在通信路径上被窥视的可能性真实存在的典型例子。危险的不只是恶意组织，我们所信任的组织也可能在秘密监视通信。正因如此，用TLS加密通信才显得重要。

## 什么是TLS

为了在这样危险的互联网上安全地通信而使用的就是TLS（Transport Layer Security）。最新版本是TLS 1.3，于2018年由IETF标准化为[RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)。2026年7月，对其内容加以修正的改订版[RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846)发布，目前它就是TLS 1.3的规范。

RFC 9846对TLS的目的作了如下描述。

> The primary goal of TLS is to provide a secure channel between two communicating peers; the only requirement from the underlying transport is a reliable, in-order data stream.
> <br><br>
>译）TLS的主要目的是在进行通信的两个对等方之间提供安全的通信通道。对下层传输的唯一要求，就是它是可靠且保证顺序的数据流。
>
> 来源：[RFC 9846 §1 Introduction](https://datatracker.ietf.org/doc/html/rfc9846#section-1)

RFC 9846在这段引文之后，列举了安全的通信通道应满足的三个性质：认证（Authentication）、机密性（Confidentiality）和完整性（Integrity）。这三个性质分别对应冒充、窃听和篡改，并且即使存在完全控制网络的攻击者，也应当成立。

## TLS在哪里工作

在TCP/IP模型中，TLS恰好工作在传输层与应用层的交界处。由于TLS是在TCP之上实现的，在模型上也常被视为应用层的一部分，俗称“4.5层”。TLS与OSI参考模型并不能完全对应，大致相当于会话层到表示层（第5～6层）。

因此，被加密的只有TLS上层的消息。TCP和IP的头部仍然是明文，所以从路径上可以看到通信对象的IP地址和端口号。

## TLS的历史

TLS是SSL的后继标准，如今TLS已成为标准。

SSL最初是由Netscape公司开发的协议，从TLS 1.0开始由IETF接手标准化工作，规范以RFC的形式公开。各版本的规范及其现状如表1所示。

| 版本 | 规范 | 发布年份 | 现状 |
| --- | --- | --- | --- |
| SSL 2.0 | （Netscape公司制定的规范） | 1995 | 被[RFC 6176](https://datatracker.ietf.org/doc/html/rfc6176)禁止使用（2011） |
| SSL 3.0 | [RFC 6101](https://datatracker.ietf.org/doc/html/rfc6101)（作为历史文档记录） | 1996 | 被[RFC 7568](https://datatracker.ietf.org/doc/html/rfc7568)废弃（2015） |
| TLS 1.0 | [RFC 2246](https://datatracker.ietf.org/doc/html/rfc2246) | 1999 | 被[RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996)废弃（2021） |
| TLS 1.1 | [RFC 4346](https://datatracker.ietf.org/doc/html/rfc4346) | 2006 | 被[RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996)废弃（2021） |
| TLS 1.2 | [RFC 5246](https://datatracker.ietf.org/doc/html/rfc5246) | 2008 | 现役（可以使用） |
| TLS 1.3 | [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)、改订版[RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846) | 2018、2026 | 现役（最新版，推荐） |

*SSL/TLS的各个版本及其现状*

另外，SSL 1.0在设计阶段就被发现了漏洞，从未公开发布。

::: tip 关于“SSL”这一叫法
在网站上启用基于TLS的加密通信有时被称为“SSL化”，TLS使用的服务器证书有时被称为“SSL证书”。这些叫法是SSL时代的遗留，至今仍被广泛使用，但现在的网站几乎不会使用SSL，即使写着“SSL”，也可以认为实际使用的是TLS。
:::

## 参考文献

本页图中所用徽标的出处汇总在[参考文献](/zh-cn/references#引言图-中文版-中使用的徽标)中。

[^guardian-prism]: G. Greenwald, E. MacAskill, "NSA Prism program taps in to user data of Apple, Google and others", The Guardian, 2013. [文章](https://www.theguardian.com/world/2013/jun/06/us-tech-giants-nsa-data)

[^wapo-prism]: B. Gellman, L. Poitras, "U.S. intelligence mining data from nine U.S. Internet companies in broad secret program", The Washington Post, 2013. [文章](https://www.washingtonpost.com/investigations/us-intelligence-mining-data-from-nine-us-internet-companies-in-broad-secret-program/2013/06/06/3a0c0da8-cebf-11e2-8845-d970ccb04497_story.html)

[^prism-slides]: National Security Agency, "PRISM/US-984XN Overview", 2013. [Internet Archive](https://archive.org/details/NSA-PRISM-Slides)

[^wapo-muscular]: B. Gellman, A. Soltani, "NSA infiltrates links to Yahoo, Google data centers worldwide, Snowden documents say", The Washington Post, 2013. [文章](https://www.washingtonpost.com/world/national-security/nsa-infiltrates-links-to-yahoo-google-data-centers-worldwide-snowden-documents-say/2013/10/30/e51d661e-4166-11e3-8b74-d89d714ca4dd_story.html)
