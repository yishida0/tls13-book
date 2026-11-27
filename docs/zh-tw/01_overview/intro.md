# 引言

## 網際網路的真面目

現今，不只是電腦，從汽車、吸塵器、洗衣機等家電，到城市與基礎設施，都連接到了網際網路。

![連接到網際網路的各種裝置](../../01_overview/img/1.svg)

*連接到網際網路的各種裝置*

首先，我們需要了解網際網路的真面目。
網際網路並不是在某處存在一個實體。它是由無數電腦透過有線或無線方式相互連接而形成的龐大電腦網路集合體。

網際網路並不是由單一組織營運。它是由角色各不相同的多種組織各自提供網路、相互連接而構成的。

![參與網際網路的組織](./img/2.svg)

*參與網際網路的組織*

::: danger 關於「約8萬個組織」的補充
「約8萬個組織」這個數字是以AS號碼的分配數量為依據，而實際上存在擁有多個AS號碼的組織，因此這個數字並不精確。
:::

## 並非路徑上的每個人都值得信任

網際網路上有各式各樣的組織自由參與。因此，路徑上存在的所有組織與通訊設備，不一定都值得信任。
由於個人也能取得AS號碼，其中也可能有人懷著惡意營運網路。

視通往通訊對象的路徑而定，通訊也可能經過由惡意人士營運的通訊設備。

![潛藏危險的網際網路](../../01_overview/img/3.svg)

*潛藏危險的網際網路*

那麼，如果路徑上存在不可信任的通訊設備，會發生什麼事呢？

首先能想到的是通訊內容遭到竊聽。若以明文通訊，路徑上的通訊設備就能直接讀取通訊內容。
例如，登入網站時輸入的ID與密碼、信用卡號碼等機密資訊，都會完全暴露給路徑上的通訊設備。

![第三方竊聽](./img/4.svg)

其次是通訊內容遭到竄改。介入路徑的攻擊者不只能讀取通訊內容，還能改寫它。

![中間人攻擊造成的竄改](./img/5.svg)

再來是通訊對象遭到冒充。通訊對象可能不是真正的伺服器，而是攻擊者準備的假伺服器。

即使能夠加密通訊、也能偵測通訊內容的竄改，只要對方是假的，我們就等於是主動把機密資訊交給對方。

![冒充正規網站進行通訊](./img/6.svg)

## 史諾登事件

也許有人會想：「竊聽這種事，現實中應該很少發生吧？」然而，確實有事例揭露了大規模的通訊竊聽。最具代表性的就是2013年6月曝光的史諾登事件。

前CIA（Central Intelligence Agency：美國中央情報局）職員、當時任職於NSA（National Security Agency：美國國家安全局）承包商的愛德華·史諾登，將NSA的機密文件提供給新聞媒體，揭露了NSA進行大規模監控活動的事實。英國《衛報》[^guardian-prism]與美國《華盛頓郵報》[^wapo-prism]根據所提供的文件，報導了NSA在名為PRISM的計畫下，從大型IT企業等處蒐集通訊資料。圖4是說明PRISM的NSA內部資料。

![列出PRISM所蒐集之企業與資料的NSA投影片](../../01_overview/img/11.png)

*說明PRISM蒐集內容的NSA內部資料[^prism-slides]*

此外，同年10月，《華盛頓郵報》報導了NSA從連接Google與Yahoo!資料中心之間的線路攔截通訊[^wapo-muscular]。

史諾登事件讓「通訊內容可能被他人看見」的認知廣為人知。IETF於2014年發布[RFC 7258](https://datatracker.ietf.org/doc/html/rfc7258)，將大規模監控視為一種攻擊，並要求在IETF制定規格時考量對大規模監控的對策。

史諾登事件是國家層級的特殊事例，但它是說明資訊確實可能在通訊路徑上遭到窺視的代表性例子。危險的不只是惡意組織，我們所信任的組織也可能在暗中監控通訊。正因如此，以TLS加密通訊才顯得重要。

## 什麼是TLS

在這樣危險的網際網路上，用來進行安全通訊的就是TLS（Transport Layer Security）。最新版本是TLS 1.3，於2018年由IETF標準化為[RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)。2026年7月，對其內容加以修正的修訂版[RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846)發布，現在RFC 9846就是TLS 1.3的規格。

RFC 9846對TLS的目的描述如下。

> The primary goal of TLS is to provide a secure channel between two communicating peers; the only requirement from the underlying transport is a reliable, in-order data stream.
> <br><br>
>譯）TLS的主要目的是在進行通訊的兩個對等端之間提供安全的通道。對下層傳輸唯一的要求，是一條可靠且保證順序的資料串流。
>
> 來源：[RFC 9846 §1 Introduction](https://datatracker.ietf.org/doc/html/rfc9846#section-1)

RFC 9846接在這段引文之後，列出了安全通道應具備的三項性質：認證（Authentication）、機密性（Confidentiality）與完整性（Integrity）。這三項性質分別對應冒充、竊聽與竄改，並且即使存在能完全控制網路的攻擊者，也應該成立。

## TLS在哪裡運作

在TCP/IP模型中，TLS正好運作於傳輸層與應用層的交界處。由於TLS以疊在TCP之上的形式實作，在模型上也常被當作應用層的一部分，俗稱「第4.5層」。TLS無法完美對應到OSI參考模型，但大致相當於會議層到表現層（第5至6層）。

因此，被加密的只有比TLS更上層的訊息。TCP與IP的標頭仍維持明文，所以從路徑上可以看到通訊對象的IP位址與連接埠號碼。

## TLS的歷史

TLS是SSL的後繼規格，現今以TLS為標準。

SSL原本是Netscape公司開發的協定，從TLS 1.0起由IETF接手標準化，規格以RFC的形式公開。各版本的規格與現況如表1所示。

| 版本 | 規格 | 發布年份 | 現況 |
| --- | --- | --- | --- |
| SSL 2.0 | （Netscape公司的規格） | 1995 | 依[RFC 6176](https://datatracker.ietf.org/doc/html/rfc6176)禁止使用（2011） |
| SSL 3.0 | [RFC 6101](https://datatracker.ietf.org/doc/html/rfc6101)（作為歷史文件記錄） | 1996 | 依[RFC 7568](https://datatracker.ietf.org/doc/html/rfc7568)廢止（2015） |
| TLS 1.0 | [RFC 2246](https://datatracker.ietf.org/doc/html/rfc2246) | 1999 | 依[RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996)廢止（2021） |
| TLS 1.1 | [RFC 4346](https://datatracker.ietf.org/doc/html/rfc4346) | 2006 | 依[RFC 8996](https://datatracker.ietf.org/doc/html/rfc8996)廢止（2021） |
| TLS 1.2 | [RFC 5246](https://datatracker.ietf.org/doc/html/rfc5246) | 2008 | 現役（可使用） |
| TLS 1.3 | [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446)、修訂版[RFC 9846](https://datatracker.ietf.org/doc/html/rfc9846) | 2018、2026 | 現役（最新版，建議使用） |

*SSL/TLS各版本及其現況*

此外，SSL 1.0在設計階段就被發現漏洞，從未公開發布。

::: tip 關於「SSL」這個稱呼
在網站上啟用TLS加密通訊，有時會被稱為「SSL化」，TLS所使用的伺服器憑證也有時被稱為「SSL憑證」。這些是SSL時代遺留下來、至今仍廣泛使用的稱呼，但現在的網站幾乎不會使用SSL，即使寫著「SSL」，也可以認為實際上使用的是TLS。
:::

## 參考文獻

本頁圖片中所使用標誌的出處整理於[參考文獻](/zh-tw/references#引言圖片-繁體中文版-中使用的標誌)。

[^guardian-prism]: G. Greenwald, E. MacAskill, "NSA Prism program taps in to user data of Apple, Google and others", The Guardian, 2013. [文章](https://www.theguardian.com/world/2013/jun/06/us-tech-giants-nsa-data)

[^wapo-prism]: B. Gellman, L. Poitras, "U.S. intelligence mining data from nine U.S. Internet companies in broad secret program", The Washington Post, 2013. [文章](https://www.washingtonpost.com/investigations/us-intelligence-mining-data-from-nine-us-internet-companies-in-broad-secret-program/2013/06/06/3a0c0da8-cebf-11e2-8845-d970ccb04497_story.html)

[^prism-slides]: National Security Agency, "PRISM/US-984XN Overview", 2013. [Internet Archive](https://archive.org/details/NSA-PRISM-Slides)

[^wapo-muscular]: B. Gellman, A. Soltani, "NSA infiltrates links to Yahoo, Google data centers worldwide, Snowden documents say", The Washington Post, 2013. [文章](https://www.washingtonpost.com/world/national-security/nsa-infiltrates-links-to-yahoo-google-data-centers-worldwide-snowden-documents-say/2013/10/30/e51d661e-4166-11e3-8b74-d89d714ca4dd_story.html)
