# 专栏：Certificate Transparency

CT（Certificate Transparency：证书透明度）是把证书颁发机构签发的证书记录到任何人都能查看的日志中的机制。CT的规范是[RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962)及其修订版[RFC 9162](https://datatracker.ietf.org/doc/html/rfc9162)。

## 无法察觉证书颁发机构不正当签发的问题

证书颁发机构能够为任意域名签发证书。反过来说，一旦证书被错误地或不正当地签发，攻击者就能冒充该证书中所写域名的服务器。PKI的信任建立在证书颁发机构会正确行事这一前提之上。

2011年，发生了一起打破证书颁发机构会正确行事这一前提的事件。攻击者入侵了荷兰证书颁发机构DigiNotar的服务器，不正当地签发了包括\*.google.com在内的531张证书。此外，攻击者还使用不正当的证书，主要对伊朗的用户发起了中间人攻击。DigiNotar的记录中留有约30万条收到\*.google.com不正当证书的终端的IP地址，其中99%以上来自伊朗。\*.google.com的不正当证书是在签发一个多月之后才被发现的[^prins2011]。Chrome等浏览器不再信任DigiNotar[^adkins2011]，该公司于同年9月破产[^vasco2011]。

问题在于，即使证书颁发机构签发了不正当的证书，域名的所有者和用户都没有察觉的手段。证书颁发机构签发了什么样的证书，从外部是看不到的。

## 通过CT日志发现不正当签发

在CT中，证书颁发机构把签发的所有证书都登记到CT日志中。CT日志把SCT（Signed Certificate Timestamp：签名证书时间戳）作为登记的证据返回给证书颁发机构，证书颁发机构把SCT嵌入证书中。

CT不是防止不正当签发的机制，而是让不正当签发能够被发现的机制。RFC 6962的说明如下。

> The logs do not themselves prevent misissue, but they ensure that interested parties (particularly those named in certificates) can detect such misissuance.
> <br><br>
> 译）日志本身并不防止不正当签发，但能让利益相关者（尤其是证书中列有其名称的一方）发现不正当签发。
>
> 来源：[RFC 6962 §1 Informal Introduction](https://datatracker.ietf.org/doc/html/rfc6962#section-1)

域名的所有者可以用[crt.sh](https://crt.sh/)这样的检索服务查询CT日志，确认是否存在自己不知道的证书。2015年，Google在CT日志中发现了并非自己申请的google.com证书。签发该证书的是Symantec的证书颁发机构[^somogyi2015]。

## 浏览器强制要求CT

未登记到CT日志中的证书，即使域名的所有者查询CT日志也找不到。要发现不正当签发，就必须让所有证书都登记到CT日志中。

2015年的不正当签发之后，Google要求Symantec让2016年6月1日以后签发的所有证书都支持CT。同时，Google说明对于不支持CT的Symantec证书，在Google的产品中可能会出现显示警告等问题[^sleevi2015]。

目前，Chrome、Safari和桌面版Firefox对于公共证书颁发机构签发的证书，不接受没有SCT的证书。Chrome的说明如下。

> If a connection is attempted in Chrome and no CT information is provided, then the certificate will be rejected as untrusted, and the connection will be blocked.
> <br><br>
> 译）在Chrome中尝试连接时，如果没有提供CT信息，证书将被视为不可信而遭到拒绝，连接将被阻断。
>
> 来源：[Certificate Transparency（Chromium）](https://chromium.googlesource.com/chromium/src/+/main/net/docs/certificate-transparency.md)

Safari也会在服务器的证书不满足[Apple的CT策略](https://support.apple.com/en-us/103214)时使TLS连接失败。桌面版Firefox也从版本135开始，把使用不满足[Mozilla的CT策略](https://wiki.mozilla.org/SecurityEngineering/Certificate_Transparency)的证书的连接视为错误。浏览器信任的证书颁发机构几乎全部都在签发的证书中嵌入了SCT。本书的客户端不验证SCT，因此也会接受未登记到CT日志中的证书。

[^prins2011]: J. R. Prins, "DigiNotar Certificate Authority breach: Operation Black Tulip (Interim Report)", Fox-IT, 2011. [Report](https://www.sec.gov/Archives/edgar/data/1044777/000119312511241796/dex992.htm)

[^adkins2011]: H. Adkins, "An update on attempted man-in-the-middle attacks", Google Online Security Blog, 2011. [Blog](https://security.googleblog.com/2011/08/update-on-attempted-man-in-middle.html)

[^vasco2011]: VASCO Data Security, "VASCO reports range of estimated losses related to DigiNotar bankruptcy and related events", Press Release, 2011. [Web](https://onespan.com/about/news/newsvasco-reports-range-estimated-losses-related-diginotar-bankruptcy-and-related-events)

[^somogyi2015]: S. Somogyi, A. Eijdenberg, "Improved Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/09/improved-digital-certificate-security.html)

[^sleevi2015]: R. Sleevi, "Sustaining Digital Certificate Security", Google Online Security Blog, 2015. [Blog](https://security.googleblog.com/2015/10/sustaining-digital-certificate-security.html)
