# iOS 出行分组配置

独立的 Shadowrocket 配置，供在中国大陆时按域名选择不同出口。现有日常 iOS、Home 大陆版和安卓配置不受影响。

下载地址：

https://raw.githubusercontent.com/QmQsun/Shadowrocket-Rules/main/sr_ios_travel.conf

## 手机使用

1. 先在 Shadowrocket 中保留已有的 `TW3 台湾` 和 `自建新加坡-iPhone` 节点。本配置不包含节点密码、订阅地址或服务器凭据。
2. 在“配置”中从上面的 URL 下载并启用本配置；全局路由选择“配置”，让分流规则生效。
3. 在策略组中检查 `Service` 已选中 `TW3 台湾`，`Overseas` 已选中 `自建新加坡-iPhone`。两个组都允许手动改选其他已有节点。
4. 更新配置、更新订阅或节点改名后，再检查两个组。默认名称不存在时，不能保证仍选中原来的节点；应先选好再使用。

请勿用全局“代理”模式代替“配置”模式：全局代理不会执行这里的两组分流。此配置未在 iPhone 上实际导入测试，首次使用请核对两组选择和连接日志。

## 分流顺序

1. 本地网络直连。
2. 保留现有审阅过的 UDP 端点保护及附件中服务域名/IP 的 UDP 443 拦截。
3. Claude、GPT、Gemini、Google 及附件中相关服务走 `Service`。包括 Google 官方国家域名表、YouTube、相关支付、遥测及共享托管域名。
4. Dropbox、WhatsApp、Yahoo 等附件中的其他海外服务走 `Overseas`。
5. 附件中适合手机的明确直连项保持直连。
6. GFWList 可安全转换的域名直连例外保持直连，其余 GFWList 规则走 `Overseas`。上面的明确服务规则优先，因此 GFWList 内的 Google 直连例外不会覆盖 `Service`。
7. 其余中国大陆 GeoIP 直连；最后由 `Overseas` 兜底。

这是按域名/IP 分流，不是按 App 身份识别。共享域名（例如 Cloudflare、Stripe、Firebase）也可能承载其他 App 的流量；新域名和规则未覆盖的连接不能据此保证固定出口。节点不支持 UDP 时配置为拒绝，不回落直连；节点故障也不是自动改选其他节点的条件。

WhatsApp 等语音/视频通话仍依赖所选节点的 UDP 能力。没有照搬桌面配置中影响所有 App 的 UDP 443 拦截；已有的特定共享 STUN 端点拦截仍可能影响使用这些端点的通话。

DNS 使用大陆可达的阿里与 DNSPod DoH，禁用系统 DNS 回落；这不表示所有 DNS 查询都经由 `Service`，也不是完整 DNS 隐私保证。IPv6 关闭。本配置不启用 MITM，也未导入日常配置的整套广告拦截库。

## 来源与转换

- 用户提供的桌面规则只提取 `rules`，不发布任何节点或订阅信息。`Review.json` 记录规则数量、规则内容摘要及排除类型。Windows 进程规则、桌面端口规则、全局 UDP 443 拦截和旧默认路由不直接移植。
- [GFWList](https://github.com/gfwlist/gfwlist) 固定到 `Upstream/Sources.json` 记录的提交，保留原始 Base64 输入和校验和。
- [Google 官方域名表](https://www.google.com/supported_domains) 补齐国家域名。
- 策略组语法参考 [Shadowrocket 配置示例](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/blob/release/lazy.conf)。
- DNSPod 使用其[官方公布的域名 DoH 地址](https://docs.dnspod.cn/notices/mian-fei-ban-dot-dohbu-zai-gong-kai-ipjie-ru-de-gong-gao/)。

GFWList 是 URL 过滤规则；这里转换为 Shadowrocket 的域名/IP 规则。代理 URL 的路径限制会扩大为域名范围，并在 `Build-info.json` 中逐项记录。无法安全转换的已审阅复杂直连例外被省略，保留代理兜底。新增未知语法、路径级直连例外、源校验失败、许可变化或规则数量变化超过 15% 时，构建失败并保留上一份配置。

GFWList 衍生规则依据 LGPL-2.1 提供；许可证全文在 [Upstream/GFWList-LICENSE.txt](Upstream/GFWList-LICENSE.txt)。原始输入与转换脚本均在此目录公开。其他项目文件的既有许可不受影响。

## 构建与更新

```sh
python -B -m unittest discover -s Travel -p 'test_*.py' -v
python -B Travel/build.py
python -B Travel/build.py --refresh
```

默认使用已固定的输入，输出可复现；`--refresh` 先验证新来源，再一起写入新配置与来源快照。静态测试检查优先级、域名/IP 边界、定向 UDP 和异常输入，不模拟 iOS 网络栈。

独立 GitHub Actions 工作流每周一北京时间 04:37 计划刷新公开来源，也支持手动运行。GitHub 定时任务可能延迟；失败时不会发布不完整结果。手机是否自动拉取仍取决于 Shadowrocket 的配置更新设置，也可以手动更新此 URL。
