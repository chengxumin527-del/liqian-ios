# 璃签

在 iPhone 上用**你自己的 Apple ID** 给 IPA 做个人开发签名，然后导出已签名的 IPA。需要安装回这台手机时，走本机配对通道（LocalDevVPN + 配对记录），调用系统自己的安装服务。

璃签不会使用共享、泄露或企业证书，也不会关掉 Apple 的代码签名校验。

## 能做到

- 导入 IPA。
- 用你的 Apple ID、密码和双重认证验证码，向 Apple 开发者网站申请**个人开发证书**和**开发描述文件**（`limited` / iOS Development，证书类型 `5QPB9NHCEI`）。企业（In-House）团队会被拒绝。
- 在手机上按 Mach-O CMS 格式重签名：写入 CodeDirectory、权限、描述文件和 PKCS#7 签名。App Store 加密包会直接拒绝，不会改掉加密标记。
- 用系统分享表导出已签名 IPA，文件也会出现在「文件」App 的璃签目录里。
- 检测 LocalDevVPN 的回环地址（默认 `10.7.0.1`）。iOS 27 及以后可以尝试本机自己配对；更早的系统导入电脑上生成的配对文件。配对成功后，通过 lockdown 的 `installation_proxy` 请求系统安装。

签名核心有单元测试：摘要、ZIP、页面哈希、企业描述文件拒绝、加密二进制拒绝、密码和私钥打码、iOS 27 配对策略。这些测试不需要真实 Apple ID。

## 做不到

- **没有配对通道时，不能把签好的 IPA 装进这台手机。** iOS 应用不能像电脑插 USB 那样给自己装另一个 App。导出可以，安装必须走下面的本机通道。
- **iOS 17 到 26 的 RemoteXPC 隧道没有做完。** 这一段是 SideStore 用独立的设备协议栈完成的。璃签只实现了 lockdown / usbmux / AFC / `installation_proxy` 这条 plist 通道。如果系统把安装服务只放在 RemoteXPC 上，安装会失败，并在界面上说明原因；已签名的 IPA 仍然可以导出。
- 登录走 GrandSlam（`gsa.apple.com`），设备校验向这台手机自己的系统框架要，不再把密码 POST 到网页登录接口。没有用真实 Apple ID 验证过。如果系统不给出本机校验数据，登录会停在一句中文说明上，不会把 Apple 的网页贴进界面。
- **没有用真实 Apple ID 和真机跑通过登录或安装。** 描述文件大约 7 天后过期、App ID 数量有限，都是 Apple 对免费个人团队的限制。
- 个人开发描述文件盖不住的权限（推送、App Group 等）不会被偷偷写回去。原包若依赖这些权限，安装可能被系统拒绝。
- 应用读不到 UDID。UDID 来自配对通道，或由你从电脑粘贴。没有 UDID 就做不出包含这台设备的开发描述文件。

## 安装前要打开

1. **开发者模式**：设置 → 隐私与安全性 → 开发者模式，按提示重启。
2. **Wi-Fi**，手机保持解锁。Apple 会检查这条 VPN 地址像不像当前局域网。
3. **LocalDevVPN**（App Store）并连接。默认把本机服务映到 `10.7.0.1`。lockdown 端口默认 `62078`，usbmux 端口默认 `27015`，都可以在设置里改。通道只接受本机和局域网地址。
4. **你自己的 Apple ID**。不要用别人的证书。

### 配对和系统版本

- **iOS 27 及以后**：可以尝试由这台手机给自己配对。若系统弹出信任提示，按提示确认。失败时仍可导入配对文件。
- **更早的系统**：不能自己配对。用电脑上的配对工具生成文件再导入。iOS 17.4 及以后通常是远程配对文件，更早的系统通常是 lockdown 配对文件。远程配对文件可以保存，但 RemoteXPC 本身还没有实现。

## 密码

- 密码只出现在发往 Apple 的登录请求里，以及你明确打开「留在本机钥匙串」时的本机钥匙串条目。
- 钥匙串不同步到 iCloud（`kSecAttrSynchronizable = false`，`AfterFirstUnlockThisDeviceOnly`）。
- 日志和界面错误会打码密码、验证码、`myacinfo` 和私钥。
- 不向 Apple 以外的服务器发送账号。

## 在没有 Mac 的情况下得到未签名安装包

仓库里的 GitHub Actions（`.github/workflows/unsigned-ipa.yml`）会：

1. `swift test`
2. `xcodebuild -project LiQian.xcodeproj -scheme LiQian -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY=""`
3. 把产物打成 `Payload/LiQian.app`，再压成 IPA 并上传 artifact

这个 IPA 没有签名。要用你的 Apple ID 在另一台已装好的签名工具上签一次，才能装到手机里，然后才能用璃签去签其他 IPA。Actions 运行在 macOS 托管 runner 上，不需要你自己有 Mac。

当前仓库是 Origin 上的私有草稿。把同一份代码推到 GitHub 之后，上面的 workflow 才会在 GitHub 上跑。


## 在 Mac 上本地编译，并用 USB 安装

不想等 GitHub Actions 时，可以在一台装了 Xcode 的 Mac 上本地打出同样的 IPA。编译 iOS 应用需要 macOS，Windows 不能跑 `xcodebuild`。

```bash
scripts/build-local-ipa.sh
```

默认产物是 `LiQian-unsigned.ipa`，没有签名，和 Actions 上传的未签名包一样。中间文件在 `build-local/`。

如果这台 Mac 的 Xcode 已经登录了你自己的开发者账号，可以让 Xcode 签名：

```bash
DEVELOPMENT_TEAM=你的团队ID scripts/build-local-ipa.sh
```

产物是 `LiQian-signed.ipa`。不要使用共享或企业证书。

手机用 USB 连上电脑后，安装：

```bash
scripts/install-usb.sh LiQian-unsigned.ipa
```

脚本按这个顺序找安装工具：`tidevice`，然后 `ios-deploy`（只接受 `.app`），然后 Mac 上的 `xcrun devicectl`。多台设备时设置 `UDID=设备UDID`。

Windows 上可以用已安装的 tidevice 安装已经打好的 IPA，但不能在 Windows 上编译。未签名的 IPA 会被未越狱的 iOS 拒绝安装。要装进手机，需要先用你自己的 Apple ID 签好这个包。

## 许可证

本仓库代码使用 MIT。详见 `LICENSE` 和 `THIRD_PARTY_NOTICES.md`。

签名实现是独立的 Swift 代码，思路与 MIT 许可的 [zsign](https://github.com/zhlynn/zsign) 相同，没有复制它的源码。没有复制 SideStore（AGPL-3.0）或 AltStore（GPL-3.0）。
