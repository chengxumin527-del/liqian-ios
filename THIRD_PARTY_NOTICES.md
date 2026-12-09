# Third-party notices

## Signing approach

Mach-O CMS signatures in this repository are an independent Swift implementation of the public code-signature blob layout (CodeDirectory, requirements, entitlements, PKCS#7). The same approach is implemented by [zsign](https://github.com/zhlynn/zsign), which is MIT licensed. zsign’s source is not copied into this repository.

## Apple developer portal

Login and provisioning requests follow the documented developer-website flow used by the MIT-licensed fastlane spaceship client: Apple ID sign-in at `idmsa.apple.com`, then `developer.apple.com/services-account`. The Ruby client is not copied here. A fallback call uses Apple’s Xcode-style developer-services endpoint. No Anisette provider is bundled, and Apple ID passwords are not sent anywhere except Apple.

## WWDR certificates

`LiQian/Resources/*.cer` are Apple’s public Worldwide Developer Relations intermediate certificates, downloaded from `https://www.apple.com/certificateauthority/`. They are not private signing keys.

## Not included

SideStore and AltStore are not vendored. Their licenses (AGPL-3.0 and GPL-3.0) do not allow copying their source into this MIT-licensed app. libimobiledevice is also not vendored. The lockdown, usbmux, and AFC framing in this app is an independent implementation of those on-device protocols.

The app links the system zlib for ZIP inflate and deflate.
