<img src="shadowsocks-csharp/Resources/ssw128.png" alt="[logo]" width="48"/> Shadowsocks for Windows
=======================

[![Build](https://github.com/Yeet-Masta/shadowsocks-windows/actions/workflows/build.yml/badge.svg)](https://github.com/Yeet-Masta/shadowsocks-windows/actions/workflows/build.yml)

[中文说明]

## Features

1. System proxy configuration
2. PAC mode and global mode
3. [GeoSite] and user rules
4. Supports HTTP proxy
5. Supports server auto switching
6. Supports UDP relay (see Usage)
7. Supports plugins
8. Supports AEAD ciphers and Shadowsocks 2022 (SIP022), including multi-user identity headers

## Downloads

Download the latest release from [release page].

## Requirements

64-bit Windows 10 1809 or later. The release is a self-contained single file:
no .NET runtime or Visual C++ redistributable needs to be installed.

## Basics

1. Find Shadowsocks icon in the notification tray
2. You can add multiple servers in servers menu
3. Select `Enable System Proxy` menu to enable system proxy. Please disable other
proxy addons in your browser, or set them to use system proxy
4. You can also configure your browser proxy manually if you don't want to enable
system proxy. Set Socks5 or HTTP proxy to 127.0.0.1:1080. You can change this
port in `Servers -> Edit Servers`

## PAC

- The PAC rules are generated from the geosite database in [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community).
- Generation modes: whitelist mode and blacklist mode.
- Domain groups: `geositeDirectGroups` and `geositeProxiedGroups`.
    - `geositeDirectGroups` is initialized with `cn` and `geolocation-!cn@cn`.
    - `geositeProxiedGroups` is initialized with `geolocation-!cn`.
- To switch between different modes, modify the `geositePreferDirect` property in `gui-config.json`
    - When `geositePreferDirect` is false (default), PAC works in whitelist mode. Exception rules are generated from `geositeDirectGroups`. Unmatched domains goes through the proxy.
    - When `geositePreferDirect` is true, PAC works in blacklist mode. Blocking rules are generated from `geositeProxiedGroups`. Exception rules are generated from `geositeDirectGroups`. Unmatched domains are connected to directly.
- Starting from 4.3.0.0, shadowsocks-windows defaults to whitelist mode with Chinese domains excluded from connecting via the proxy.
- The new default values make sure that:
    - When in whitelist mode, Chinese domains, including non-Chinese companies' Chinese CDNs, are connected to directly.
    - When in blacklist mode, only non-Chinese domains goes through the proxy. Chinese domains, as well as non-Chinese companies' Chinese CDNs, are connected to directly.

### User-defined rules

- To define your own PAC rules, it's recommended to use the `user-rule.txt` file.
- You can also modify `pac.txt` directly. But your modifications won't persist after updating geosite from the upstream.

For Windows10 Store and related applications, please execute the following command under Admin privilege:
```
netsh winhttp import proxy source=ie
```

## Server Auto Switching

1. Load balance: choosing server randomly
2. High availability: choosing the best server (low latency and packet loss)
3. Choose By Total Package Loss: ping and choose. Please also enable
   `Availability Statistics` in the menu if you want to use this
4. Write your own strategy by implement IStrategy interface and send us a pull request!

## UDP

For UDP, you need to use SocksCap or ProxyCap to force programs you want
to be proxied to tunnel over Shadowsocks

## Multiple Instances

If you want to manage multiple servers using other tools like SwitchyOmega,
you can start multiple Shadowsocks instances. To avoid configuration conflicts,
copy Shadowsocks to a new directory and choose a different local port.

## Plugins

If you would like to connect to server via a plugin, please set the plugin's
path (relative or absolute) on Edit Servers form.
_Note_: Forward Proxy will not be used while a plugin is enabled.

Details:
[Working with non SIP003 standard Plugin].

## Global hotkeys

Hotkeys could be registered automatically on startup.
If you are using multiple instances of Shadowsocks,
you must set different key combination for each instance.

### How to input?

1. Put focus in the corresponding textbox.
2. Press the key combination that you want to use.
3. Release all keys when you think it is ready.
4. Your input appears in the textbox.

### How to change?

1. Put focus in the corresponding textbox.
2. Press BackSpace key to clear content.
3. Re-input new key combination.

### How to deactivate?

1. Clear content in the textbox that you want to deactivate,
if you want to deactivate all, please clear all textboxes.
2. Press OK button to confirm.

### Meaning of label color

- Green: This key combination is not occupied by other programs and register successfully.
- Yellow: This key combination is occupied by other programs and you have to change to another one.
- Transparent without color: The initial status.

## Encryption methods

| Method | Notes |
| --- | --- |
| `2022-blake3-aes-128-gcm` | Shadowsocks 2022. Key: 16 random bytes, base64. |
| `2022-blake3-aes-256-gcm` | Shadowsocks 2022. Key: 32 random bytes, base64. |
| `2022-blake3-chacha20-poly1305` | Shadowsocks 2022. Key: 32 random bytes, base64. No multi-user. |
| `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm` | Classic AEAD. |
| `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305` | Classic AEAD. |
| `none` / `plain` | No encryption. Only use with a plugin that encrypts. |

Shadowsocks 2022 methods need a real key, not a password. Use the **Generate**
link in `Edit Servers` to create one, and copy it to the server. For a
multi-user AES server enter `identityKey:userKey`. The client clock must be
within 30 seconds of the server's.

For classic methods, Edit Servers warns about short or common passwords; the
generated passwords are 128-bit random.

Stream ciphers (`rc4-md5`, `aes-*-cfb`, `chacha20` ...) were removed in 4.2 and
are still not supported. All crypto is managed code (.NET plus BouncyCastle);
`libsscrypto.dll` is no longer used.

## Security notes

- **Online config (SIP008) and ss:// links are untrusted.** Servers from them may
  name a plugin only by plain file name, never with arguments, and that program
  must be in the application folder or its `plugins` subfolder. Online config
  URLs must be `https://`. A plugin path you type yourself is used as given.
- **Passwords are encrypted at rest.** `gui-config.json` stores server passwords
  with Windows DPAPI (current user) and marks them with `"password_protected": true`.
  Plain-text passwords from older versions are read and encrypted on the next save.
  A config copied to another user or computer can no longer decrypt them; enter
  the passwords again in that case.
- **Config writes are atomic.** The config is written to a temporary file and
  then swapped in; the previous version is kept as `gui-config.json.bak` and used
  if the main file is unreadable.
- **Updates are verified.** A downloaded update is only offered if its SHA-256
  matches the digest GitHub publishes for the release asset (or a `.hash` file
  next to it).
- Verbose logging does not write keys, passwords or decrypted data.

## Server Configuration

Please visit [Servers] for more information.

## Experimental

[Experimental Features]

## Development

### Layout

| Project | Target | What it is |
| --- | --- | --- |
| `shadowsocks-csharp` | `net10.0-windows` | The WinForms tray app. |
| `Shadowsocks.Net` | `net10.0` | Cross-platform core: ciphers, TCP/UDP codecs (AEAD and 2022), SOCKS5, relays. No Windows APIs. |
| `Shadowsocks.Net.Tests` | `net10.0` | Tests for the core, plus interop tests against shadowsocks-rust. Runs on Linux and Windows. |
| `test` | `net10.0-windows` | Older tests for the Windows app (URL parsing, hotkeys...). |

### Build

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (`global.json`
pins the 10.0 feature bands). Visual Studio 2026 works, as does the command line on
Windows or Linux:

```
dotnet build shadowsocks-csharp/shadowsocks-csharp.csproj -c Release -p:Platform=x64
dotnet publish shadowsocks-csharp/shadowsocks-csharp.csproj -c Release -p:Platform=x64 -o out
```

`out/Shadowsocks.exe` is the self-contained single-file build. Cross-compiling
from Linux works because the project sets `EnableWindowsTargeting`.

### Tests

```
dotnet test Shadowsocks.Net.Tests
```

The interop tests start a real `ssserver` from
[shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) and run TCP and
UDP traffic through it with every method. They look for `ssserver` on `PATH`,
or in the `SSSERVER` environment variable; without one they are reported as
inconclusive, not failed. `xchacha20-ietf-poly1305` needs a server built with
`--features aead-cipher-extra`:

```
cargo install shadowsocks-rust --features aead-cipher-extra --bin ssserver
SSSERVER=~/.cargo/bin/ssserver dotnet test Shadowsocks.Net.Tests
```

The Windows-only tests (DPAPI, `test/`) need Windows.

### Forks

The update checker and the Help > "About..." menu item use one constant,
`UpdateChecker.UpdateRepository` in
`shadowsocks-csharp/Controller/Service/UpdateChecker.cs`. Set it to your
`owner/repo` so your users get your releases. Releases must attach the
`.zip` assets; GitHub publishes their SHA-256, which the updater checks.

The GitHub Actions workflow in `.github/workflows/build.yml` builds the app,
runs the tests and uploads the single-file build. It runs unchanged in a fork.

It is recommended to share your idea on the Issue Board before you start to work,
especially for feature development.

## License

[GPLv3]

## Open Source Components / Libraries

```
BouncyCastle.Cryptography (MIT) https://www.bouncycastle.org/csharp/
CommandLineParser (MIT)         https://github.com/commandlineparser/commandline
Google.Protobuf (BSD-3)         https://github.com/protocolbuffers/protobuf
Newtonsoft.Json (MIT)           https://www.newtonsoft.com/json
NLog (BSD-3)                    https://nlog-project.org
ZXing.Net (Apache 2.0)          https://github.com/micjahn/ZXing.Net

Privoxy 4.1.0 (GPLv2)  https://www.privoxy.org
Sysproxy ()            https://github.com/Noisyfox/sysproxy
```



[release page]: https://github.com/Yeet-Masta/shadowsocks-windows/releases
[GeoSite]:      https://github.com/v2fly/domain-list-community
[Servers]:      https://github.com/shadowsocks/shadowsocks/wiki/Ports-and-Clients#linux--server-side
[中文说明]:     https://github.com/shadowsocks/shadowsocks-windows/wiki/Shadowsocks-Windows-%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E
[GPLv3]:        https://github.com/Yeet-Masta/shadowsocks-windows/blob/master/LICENSE.txt
[Working with non SIP003 standard Plugin]: https://github.com/shadowsocks/shadowsocks-windows/wiki/Working-with-non-SIP003-standard-Plugin
[Experimental Features]: https://github.com/shadowsocks/shadowsocks-windows/wiki/Experimental