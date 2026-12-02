# CCZU 有线宽带上网助手

常州大学（CCZU）校园有线网络的宽带上网助手开源实现。使用 macOS 自带的 `pppd` 进行 PPP 认证，使用用户态 PPPoE 桥接程序处理以太网链路，并兼容中国移动宽带客户端的用户名编码。项目为非官方实现，需要可用的校园有线网络和本人获准使用的宽带账号。

## 适配平台

| 平台 | v1.0.0 支持范围 |
| --- | --- |
| Apple Silicon Mac（arm64） | macOS 26.0 及以上，系统需提供 `/usr/sbin/pppd` |
| Intel Mac、Windows、Linux | 本版本未提供安装包 |

原有拨号桥接已在 Mac mini 上使用。本发行包在 macOS 26.6.2（arm64）上完成编译、离线协议测试和安装包检查。

## 安装和拨号

1. 从 [GitHub Releases](https://github.com/nanfxqs/cmcc-mac-adapter/releases) 下载 `CCZUWired-1.0.0-macos-arm64.pkg` 和 `SHA256SUMS.txt`。在下载目录运行 `shasum -a 256 -c SHA256SUMS.txt` 校验文件。
2. 此版本安装包未签名、未公证。确认来源和校验值后，在终端用管理员权限安装。

   ```sh
   sudo /usr/sbin/installer -pkg ./CCZUWired-1.0.0-macos-arm64.pkg -target /
   ```

3. 接入校园网线，运行 `networksetup -listallhardwareports` 找到有线接口。先断开同一接口上的其他 PPPoE 会话，再运行下面的命令，将 `en0` 替换为对应接口。

   ```sh
   sudo /Library/CCZUWired/cczu-wired en0
   ```

4. 按提示输入宽带账号和密码。安装包不写入登录项或启动服务，拨号在终端前台运行。连接期间会请求使用 PPP 默认路由和对端 DNS。按 `Ctrl+C` 断开，拨号用的临时凭据文件会清理。

卸载前先断开会话，再移除程序目录和安装收据。

```sh
sudo rm -r /Library/CCZUWired
sudo /usr/sbin/pkgutil --forget io.github.nanfxqs.cczu-wired
```

## 源码和构建

- `userspace-pppoe/pppoe_bridge.c` 使用 macOS BPF 收发 PPPoE 帧，并通过伪终端与 `pppd` 交换 PPP 数据。
- `userspace-pppoe/pppoe_proto.c` 实现 PPPoE 与异步 HDLC 的协议处理。
- `cmcc_username.py` 是用户名编码的独立 Python 参考实现。拨号程序包含同一算法，安装包无需 Python。
- `packaging/` 提供拨号入口和 macOS 安装包构建脚本。

在 Apple Silicon Mac 上安装 Xcode Command Line Tools，运行以下命令即可构建和离线测试。

```sh
make -C userspace-pppoe check test
packaging/build-pkg.sh 1.0.0
```

安装包生成在 `dist/`。源码按 [MIT 许可证](LICENSE) 发布。
