# CCZU 有线宽带上网助手

常州大学（CCZU）校园有线网络的宽带上网助手开源实现。使用 macOS 自带的 `pppd` 进行 PPP 认证，使用用户态 PPPoE 桥接程序处理以太网链路，并兼容中国移动宽带客户端的用户名编码。项目为非官方实现，需要可用的校园有线网络和本人获准使用的宽带账号。

## 适配平台

| 平台 | v1.1.0 支持范围 |
| --- | --- |
| Apple Silicon Mac（arm64） | macOS 26.0 及以上，系统需提供 `/usr/sbin/pppd` |
| Intel Mac、Windows、Linux | 本版本未提供安装包 |

原有拨号桥接已在 Mac mini 上使用。本发行包在 macOS 26.6.2（arm64）上完成编译、离线协议测试和安装包检查。开机拨号配置经过离线验证，未用本版本做重启实拨。

## 安装和拨号

1. 从 [GitHub Releases](https://github.com/nanfxqs/cmcc-mac-adapter/releases) 下载 `CCZUWired-1.1.0-macos-arm64.pkg` 和 `SHA256SUMS.txt`。在下载目录运行 `shasum -a 256 -c SHA256SUMS.txt` 校验文件。
2. 此版本安装包未签名、未公证。确认来源和校验值后，在终端用管理员权限安装。

   ```sh
   sudo /usr/sbin/installer -pkg ./CCZUWired-1.1.0-macos-arm64.pkg -target /
   ```

3. 接入校园网线，运行 `networksetup -listallhardwareports` 找到有线接口。先断开同一接口上的其他 PPPoE 会话，再运行下面的命令，将 `en0` 换成对应接口。

   ```sh
   sudo /Library/CCZUWired/cczu-wired enable en0
   ```

4. 输入一次宽带账号和密码。命令会立即启动拨号服务，并让 macOS 在以后每次开机时启动它，无需登录。网线未就绪或会话断开时，`launchd` 会重试，两次启动至少间隔 30 秒。实际连通仍取决于校园网和账号认证。

开机拨号需要在本机保存凭据。凭据以明文存于 `/Library/Application Support/CCZUWired/dial.conf`，目录与文件仅允许 root 访问。安装包本身不会自动录入凭据或启用服务。已部署 `local.cmcc.daily` 的机器应继续使用原服务，或先停用它再切换。

## 查看状态、停用与手动拨号

```sh
sudo /Library/CCZUWired/cczu-wired status
sudo /Library/CCZUWired/cczu-wired disable
```

`status` 显示 launchd 作业状态。用 `route -n get default` 检查默认路由是否走 `ppp0` 等 PPP 接口。`disable` 停止自动拨号并删除保存的凭据。更新接口或凭据时，重新运行 `enable` 即可。

也可在停用自动拨号后运行 `sudo /Library/CCZUWired/cczu-wired en0`，按提示临时输入账号和密码，按 `Ctrl+C` 断开。两种拨号模式都会请求使用 PPP 默认路由和对端 DNS。

卸载前先运行 `disable`，再移除程序目录和安装收据。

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
packaging/build-pkg.sh 1.1.0
```

安装包生成在 `dist/`。源码按 [MIT 许可证](LICENSE) 发布。
