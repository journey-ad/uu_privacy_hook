# uu_privacy_hook

macOS（Apple Silicon）下 UU 远程桌面被控端「黑屏防护」去 Logo 纯黑工具。

通过系统级 LaunchDaemon 监听 `UURemoteServer` 启动，并在运行期以 `lldb` 修改内存中的视图挂载指令，保持磁盘二进制与官方签名不变。

## 环境要求

- Apple Silicon（arm64）Mac
- 已安装 Xcode Command Line Tools（`xcode-select --install`）
- 已关闭系统完整性保护 SIP（在恢复模式执行 `csrutil disable`）

## 使用方式

```bash
chmod +x uu_privacy_hook.py

# 安装并启动系统级守护进程
./uu_privacy_hook.py install

# 查看实时日志
tail -f /var/log/uu-privacy-hook.log

# 卸载守护进程并清理系统配置
./uu_privacy_hook.py uninstall
```

若 `UURemote.app` 安装在非默认路径，可通过 `UU_APP` 指定：

```bash
UU_APP="/Applications/Custom/UURemote.app" ./uu_privacy_hook.py install
```

## 说明

- 单文件零外部依赖，兼容 macOS 自带 Python 3.9+。
- 执行 `install` 时会将脚本副本安装至 `/Library/Application Support/uu-privacy-hook/uu_privacy_hook.py`，并注册 `/Library/LaunchDaemons/com.uu-privacy-hook.daemon.plist`；安装完成后移动或删除原文件不影响守护运行。
- 偏移按二进制修改时间自动缓存，UU 远程桌面升级后自动重新定位。
