# Windows Verification Code Extractor

自动从 Windows 通知弹窗中提取验证码，复制到剪贴板。

## 功能

- 🔍 监听 Windows 10/11 右下角通知弹窗
- ⚡ 只读直连 `wpndatabase.db` + `PRAGMA data_version` 变更检测：零 `winrt-*` 依赖、约 `0.2s` 响应、空转 CPU 趋近于 0
- 📋 自动识别数字验证码与字母数字验证密钥，兼容简体、繁体、全角字符和常见英文写法，并复制到剪贴板
- 🛡️ 默认仅监听常见邮件/短信来源（`QQ` 默认仅放行邮件弹窗），避免聊天软件或 AI 回复通知误触发
- 🔊 复制成功后播放简短提示音
- 🔒 脱敏事件日志（`listener_events.log`）：记录匹配模式、长度与截断标记，不落盘验证码/邮箱/号码/链接
- 🎮 不受最大化无边框窗口、全屏或键鼠空闲状态影响，无需降频/暂停

## 支持格式

- `验证码：123456`
- `您的验证码为：123456` / `您的验证码是：123456`
- `验证码为772567`
- `验证码870864`
- `一次性密码为：123456` / `一次性密码：123456`
- `您的一次性验证密钥为 AB12CD34` / `verification key: AB12CD34`
- `123456 为您的登录注册验证码`
- `654321（验证码仅用于您本人进行短信登录）`
- `verification code: 123456`
- `Your verification code is 123456` / `Your code is 123456`
- `139992 is your Instagram code` / `83342 是你的 Facebook 验证码`
- `Your one-time passcode is 12AB34` / `OTP: 888888`
- `verify your identity: 654321`
- `code: 888888`

## 使用

```bash
# 安装依赖
pip install pyperclip

# 运行
python verification_code_listener.py

# 可选：交互式选择监听应用白名单（写入本地 config.json）
python verification_code_listener.py --setup
```

或双击 `start_listener.bat` 启动。

## 白名单配置

未创建 `config.json` 时，默认仅监听常见邮件/短信来源（如 `QQ`、`Outlook`、`Thunderbird`、`Foxmail`、`windowscommunicationsapps`、`YourPhone`、`KDEConnect`），其中 `QQ` 默认仅放行邮件通知，支持简体、繁体以及 `New email from` 这类标题。

运行 `python verification_code_listener.py --setup` 可列出本机最近发过通知的应用，按编号自定义并保存到本地 `config.json`（已被 `.gitignore` 忽略）。

```json
{
  "mode": "allowlist",
  "allowed_apps": ["QQ", "Outlook"],
  "qq_mail_only": true
}
```

如需监听所有应用，可将 `mode` 设为 `"all"`（或在 `--setup` 中输入 `all`）。

## 开机自启

双击 `install_startup.vbs` 即可安装到开始菜单启动文件夹。

## 依赖

- Python 3.10+
- Windows 10 Build 14393+
- pyperclip

## 工作原理

以只读 WAL 模式连接 `%LOCALAPPDATA%\Microsoft\Windows\Notifications\wpndatabase.db`，每 `0.2s` 执行一次 `PRAGMA data_version`（实测约 `0.011ms`）；仅当系统写入新通知导致版本号变化时，才增量查询并解析 Toast XML，提取验证码或验证密钥后写入并回读剪贴板。剪贴板被浏览器、输入法等程序短暂占用时会自动重试，首次失败后仍会在后台继续尝试最多 45 秒。复制成功后同步播放提示音，并在脱敏日志记录复制和声音状态。

> 说明：若通知发送端本身截断预览文本（例如部分邮件客户端的桌面弹窗只发送有限字节），监听器无法从系统通知中还原未写入的字节。

## 许可

采用 [MITNC-1.0](LICENSE)（`MIT + NO CLAUDE License`，SPDX: `LicenseRef-MITNC-1.0`）：除 Anthropic, PBC 及其关联方、代表其行事的人员与 Claude 相关系统外，所有人均可按 MIT 条款使用、修改、分发和商用。
