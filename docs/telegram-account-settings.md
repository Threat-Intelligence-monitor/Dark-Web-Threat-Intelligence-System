# Telegram 连接配置

管理员从“采集运营 → 站点管理 → 平台接入 → Telegram 接入”点击“配置接入”，在独立页面打开“连接配置”。这里填写的是 Telegram 自己的 API ID/API Hash，与 Bright Data 的 API Key 无关。公开网页模式不需要配置账号；读取账号可访问的公开频道或公开超级群时，才需要本配置。

管理员在 `my.telegram.org` 的 API development tools 取得 API ID/API Hash，在连接配置中填写并保存。API Hash 在再次打开弹窗时只显示“已保存”；留空会保留原值。可选代理支持 http、socks4、socks5；代理留空保留旧设置，显式勾选清除才会移除。保存配置不会连接 Telegram 或发送验证码。

账号采集依赖已包含在基础 `requirements.txt`。已有运行环境可补齐：

```text
python -m pip install -r darkweb_collector/requirements-telegram.txt
```

保存参数后，输入含国际区号、以 `+` 开头的手机号，再点击“发送验证码”。输入 Telegram 返回的验证码；账号启用两步验证时，页面继续要求两步验证密码。授权成功后可点击“测试连接”，该操作只检查会话是否有效，不读取聊天内容、不加入群组。手机号、验证码和两步验证密码不写入本地配置或数据库。

API 配置和专用会话位于服务端 `DARKWEB_DATA_ROOT/secrets/telegram/`。目录及文件收紧到服务运行账号和系统账号；拒绝写入 Git 工作区、目录链接、对外输出目录或专用目录之外。接口不返回 API Hash、代理凭据、会话内容或完整手机号。已有会话时，修改 API 凭据会返回冲突，须明确点击“断开账号”后重新配置；断开只移除本功能的专用本地会话，不替用户执行全局 Telegram 退出。

同一时刻只允许一个授权流程，由发起管理员继续验证或取消。流程 5 分钟过期，验证码发送至少间隔 60 秒；Telegram 返回限流时按其要求等待。临时授权会话在登录成功后才原子替换为正式会话，取消、失败或过期会断开连接、删除临时会话并释放与采集共享的文件锁。服务停机须调用 `await telegram_account.shutdown()`。

若 `TELEGRAM_API_ID`、`TELEGRAM_API_HASH`、`TELEGRAM_SESSION_PATH` 或 `TELEGRAM_PROXY_URL` 在服务端环境变量中配置，弹窗显示“由服务器配置管理”，网页不能修改或删除这些外部配置。

全部账号配置接口位于 `/api/social-monitoring/telegram/account`，仅管理员可使用，响应禁止缓存。普通社交监测授权用户不能读取这些连接参数。接口包括 GET/PUT 空路径、POST `/login/code`、`/login/verify`、`/login/cancel`、`/test`，以及显式 DELETE `/session`。
