# 社交平台监测中的 Telegram

「社交平台监测」直接打开 Telegram 消息列表，提供消息检索、图片预览、上下文、核验和原文／中文／英文切换，复用 `social_monitoring` 权限。管理员可通过「管理频道」或「采集运营 → 站点管理 → 平台接入」进入 Telegram 接入页面，管理账号、公开来源、采集策略和历史补采。

## 接口与权限

接口前缀为 `/api/social-monitoring/telegram`，router 为 `darkweb_collector.telegram_api.router`。

- 普通授权用户可读取 `/status`、`/sources`、`/runs`、`/messages`、单条消息、上下文及分析，并核验、翻译、请求图片 OCR。
- 仅管理员可新增、修改、删除来源及发起扫描。删除来源保留历史消息与任务记录。
- 消息核验与翻译提交 `content_version`；旧版本返回 409，避免覆盖已变化的证据。响应禁止缓存。
- 分析仅引用已存 TG 消息、明确消息链接、相同正文及已有时间记录，不读取企业工作台或将同文计数视为真实转发次数。

「威胁情报 → 情报检索」可检索已收录的 Telegram 消息，沿用 `/api/events/search` 的排序、分页和列表字段。`event_type=telegram` 可只查 Telegram，`/api/events/{id}` 可读取返回的统一情报 ID。正文、频道和已识别的图片文字参与检索。同一相册只显示一条，已标注误报的消息从统一检索排除。Telegram 结果沿用社交平台监测权限。

## 生命周期与存储

API 启动时调用 `telegram_collector.start_monitor()`；关闭时调用 `stop_monitor()`。OCR 可同期开启 `telegram_ocr.start_monitor()`，退出调用其 `stop_monitor()`。`DARKWEB_SKIP_SOCIAL_MONITORING=1` 跳过社交监测后台线程的自动启动，`DARKWEB_SKIP_TELEGRAM_MONITORING=1` 可只跳过 TG；管理员手动采集仍可启动独立 TG worker。账号授权的临时连接在退出时由 `await telegram_account.shutdown()` 清理。导入模块不会自动启动线程或访问网络；OCR 缺依赖时采集与 API 仍可使用。

数据库使用现有连接层，新增 `telegram_*` 来源、消息、任务、核验与翻译表，不改 X/FB 数据。来源租约避免重叠扫描，本地文件锁避免多个 API 进程并发采集。只有成功持久化后才推进来源游标；限流按退避时间重试，手动扫描也不能绕过限流。停用或删除来源不删除历史。

## 覆盖边界

公开页面模式无需 Telegram 凭据，接受 `@username`、`https://t.me/name` 或 `/s/name`。仅读取该来源 `t.me/s` 的近期可见历史，每轮最多 5 页、90 秒、1–500 条，并显示可能的历史缺口。没有可读历史的公开群标为来源不可用，不能据此判定没有消息。邀请链接、私有会话、个人账号及消息链接不能作为来源。

账号模式使用已授权会话读取可访问的公开频道或公开超级群。首次采集近期消息，后续按消息序号增量。预览使用 Telegram 提供的静态图片、视频封面和文件或链接缩略图。同一相册在列表和前后文中显示为一张卡片，采集范围在相册中间截断时会补读相邻成员。旧消息可通过历史补采补齐图片和相册编号。所需依赖已纳入基础 `requirements.txt`，已有运行环境可按以下方式补齐（在 `darkweb_collector` 目录执行）：

```text
python -m pip install -r requirements-telegram.txt
```

管理员可在 Telegram 接入页面的“连接配置”填写 API ID、API Hash 和可选代理，再通过手机号、验证码及必要的两步密码完成授权。接口不回显敏感值；API Hash 留空保留已有值。保存配置不发送验证码，发码、测试或断开会话均由管理员主动操作。详见 [连接配置](telegram-account-settings.md)。原 `python scripts/telegram_login.py` 仍可用于交互终端授权。使用 Git 工作区之外的 `DARKWEB_DATA_ROOT`，配置及专用会话保存在其 `secrets/telegram` 目录，不能处于对外输出目录中。不要提交此目录或在聊天中发送凭据。

公开网页模式使用固定 Telegram CDN 的 HTTPS 缩略图地址，OCR 会验证公网 DNS 并固定连接目标。账号模式保存最长边最多 1280 像素的 JPEG 预览，单张上限 192 KiB，可供 OCR 使用。采集记录显示取到和缺少的预览数量。可选 OCR 安装：

```text
python -m pip install -r requirements-ocr.txt
```

OCR 使用本地 RapidOCR CPU 与随依赖安装的模型。缺依赖、缺模型或识别失败会显示实际状态。只有完成的 OCR 文字参与检索与翻译。

管理员在「采集运营 → 站点管理 → 平台接入 → Telegram 接入 → 连接配置 → 在线翻译」选择翻译渠道。火山引擎文本翻译需要先开通机器翻译，再保存 Access Key ID 和 Secret Access Key。百炼需要北京地域的业务空间 ID 和 API Key。服务端将选中的渠道及凭据写入 Telegram 专用凭据目录，配置接口只返回保存状态、渠道和适用的业务空间 ID。[火山引擎接入指南](https://docs.volcengine.com/docs/machine-translation/overview-of-api-access-process?lang=zh) · [百炼翻译模型文档](https://help.aliyun.com/zh/model-studio/machine-translation)

项目按北京时间自然月记录发往火山引擎的字符数，达到 200 万字符的上限后暂停新请求。每次发送与重试都预先计数。火山引擎账号在其他应用中的用量也会扣减平台免费额度，账单以火山控制台为准。[火山引擎计费规则](https://docs.volcengine.com/docs/machine-translation/product-billing?lang=zh)

用户切换到中文或英文时，服务按需发送脱敏后的消息正文或 OCR 文字。链接、数字和已识别的指标先替换为占位符，再从原文恢复。译文按内容版本和已选渠道匹配缓存，限流期间暂停发起请求并保留原文。配置渠道前，已有且有效的译文缓存仍可查看。

## 验证

`python -m unittest discover -s darkweb_collector/tests -p test_social_telegram.py -v` 使用独立临时 SQLite 数据库、替身身份和离线采集／翻译，不启动后台采集或访问生产。覆盖来源与媒体白名单、权限、去重、版本冲突、限流游标、检索分页、OCR 过期结果及翻译降级。

真实验收还需在隔离数据目录添加可公开读取的频道，核对采集、图片预览、搜索、两轮去重及失败状态；目标使用 PostgreSQL 时，在独立测试 schema 验证同一数据流程。未登录的账号模式、未安装的 OCR、未实测的公开群不得描述成已就绪。
