# SDK 行为说明

官方 SDK 的登录与会话有两种形态:直连 App(KMP)和 Web(Node);Go SDK 只做 API 后端的令牌校验(access token 与 logout token),见 [protocol.md](spec/protocol.md)。直连 App 走直连认证 API,登录与登出方式有自己的规则,见“直连 App（KMP）”;两边共用的刷新、令牌重用与登出原则见“跨 SDK 规则”。不用 SDK、自己调 HTTP API 的集成方也必须做到其中标 **必须** 的几条。端点细节见 `/v1/auth/openapi.json`。

## 直连 App（KMP）

### 登录

- **PKCE**:每次登录生成新的 `code_verifier`(43 个 base64url 字符,至少 240 位随机),第一步带上 `code_challenge`(S256);同一个 `auth_session` 内沿用,兑换 code 时带上 `code_verifier`,不带 `redirect_uri`。
- **协议版本**:每个 challenge 请求都带 User 勾选同意的 `terms_version`(`GET /v1/auth/terms` 的 `version`)。实例尚未配置协议(`version` 为空)时任意版本都行,空串也可以。
- **PoW**:发码和密码登录前,从 `GET /altcha/challenge` 取题目,按 ALTCHA v2(PBKDF2/SHA-256,计数器为 4 字节大端)求解,把题目原样连同解答 base64 后作为 `altcha` 发送。一个解答只能用一次。
- **多步**:`403 insufficient_authorization` 带回 `auth_session`,下一步带上它。**必须**按 `next` 决定下一步,不要解析 `error_description`:`code` 表示"输入验证码"(给绑定的手机号发码后也是 `code`);`phone` 表示"需要绑定手机号",在同一 `auth_session` 内给手机号发码再验证;`password` 表示"账号是待激活"(管理员创建的账号,User 还没设置自己的密码),先于两步验证和绑手机号,在同一 `auth_session` 内提交 `password`(新密码,不带 `altcha`),成功后按服务端返回的下一步走或拿到授权码;密码被拒返回 `invalid_request` 并带回 `auth_session`,可以重输(KMP:`PasswordRequired`,用 `setPassword`;待激活账号还没有令牌,注销见下);`totp` 表示"User 开了两步验证",在同一 `auth_session` 内提交 `totp`(验证器上的 6 位码)或 `recovery_code`(恢复码),先于 `phone`。`totp` 输错返回 `invalid_request` 并带回 `auth_session`,可以重输;第 5 次输错后返回 `invalid_session`。`passkey` 表示"User 用 Passkey 做两步验证",在同一 `auth_session` 内带 `passkey=begin` 取 options(只列本人的 Passkey),交给系统界面后提交断言;断言被拒返回 `invalid_request` 并带回 `auth_session`,重新 begin 即可,不占输错次数。`sms` / `email` 表示"User 用已添加的手机号 / 邮箱收码做两步验证",在同一 `auth_session` 内提交 `two_factor=sms`(或 `email`)发码,得到 `next: "code"` 后提交 `code`;进入这一步不自动发码,发码超频返回 `invalid_request` 并带回 `auth_session`,`code` 输错与 `totp` 一样(计入 5 次,第 5 次后 `invalid_session`)。`two_factor` 表示"两步验证有多种方式",另带 `methods`(取值 `totp`、`passkey`、`sms`、`email`,按此顺序列出这次能用的),让 User 选一种再按上面对应的走;`methods` 里不认识的取值忽略(KMP:`passkey` 为 `PasskeyRequired`,用 `verifyPasskey` 走 Passkey;`sms` / `email` 为 `TwoFactorCodeRequired`,`method` 为 `SMS` / `EMAIL`,用 `sendTwoFactorCode` 发码后照常 `verifyCode`,超频、输错抛的 `PolarisException` 与登录验证码相同;过滤后有多种为 `TwoFactorChoice`,`methods` 按服务端顺序列出认识的那几种,只剩一种就按那一种)。`next` 以后只新增取值;遇到不认识的取值**必须**按失败处理(KMP SDK 抛 `PolarisException`,`error` 为 `unsupported_step`),提示 User 升级 App。
- **外部登录**(Apple):App 用系统的 Sign in with Apple 拿到 `authorization_code`,原样作为 `authorization_code`、连同 Provider ID 作为 `provider` 提交(KMP:`signInWithProvider`),不提交 identity token,也不需要 nonce(ADR 0011)。code 只能用一次,`400 invalid_grant` 表示 Apple 没认这个 code,让 User 重新用 Apple 登录。之后照常按 `next` 走。
- **用户错误**:`400 invalid_request` 的 `error_description` 可直接展示;返回了 `auth_session` 时它仍然可用(比如重输验证码)。`invalid_session` 表示从头再来。
- **登录方式不可用**:`403 login_method_not_allowed` 表示这个 Application 不允许刚用的登录方式,`403 no_login_method` 表示它现在一种可用的都没有(ADR 0027)。都不带 `auth_session`,重试没用:前者换一种方式,后者提示"该应用没有可用的登录方式，请联系管理员"。
- **没有权限**:`403 application_access_denied` 表示 User 登录成功,但这个 Application 要求 User 在它的默认 API 上有 Role,而他一个都没有。不带 `auth_session`,重试没用:提示"你没有该应用的使用权限，请联系管理员",并允许切换账号。见 [rbac.md](spec/rbac.md#签发时检查-role)。

### Passkey

- **系统界面**:断言和注册都由系统凭证 API 完成(Android Credential Manager、iOS ASAuthorization),SDK 不带界面,也不自己实现 WebAuthn。服务的 options 是 `publicKey` 包一层的 `PublicKeyCredentialCreationOptionsJSON` / `PublicKeyCredentialRequestOptionsJSON`;Credential Manager 要的是里面那层,SDK 拆开再给。
- **登录(两次往返)**:第一步在 challenge 上带 `passkey=begin`,得到 `200 {auth_session, options}`(**不发 PoW**:begin 不验证任何凭证,由按 IP 的预算兜底);把 `options.publicKey` 交给系统界面,拿到断言后在同一 `auth_session` 上带 `passkey=<AuthenticationResponseJSON>` 提交,得到授权码,或 `403 insufficient_authorization` 带 `next`(照常按 `next` 走)。断言被拒(含 challenge 重放)时服务端作废这个 `auth_session`,要重新 begin。
- **添加**:走账号中心(`POST /v1/account/passkeys/options` → 系统界面 → `POST /v1/account/passkeys`),令牌的 `aud` 必须是 `urn:polaris:account-api`,只有内置的 `polaris-account` 能签发,所以 SDK 内置一份账号中心的会话(内存里,不落存储)。两个接口都要求 10 分钟内登录过:服务端返回 `403`,SDK 报"需要重新认证"(`insufficient_user_authentication`),App 重新登录账号中心后再调一次。凭证重复是 `409`。
- **能力探测**:大陆 Android 机型可能没有 Google Play 服务,Passkey 一定失败。App 先问一声再决定是否展示入口:Android 看 GMS 是否安装且系统 ≥ 9;iOS 直接可用。
- **User 取消**:关掉系统界面不是失败,是可区分的结果(KMP:`PolarisException.PASSKEY_CANCELLED`),界面保持原样。系统给不出凭证的其它原因(iOS 没声明关联域等)照常按失败抛出,不要当成取消。
- **关联文件**:系统只在 RP ID 与 App 声明过关联时才弹界面——iOS 的 Associated Domains `webcredentials:`、Android 的 `/.well-known/assetlinks.json`。两者都按管理端登记的 Team ID + Bundle ID、包名 + 签名指纹生成,`/.well-known/` 始终返回这两个文件,不受 Passkey 开关影响。

### 注销账号

- `POST /v1/auth/delete`,带 access token。要求 10 分钟内登录过:否则 401 `insufficient_user_authentication`,App 应让 User 确认后重新登录,再调一次。
- 成功(204)后清空本地令牌。最后一个所有者不能注销(409)。
- **待激活账号**:这类账号没有令牌,不能调 `POST /v1/auth/delete`。在 `next: "password"` 的同一 `auth_session` 上提交 `delete=true`(任意非空值,不带 `altcha`)即可注销,服务端为此路径返回 `400 access_denied` 表示账号已注销;KMP 用 `deletePendingAccount(session)` 封装,把 `access_denied` 视为成功并清空本地令牌,其他错误照常抛出。

### 令牌存储

默认加密存储:iOS Keychain(`AfterFirstUnlockThisDeviceOnly`,不同步、不随备份迁移到别的设备),Android Keystore 中的 AES-GCM 密钥加密后存入私有 SharedPreferences;解不开(如密钥丢失)视为未登录。存储接口可替换。

## 跨 SDK 规则

### 刷新

- **single-flight(必须)**:同一时间只有一个刷新请求,其余调用方等它的结果。服务端的宽限窗口(见下)只兜住丢失的响应,不能代替 single-flight。
- **时机**:access token 剩余不足 30 秒时刷新(KMP 与 Node 一致);刷新后旧 refresh token 立刻作废,新令牌原子地写入存储。
- **网络失败、5xx**:保留现有令牌,下次再试。若服务端已完成轮换而响应丢失,下次刷新会用到旧 token:60 秒内服务端走宽限,签发一组新令牌;超过 60 秒则按重用处理。

### refresh token 重用后

最近一次被换下的 refresh token,换下后 60 秒内再拿来刷新,服务端不算重用:基于当前状态再轮换一次,签发一组全新的令牌(不是丢失的那组),Session 照常。并发刷新的输家同样走宽限。更早换下的 token,或超过 60 秒才回来的 token,算重用。用已用 token 调 `/revoke` 始终终止 Session。

服务端发现重用时终止整个 Session:旧 token、新 token 和这个 Session 签发的 access token(在 Account API 上立即,在业务后端最多滞后 10 分钟)都失效。`/token` 返回 `invalid_grant` 时 SDK 清空本地令牌(KMP 清空存储并抛 `PolarisException.SIGNED_OUT`,Node 清掉会话 cookie 并返回 `null`),报告"已登出",App 应回到登录页。其他刷新错误(`invalid_client`、429、5xx、网络错误等)保留令牌并抛出,不当作已登出。被吊销、过期、在账号中心下线、账号被删除,表现相同。

### 登出

- **直连 App(KMP)**:向 `/revoke`(RFC 7009)吊销 refresh token,这会结束服务端的 Session。
- **Web(Node)**:用 RP-Initiated Logout(不是 `/revoke`):清掉会话 cookie,跳转到 discovery 的 `end_session_endpoint`(带 `client_id` 与 `post_logout_redirect_uri`,不带 `id_token_hint`),由 Polaris 请 User 确认后结束 Session 并回到 `baseURL`。
- **尽力而为**:直连 App 吊销失败(离线等)也照样清空本地令牌,登出总是成功;残留的 Session 闲置到期,或由 User 在账号中心下线。Web 的 `/auth/logout` 收到 POST 后清会话 cookie 并跳转。
