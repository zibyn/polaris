# 认证方式

## 矩阵

| 方式 | 角色 | 默认 | 可用的面 | 分期 |
|---|---|---|---|---|
| 短信验证码 | 第一因素 | 配好短信 Channel 即可用 | 托管页、直连 API | 一期 |
| 邮箱验证码 | 第一因素 | 配好邮件 Channel 即可用 | 托管页、直连 API | 一期 |
| 用户名 / 手机号 / 邮箱 + 密码 | 第一因素 | 开 | 托管页、直连 API | 一期 |
| Passkey | 第一因素(本身已是多因素);也可作第二因素 | 开 | 托管页、直连 API;小程序不提供 | 二期 |
| TOTP | 第二因素 | User 自愿开启 | 托管页、直连 API | 二期 |
| Provider(通用 OIDC、Apple 等) | 第一因素 | 管理员添加 Provider | 通用 OIDC:托管页;Apple:托管页、直连 API | 二期起 |

## 按 Application 指定登录方式

上表除 TOTP 外的五类是**登录方式**(Provider 按单个算)。默认每个 Application 都**跟随实例**:实例开着什么就能用什么,以后新加的 Provider 也自动可用。管理员也可以给一个 Application **指定一组**,生效的是实例开着的与指定的取交集;指定后,实例新加的 Provider 不会自动加进来(ADR 0027)。

- **谁能指定**:让 User 登录的 Application。内置的管理端、账号中心与 M2M Application 永远跟随实例,不会因为 Application 设置把管理员锁在外面(ADR 0017 的自锁问题)。
- **托管页与直连 API**:只提供生效集合里的方式;不在集合里的,发码、密码、Passkey、Provider 跳转与客户端令牌一律在服务端拒绝。绑手机号那一步不是登录方式,照常可用。两个面共用同一处判断。
- **单点登录**:Session 记下它的登录方式(Provider 记到具体是哪一个)。浏览器 Session 的方式不在目标 Application 的生效集合里时,按 `prompt=login` 处理,User 用允许的方式重新登录:同一个 User 原地续用这个 Session,改记新的方式;换成别的 User 时旧 Session 结束。只在指定了一组的 Application 上检查;跟随实例的照旧。
- **交集变空**:实例关掉某种方式不受 Application 设置牵制;交集变空的 Application,登录页显示「该应用没有可用的登录方式，请联系管理员」,直连 API 返回 `403 no_login_method`,管理端在它上面显示警告。
- **不追溯**:改设置只影响之后的登录与单点登录判断,已签发的 Session 和 refresh token 照常可用。
- **账号中心**:「绑定其他账号」等绑定登录途径的入口只看实例开关,不受任何 Application 设置影响。

## 验证码

- **生成**:由 Polaris 生成和核验,Channel 只负责投递。
- **格式**:6 位数字,5 分钟有效,用一次即作废,同一个码输错 5 次即作废。
- **短信末行**:`@域名 #验证码` 可按 Channel 配置,默认关闭(国内能否过审未验证)。
- **限流与 PoW**:见 [security-compliance.md](security-compliance.md)。

## 密码

- **开关**:实例级两档:**开启**(默认) / 关闭。开启时所有 User 都能用密码登录;关闭期间,已设的密码保留但不能用,也不能新设(ADR 0017)。
- **自锁守卫**:保存「关闭」的管理员自己除密码外没有任何登录途径(无邮箱、无手机号、无启用中的 Provider 外部账号)时,接口返回 422。
- **登录名**:用户名、手机号或邮箱任一,配合密码登录。
- **设置**:注册时从不要求;User 登录后在账号中心设置、修改或删除。管理员创建的 User 拿到的**初始密码**不算数:本人首次登录时必须先设置自己的密码(见下),改完才激活。
- **忘记密码**:不单独做重置流程,忘记即改用验证码登录,再到账号中心修改;管理员也可以**发一条注册邀请**(见下),那是邮箱账号回得来的另一条路。只有用户名的 User 见 [identity.md](identity.md#找回)。
- **强制改密**:待激活的 User 用初始密码登录后,先被要求设置自己的密码,改完才拿得到授权码。这一步**排在两步验证之前**,托管页与直连认证 API 的顺序一致;走的是**一条独立的密码写入通路**,不要求近期重新认证——否则开了两步验证的 User 会卡死(账号中心的改密接口对 2FA 用户一律拒绝密码和验证码)。它只对待激活的会话开放,激活后自动失效。开了两步验证的本人同样走得完:改完密码接着输 TOTP,与平常一样。
- **存储与规则**:argon2id 存储;最短 8 位,不设字符组合规则;不接外部泄露库。

## 注册邀请

不是一种登录方式,而是管理员把"设置你自己的密码"这一步交给本人的一条一次性链接(ADR 0016)。它与初始密码互斥,是创建待激活账号的两条路之一。

- **链路**:管理员发出 → 邮件里只有链接(没有验证码行,模板与验证码邮件是两封)→ 本人点开**邀请接受页**(与登录页共用视觉规范),设一个不少于 8 位的新密码 → 当场建立 Session,再回到 Application 就不用登了。
- **`amr`**:这次会话记 `["otp"]`——链接证明的是邮箱的控制权,与邮箱收到一个验证码是同一种证据,所以用同一个值。它不是密码登录,不记 `pwd`。
- **不越过剩下的步骤**:链接证明的不比一个邮箱验证码多,所以换来的一样多——**开了两步验证的本人拿不到 Session**(要照常登录、输 TOTP),实例要求先绑手机号或先同意协议的也一样。密码照设,接下来的登录照走。
- **适用对象**:只支持邮箱,并且被禁用的账号不接受。已经激活的 User 也照常作数,此时不做激活那一步。
- **限流**:邀请邮件不发码,所以不计入按手机号 / 邮箱 / IP 的验证码限流,但计入实例每日发送上限(见 [security-compliance.md](security-compliance.md))。
- **生命周期**:7 天有效、一次性,重发即替换,撤销后立即不可用;过期 / 用过 / 已撤销的链接给同一句人话说明并指向管理员。
- **前提**:密码登录关闭时也发不出去——邀请的终点就是一个密码。
- **令牌**:接受邀请建立的是浏览器 Session,拿 authorization code 仍要另走 `/authorize`——账号中心会自动走完,本人从那里回到 Application。

## Passkey(二期)

- **RP ID**:固定为 Polaris 的域名;使用可发现凭证;User 可以添加多把。
- **托管页**:渲染第一步时生成 challenge 存进 AuthnSession store(每次渲染换新的,重放即失效),断言选项内嵌在页面里;不引入前端 WebAuthn 库,base64url 由服务端在 `/login/passkey.js` 提供,账号中心共用同一份。标识输入框的 `autocomplete` 在现有取值后追加 `webauthn`,页面加载后发起 `mediation: "conditional"` 的自动填充;「使用 Passkey 登录」按钮只在支持 `PublicKeyCredential` 的浏览器上显示,电脑上可用手机扫码。断言以隐藏表单 `op=passkey` 提交,之后照常走绑手机号、同意协议。
- **断言校验**(passkey 模块,托管页与直连 API 共用):不认识的凭证、签名错误、缺 UV、challenge 重放都拒绝,并且不建 User;计数器非零且回退时拒绝,并记审计 `passkey.counter_regressed`;成功后更新 `last_used_at` 和计数器。
- **两步验证**:Passkey 每次都要求生物识别或 PIN,本身已满足两步验证,所以 `amr` 直接为 `["swk", "mfa"]`(凭证可跨设备同步,BE=1)或 `["hwk", "mfa"]`(仅本机,BE=0),开了两步验证的 User 不再进入两步验证步骤。Passkey 也可在第一因素之后作第二因素,见下文 [2FA](#2fa二期)。
- **实例开关**:设置组「登录方式」Tab 的 Passkey 开关,默认打开。关闭后托管页不渲染断言选项和「使用 Passkey 登录」按钮,直连 API 的 challenge、账号中心的添加与重新认证、以及一切断言校验都按"没开这项功能"拒绝;`/.well-known/passkey-endpoints` 返回 404。Passkey 行保留,重新打开后照常可用;`/.well-known/` 的两个关联文件还服务密码自动填充,不受影响。
- **直连 API**:增加 WebAuthn challenge;KMP SDK 只调用系统凭证 API(Credential Manager / ASAuthorization),界面由系统弹出。
- **大陆 Android**:先探测能力,有才展示。
- **小程序**:不提供。

## 2FA(二期)

- **开启**:User 自愿开启,在账号中心用验证器(扫码并输入一个码确认 TOTP)开启,或者不绑 TOTP、只用已有的其他因素开启:Passkey(实例开着 Passkey 登录时才算),或已添加为第二因素的手机号、邮箱(ADR 0038)。开着之后 TOTP 可以单独添加;还有别的可用因素时也可以单独移除,移除后两步验证仍开着,没有时移除返回 409。单独加、减 TOTP 不重新生成恢复码,分别记审计 `totp.added`、`totp.removed`;开启记 `mfa.enabled` 只在真正从关到开时写一次。
- **短信、邮箱作第二因素**:User 在账号中心把已绑定的手机号或邮箱添加为第二因素(`PUT /v1/account/2fa/identifiers/{kind}`),要求近期重新认证,不再发码确认。User 除这个渠道外没有别的登录途径(没有密码、没有可用的 Provider、没有另一种手机号或邮箱)时拒绝添加(422):每次用它登录第二步都只剩恢复码。这项检查只在添加时做。可以单独移除(`DELETE`,未添加 404)。两步验证关着时也能添加,之后用它开启;开着时加、减都不重新生成恢复码,记审计 `sms.added` / `sms.removed`、`email.added` / `email.removed`。标记跟着 Identifier 那一行:解绑 Identifier 时一并消失,更换号码时跟着换过去。
- **最后一个因素**:两步验证开着时,TOTP、可用的 Passkey(实例开着 Passkey 登录且按把数计,删一把还留一把就不算最后)、短信、邮箱(Channel 配好)四种一起算还剩什么(`twofactor.Factors.Usable`)。移除 TOTP、移除短信或邮箱因素、删除 Passkey、解绑添加为因素的 Identifier,删完一个都不剩时一律返回 409(本人在账号中心删、管理员在控制台删 Passkey 都一样),共用同一套守卫(`twofactor.Factors.RemovalBlocked`),在 SERIALIZABLE 事务里判断;`passkey.Remove` 在删除前按 Passkey 数量评估,不再删后重读。被移除的因素本身当前不可用时(Channel 没配好的短信、邮箱,Passkey 登录关着时的 Passkey),移除它不改变可用集合,不返回 409,TOTP、Passkey、短信、邮箱和解绑 Identifier 一视同仁。`/v1/account/me` 的 `twoFactor.factors.{totp,passkey,sms,email}` 返回服务端评估的 `added`/`usable`/`removable`,不可移除时 `blocked` 是 409 的原因,账号中心直接渲染。管理员要解除就用「重置两步验证」。重置清除 TOTP、恢复码和短信、邮箱因素,关闭两步验证,不动 Passkey;本人关闭两步验证只清 TOTP 和恢复码。解绑一个添加为因素的手机号或邮箱同样按最后一个因素判断(409),否则连带移除这个因素(见 identity.md 换绑与解绑)。实例之后关掉 Passkey 登录是允许的:这些 User 的第二步只剩恢复码,托管页提示只能使用恢复码并给出「使用恢复码」链接(ADR 0037)。
- **管理员必须启用两步验证或 Passkey**:实例设置里的开关(设置组「登录方式」Tab),默认关闭,只对持有 Management API Role 的 User 生效。"满足要求"指已开启两步验证,或至少有一把 Passkey(Passkey 本身每次都要求生物识别或 PIN,已是两步验证)。打开后:
  - 持有 Role 但既没开两步验证也没有 Passkey 的 User 调用任何 Management API 接口,都返回 403,错误体带 `code: "two_factor_required"`;满足要求后立即恢复,不用等令牌过期。只看代表 User 的令牌,`client_credentials` 的服务账号不受影响。
  - 持有 Role 的 User 不能在账号中心删掉自己最后的满足项:还有 Passkey 时可以关闭两步验证,开了两步验证时可以删除最后一把 Passkey,两者都不剩时动哪个都返回 409;恢复码仍可重新生成。管理员仍可为别人重置两步验证,重置不动 Passkey。
  - 当前管理员自己不满足要求时,保存"打开"会被拒绝(422,「请先为自己开启两步验证」),免得把自己锁在外面。
  - Passkey 开关关掉后 Passkey 不再算满足项;只剩 Passkey 的管理员保存"关闭"会被拒绝(422,同一句提示;同一次保存里把这个要求也关掉就放行),理由同上。
- **生效范围**:开启后,除 Passkey 外,任何第一因素登录都要再过一次第二因素:TOTP、Passkey、User 添加过的短信或邮箱验证码、恢复码之一(ADR 0037、0038)。短信、邮箱验证码要先添加才算,不与第一因素同渠道:短信验证码登录的第二步不提供短信,邮箱验证码登录不提供邮箱,按种类算,不按号码。
- **TOTP 参数**:`otpauth://` 固定 SHA1 / 6 位 / 30 秒,同时显示可复制的 Base32 密钥。
- **恢复码**:开启时(用验证器或不绑 TOTP 开启)生成 10 个一次性恢复码,只显示一次,可以重新生成。
- **登录**:第一因素通过后进入两步验证这一步,输入一个 TOTP、用 Passkey 断言、输入发到已添加的手机号或邮箱的验证码,或输入一个恢复码,效果相同。步骤顺序固定为 TOTP → 绑手机号 → 同意协议;TOTP 通过之前不建 Session,也不发授权码,"已通过第一因素"的状态只存在 AuthnSession 的 store(托管页)或 `auth_session`(直连 API)里。
  - **托管页**:输入框标注 `autocomplete="one-time-code"`;有 TOTP 时默认显示 TOTP 输入框,可切换到「使用恢复码」;没有 TOTP 时默认列出可用的验证方式(短信、邮箱因素的「发送验证码到 138****0000」、邮箱为 `o***@example.com` 按钮,以及 Passkey 按钮),没有 TOTP 输入框,也没有「使用验证器」。恢复码是恢复路径,不默认显示输入框:任何情况下都另由「使用恢复码」链接进入,有可用验证方式时可「使用其他方式」返回。没有任何可提供的验证方式时(只靠 Passkey 开着但实例关了 Passkey 登录,或都因与第一因素同渠道被去掉),提示只能使用恢复码完成两步验证,并给出「使用恢复码」链接。提交了 TOTP 码却没有 TOTP 时按输错处理,不会放行。User 有 Passkey 且实例开着 Passkey 登录时,另有「使用 Passkey」按钮(只在支持 `PublicKeyCredential` 的浏览器上显示):渲染这一步时生成 challenge 存进 AuthnSession store,断言选项只列这个 User 自己的凭证(`allowCredentials`),要求 UV,不发起自动填充;以 `op=passkey` 提交,断言校验与 Passkey 登录相同,别人的 Passkey 不通过。短信或邮箱因素的按钮点了才发(`op=send-2fa`),发码后显示 `autocomplete="one-time-code"` 的输入框(`op=code-2fa`),可「重新获取」或「使用其他方式」;有 TOTP 或 Passkey 时也照样列出。只看对应的 Channel 是否配好,不看登录方式开关:关掉短信验证码登录不影响短信码当第二步,Channel 不可用时不提供这一种。
  - **发码**:沿用登录发码按 Identifier、按 IP 的发送限制与实例每日上限,与登录发码共用同一组计数;不要求 PoW(第一因素已过)。每个码最多试 5 次、5 分钟有效。
  - **直连 API**:返回 `next: "totp"`,在同一 `auth_session` 里提交 `totp` 或 `recovery_code`;只有 Passkey 为 `passkey`,只有短信或邮箱为 `sms` / `email`(带 `two_factor=sms|email` 发码再提交 `code`),多种时为 `two_factor` 加 `methods`,见 [protocol.md](protocol.md#直连认证-api)。
  - **输错**:每个待完成的登录最多输错 5 次,第 5 次后本次登录作废(托管页回到第一步,直连 API 的 `auth_session` 失效)。另按 User 锁定,见 [security-compliance.md](security-compliance.md#失败锁定)(ADR 0036)。短信、邮箱验证码输错与 TOTP 一样两者都计入,锁定期间正确的码也被拒绝(ADR 0038)。Passkey 断言失败两者都不计入,TOTP 被锁定期间 Passkey 仍可完成这一步(ADR 0037)。
  - **时钟偏差**:接受前后各一个 30 秒时间步。
- **已有浏览器 Session**:静默登录不再要求 TOTP,那个 Session 建立时已经输过了。
- **`amr`**:用 TOTP 或恢复码做过两步验证的登录为 `[第一因素, "otp", "mfa"]`,不重复:邮箱验证码登录为 `["otp", "mfa"]`。用短信验证码做第二步的为 `[第一因素, "sms", "mfa"]`,用邮箱验证码的为 `[第一因素, "otp", "mfa"]`,同样不重复:「密码 + 邮箱码」与「密码 + TOTP」同为 `["pwd", "otp", "mfa"]`,分不出来(ADR 0038)。用 Passkey 做第二步的为 `[第一因素, "hwk"/"swk", "mfa"]`,不加 `otp`。
- **认证强度**:Application 需要更强认证时,用 `max_age` / `prompt=login`,并检查 `amr`。不支持 `acr_values`。

## Provider(二期)

- **首次登录**:没有绑定过的 External Identity 直接新建 User,之后照常走 2FA、"必须绑定手机号"和协议同意。
- **2FA**:Provider 登录属于第一因素,开了 2FA 的 User 仍要过第二因素(TOTP、Passkey、添加过的短信或邮箱验证码,或恢复码);短信、邮箱两种都提供。
- **托管页**:每个启用中的重定向型 Provider 一个按钮,"使用 {名称} 登录",放在验证码表单下方,按创建顺序排列;Apple 按 HIG 黑底样式,通用 OIDC 不带图标。
- 配置与各 Provider 类型的细节见 [architecture.md](architecture.md#provider-的配置与身份)。

## 密码管理器适配

- **`/.well-known/` 文件**:
  - `apple-app-site-association`:`webcredentials.apps` 汇总所有 Application 登记的 Team ID + Bundle ID;以 `application/json` 返回,不重定向。
  - `assetlinks.json`:每个登记的 Android 应用一条,`relation` 含 `delegate_permission/common.get_login_creds` 和 `delegate_permission/common.handle_all_urls`。
  - 还没登记任何原生 App 时,两个文件返回空列表的合法 JSON;这两个关联文件也不受 Passkey 开关影响,密码自动填充同样要用。
  - `passkey-endpoints`:指向账号中心「安全」分区里的 Passkey 列表(`#passkeys`);
  - `change-password`:密码开关不是「关闭」时 302 到同一个锚点(`/account#passkeys`),「关闭」时 404;未登录时先走正常登录,登录后回到这个分区;
  - 不做 `/.well-known/webauthn`。
- **托管页面**:用真实的 `<form>`,按 HTML 标准标注 `autocomplete`;验证码用单个输入框,标注 `one-time-code`(一期)。
- **原生自动填充**:标注写进 SDK 接入文档(一期)。

## 首次登录的界面

不做零表单入口,不提供游客身份。首次登录就是手机号或邮箱验证码(以及管理员启用的 Provider)。App 若允许未登录使用,自己在本地处理。
