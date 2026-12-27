# allkey 授权指南

[English](#english) · [返回 README](./README.md)

把三件事分开看，就能判断下一次调用是否需要人参与。

| 你的选择 | 生效范围 | 何时结束 |
|---|---|---|
| 本机绑定 `device enroll` | 让当前系统用户在这台设备上用系统验证来打开指定路径的保险库。绑定本身不会创建会话 | `device revoke` 删除本机记录。设备密钥失效也会导致绑定不可用 |
| 只运行一次（默认） | 只为这次 `run` 解密和注入选定的键 | 不写入共享会话。子进程拿到的值由它自己持有 |
| 桌面选择共享，或执行 `unlock` | 能访问同一缓存的同一系统用户可再次使用**整个保险库**，包括其他程序、终端和 MCP 调用 | 到期或执行 `lock`。读取不会续期 |

## 第一次使用

在本机交互终端操作。已有保险库直接使用，**无需重新初始化**。若使用自定义路径，请在以下命令中始终指定相同的 `--vault <path>`。

```sh
allkey device status --json
allkey device enroll
allkey run --prompt auto -k GITHUB_TOKEN -- gh repo list
```

1. `status` 只查本机记录，返回 `enrolled`、`not_enrolled` 或 `unsupported`。它不会发起验证，也不保证硬件当前可用。旧版 Mac 绑定会返回 `device_reenrollment_required`。Linux 跳过绑定即可。
2. 在支持的 Mac 或 Windows 电脑上，`enroll` 要求重新隐藏输入主密码。allkey 先验证能打开保险库，再用系统验证试解封，成功后才保存绑定。已有会话和环境变量都不能替代这一步。
3. 若已有有效会话，示例中的 `run` 会直接执行。想立即体验验证流程，先确认其他任务不再需要本次会话，再执行 `allkey lock`。新建保险库可用 `allkey init --no-unlock` 跳过自动解锁。

**Windows Hello**　创建通行密钥时，选择此 Windows 设备，并完成随后的验证。系统显示的 `allkey.localhost` 是本地标识，allkey 不会访问这个网址。只接受当前设备上不可备份的通行密钥。若系统没有返回 PRF 结果，绑定会失败。撤销时 Windows 可能逐枚要求确认删除本机上属于该保险库的通行密钥。若存在多枚，解锁会拒绝猜选。请先确认掌握主密码，再撤销并重新绑定。若收到 `device_revocation_incomplete`，说明凭据管理器的本机记录已移除，但通行密钥可能仍有残留。请排除 WebAuthn 故障后，在同一台机器上对同一 `--vault` 路径重试 `device revoke`。取消或超时会丢弃验证结果，旧版 RSA 提供程序的系统窗口可能仍需手动关闭。

不绑定也能一直使用主密码。请保管好主密码，换机、恢复或设备密钥失效时仍然需要它。同步的 `.age` 文件格式不变，绑定不会随文件迁移。

## 每次 run 怎样决定是否询问

先取非空的 `ALLKEY_PASSPHRASE`，再查这个保险库的有效会话。两者都没有时才按下表询问。提供的凭据若无法解密，调用直接报错。程序不会拿着错误的凭据反复尝试。

模式按 `--non-interactive` → `--prompt <mode>` → 现有 `~/.allkey/config.json` 中的 `"prompt"` → `tty` 决定。希望 IDE 和终端都能触发本机设备验证时，可在原有配置中加入 `"prompt": "auto"`。

| 模式 | 已绑定的本机桌面 | 其他本地调用 | SSH |
|---|---|---|---|
| `tty`（默认） | 仅真实终端隐藏输入 | 同左 | 仅真实终端隐藏输入 |
| `auto` | 优先设备验证，即使在终端中 | 有真实终端就隐藏输入，否则尝试本机桌面密码框 | 仅真实终端隐藏输入 |
| `gui` | 优先设备验证 | 仅本机桌面密码框 | 拒绝 |
| `never` 或 `--non-interactive` | 不询问 | 不询问 | 不询问 |

- 真实终端要求 stdin 和 stderr 都连接终端。管道中的 stdin 留给子进程。检测到 `SSH_CONNECTION`、`SSH_CLIENT` 或 `SSH_TTY` 时，即使开启 X11 转发也不弹桌面窗口。
- 设置了 `CI` 时，`auto` 和 `gui` 禁止询问。无人值守任务应明确传 `--non-interactive`，即使分配了 PTY 也不会触发 allkey 授权。环境变量和有效会话仍然可用。
- `exec` 的输出不脱敏，仅供人操作。三路均为终端时可按上表授权。只要有一路重定向且未设置有效的 `ALLKEY_PASSPHRASE`，就不能使用共享会话。只有显式传入 `--prompt gui` 才能在本机桌面重新授权。配置文件中的默认模式不能代替这个参数，`--non-interactive` 仍禁止弹窗。请核对窗口中的 `unredacted exec` 标记。
- `list --json` 和 `show --json` 只使用已有凭据，不触发交互。交互式管理命令在已绑定的本机桌面终端上优先使用设备验证，并显示操作名和保险库文件名。Windows 在调用 Hello 前将摘要写到终端。仅显式使用 `--stdin` 输入数据时，允许 stdin 为管道且 stderr 为终端。没有可用凭据和合适终端时返回 `vault_locked`。原生 MCP 不发起交互授权。`apply` 写盘仍遵守自己的确认要求。
- `recovery` 导出整个保险库。即使加上 `--json`，stdin、stdout 和 stderr 也必须全是终端，并且必须重新隐藏输入主密码。环境变量、已有会话和设备验证均不能代替这一步。请在自己信任的终端操作，避免录屏、日志或代理托管的终端。

## 桌面上会看到什么

窗口显示程序名、保险库文件名和请求摘要。最多列出三个键名或预设，其余显示数量，`--all` 会明确提示请求全部键值。命令参数、完整路径和密钥值不会显示。**只批准自己刚发起的请求。** 文件名可能重复或被冒用，窗口无法证明调用者身份。

1. 已绑定时，先选择系统验证，或主动切换到主密码。未绑定时可直接输入主密码。Linux 先选择授权范围，再输入主密码。
2. 默认只批准一次。选择 **共享此保险库 15 分钟**（英文为 **Share this vault for 15 minutes**）后，主密码通过保险库校验才写入 900 秒会话。共享不按应用、键名或终端隔离。不要为陌生请求勾选共享。
3. 同一保险库的桌面请求串行处理。等待者拿到锁后复查会话，单次授权不会放行等待者。排队、弹窗和设备验证共用 60 秒，启动器应额外留出解密和启动时间。
4. 取消、超时、验证失败或共享写入失败都会中止本次请求，不启动子进程。要改用主密码，请重新发起请求并手动选择。程序不会在系统验证失败后自动切换方式。

| 平台 | 设备验证 | 限时会话与运行条件 |
|---|---|---|
| macOS | macOS 14+ 和 Secure Enclave。CryptoKit HPKE 封装主密码，登录钥匙串保存封装记录。私钥操作要求系统确认用户在场，可用 Touch ID 或系统提供的其他方式 | 会话使用独立的 Keychain 条目，另存到期时间。源码构建需要 Swift 和 macOS 14+ SDK，发布物仍是单个可执行文件 |
| Windows | 本机控制台和兼容的 Windows Hello 提供程序。WebAuthn API v6 及以上使用本机通行密钥的 PRF 和 ChaCha20-Poly1305，凭据管理器仅保存密文。旧绑定和旧版 API 使用 RSA-OAEP SHA-256。主密码上限为 190 个 UTF-8 字节 | 会话使用当前用户的 DPAPI 加密文件。远程桌面不会打开本机授权窗。设备绑定不承诺 TPM 支持 |
| Linux | `device status` 返回 `unsupported`。本地 X11 或 Wayland 桌面需安装 `/usr/bin` 下的 `pinentry-qt`、`pinentry-gnome3` 或 `pinentry-gtk-2` | 优先 Secret Service，查缓存只检索已解锁条目。也可用 `keyutils` 提供的内核密钥环 `keyctl`。无桌面时走终端或预先解锁 |

Linux 使用 `/usr/bin/secret-tool` 和 `/usr/bin/keyctl`，忽略 `PATH`。若原先的 `secret-tool` 只在其他目录，WebDAV 也无法读取或清除密钥环里的旧口令。重新配置前先检查安装位置，否则 WebDAV 会沿用原有的 `0600` 文件回退（`cloud-webdav.cred`，可逆 Base64）。这与保险库会话的显式文件缓存选项相互独立。

检测到 systemd 席位时，只接受 logind 为调用进程自身确认的活跃、本地、未锁定图形会话。没有会话归属的后台服务或缺少 `LockedHint=no` 时不会弹窗，可在本地终端预先解锁。没有 systemd 席位时仍按显示环境和 `XDG_SESSION_TYPE` 判断。

Linux 按 `pinentry-qt`、`pinentry-gnome3`、`pinentry-gtk-2` 的顺序选择第一个已安装的前端。GNOME 在系统提示框（GCR 3 或 4）中提供默认未勾选的 **Share this vault for 15 minutes**，Qt 和 GTK 2 提供单独的按钮。在 pinentry 中输入保险库主密码时，再核对一次确认按钮上的授权范围。系统指纹服务 `fprintd` 验证成功也不能替代这一步。

### Mac 绑定升级和信任边界

- 新绑定使用登录钥匙串的默认应用访问控制。重新编译或更换临时签名的程序可能需要钥匙串再次授权，或导致设备读取失败。请先确认程序来源。设备验证仍要求用户在场。
- 早期预览版的 v1 条目可能允许同一用户的其他程序读取封装记录，并发起带有自定义说明的系统验证。只确认自己刚发起的请求。新版本不会用旧记录解锁。遇到 `device_reenrollment_required` 时，先确认掌握主密码，再在可信终端对同一保险库执行 `allkey device revoke` 和 `allkey device enroll`。自定义路径须在两条命令中指定相同的 `--vault`。即使新旧记录同时存在，也先提示迁移。普通 `run` 在需要提示时仍可使用主密码。不会自动删除旧条目或迁移主密码。
- 撤销删除钥匙串中的本机记录，无法召回已经复制的封装记录，也不会结束共享会话。若怀疑已向其他程序授权，请另行处理可能泄露的凭据。
- 弹窗要求已登录的本机控制台。应用会定期检查控制台状态并拒绝已知锁屏。部分 macOS 版本不提供锁屏标记，因此锁屏检测只能作为辅助检查。

### 在 Linux 桌面验证授权范围

在本机图形终端使用已锁定的测试保险库，只放一个虚构的 `DEMO_KEY`，确保终端环境未设置 `DEMO_KEY` 或 `ALLKEY_PASSPHRASE`。子进程只有收到非空测试值才会打印 `OK`，不会显示该值。

1. 执行 `allkey run --prompt gui -k DEMO_KEY -- sh -c 'test -n "$DEMO_KEY" && echo OK'`，选择只运行一次并输入主密码。应看到 `OK`。
2. 执行 `allkey run --non-interactive -k DEMO_KEY -- sh -c 'test -n "$DEMO_KEY" && echo OK'`。应返回 `vault_locked`，不弹窗。
3. 重复第 1 步，改选共享 15 分钟。再次执行第 2 步应看到 `OK`。执行 `allkey lock` 后，第 2 步应再次返回 `vault_locked`。

### 主动创建或结束会话

```sh
allkey unlock --ttl 900            # 用主密码解锁 15 分钟
allkey unlock --device --ttl 900   # 已绑定时可改用设备验证
allkey lock                        # 清除会话，保留绑定
allkey device revoke               # 删除本机绑定，保留已有会话
```

- `init` 的自动解锁和 `unlock`（含 `--device`）为兼容现有脚本，默认仍是 8 小时。`--ttl` 以秒计，上限为 4294967295，0 按 1 秒处理。`unlock --device` 排队、设备验证与保险库校验共用 60 秒，写缓存前若超时则放弃。桌面共享选项固定为 15 分钟。
- `device enroll`、`device revoke` 和 `unlock --device` 需要本机桌面的交互终端，SSH 和 CI 不可用。换路径前在旧路径执行 `lock` 和 `device revoke`。更改主密码后重新绑定。
- 过期限制后续读取。部分存储在下次访问时才清理。桌面共享和 `unlock --device` 不会启用文件回退。常规 `unlock` 与 `init` 只有显式指定 `--allow-file-cache` 才允许回退到 Base64 文件，Base64 可逆，请谨慎使用。
- `lock` 无法移除其他进程已有的 `ALLKEY_PASSPHRASE`。不要在命令参数、聊天、服务单元或 MCP 请求中写入主密码。

## 长程任务、systemd 和 MCP

例如 09:00 为一个任务共享 15 分钟，09:05 用 `run` 启动服务，09:15 会话到期。09:20 服务仍能使用 09:05 获得的值。此时若重启服务或再次读取保险库，就需要新的有效凭据。

| 场景 | 检查凭据的时机 | 到期后 |
|---|---|---|
| `allkey run --non-interactive -k API_KEY -- my-daemon` | 启动时一次。用最少的键，优先让服务以前台进程运行 | 进程保留已注入的环境变量。重启时再次检查，无可用凭据就失败 |
| 原生 `allkey mcp`（stdio） | `allkey_list`、`allkey_notes_mask`、`allkey_notes_commit` 每次需要凭据时重新检查 | 服务保持运行，受保护的请求返回错误。用同一系统账户和缓存环境在终端解锁后重试 |
| 外部 HTTPS MCP 服务 | 经 `run` 启动时一次，若每个请求独立调用 allkey 则每次检查 | 按实际调用方式处理。allkey 没有内置 HTTPS 监听或远程审批，网络认证和访问控制由服务负责 |

systemd 的服务账户、登录会话和密钥环可能与桌面用户不同。请在实际服务环境验证缓存可见性，为 `vault_locked` 设置告警并避免无限重试。设备绑定不会自动续期，也无法保证重启后无人值守恢复。

`run` 会在启动前释放完整保险库，将选定值放入子进程环境，并在进程运行时为 stdout 和 stderr 保留脱敏所需的匹配数据。脱敏不覆盖网络响应、文件和进程自行产生的日志。只运行可信程序。若需停用已交付的值，应停止相关进程，并按需在凭据提供方撤销或轮换密钥。

## 故障处理

| 错误 | 下一步 |
|---|---|
| `vault_locked` | 检查提示模式、真实终端和本机桌面。也可在相同账户下手动 `allkey unlock --ttl 900` 后重试 |
| `prompt_cancelled` 或 `prompt_timeout` | 本次请求已结束。核对请求来源和启动超时后再由人决定是否重试 |
| `device_unavailable` | 检查系统支持和本机绑定。需要时改用主密码，撤销失效绑定后再注册 |
| `keyring_unavailable` | 检查系统凭据存储，或重新请求并仅批准一次。Linux 可安装 `libsecret-tools` 或 `keyutils` |

## English

[Back to README](./README.en.md) · [中文](./AUTHORIZATION.md)

### Choose the scope

| Choice | What it grants | When it ends |
|---|---|---|
| `device enroll` | Lets this OS user verify with this device for a particular vault path. Enrollment alone creates no session | Revoke the binding with `device revoke`. Loss of the device key also prevents use |
| Run once (default) | Only this invocation can use the approval. Its child receives the selected environment variables | No reusable session is created. The child retains its own copy |
| Share from the dialog or run `unlock` | Other calls by the same OS user with access to the cache can use the **entire vault**, including other applications and MCP requests | Fixed expiry or `lock`. Reads never extend it |

### Get started

Use a local interactive terminal and an existing vault. Use the same `--vault <path>` throughout if you have a custom location.

```sh
allkey device status --json
allkey device enroll
allkey run --prompt auto -k GITHUB_TOKEN -- gh repo list
```

1. Status checks only for a local record. It returns `enrolled`, `not_enrolled` or `unsupported` without testing hardware availability. Legacy Mac records return `device_reenrollment_required`. Skip enrollment on Linux.
2. On a supported Mac or Windows PC, enter the master passphrase again and approve the system request. Enrollment verifies the vault and tests unsealing before saving the binding. A cached session or environment variable cannot authorize enrollment.
3. If a session is already active, `run` skips the dialog. To try verification immediately, run `allkey lock` once other jobs no longer need that session. For a new vault, `init --no-unlock` skips the initial session.

**Windows Hello**　Choose this Windows device when creating the passkey, then complete the verification prompt. The name `allkey.localhost` is a local identifier. No website is contacted. Enrollment requires a device-bound passkey ineligible for backup and a successful PRF evaluation. Windows may ask you to confirm each matching local passkey deletion. Unlock refuses ambiguous matches. Confirm you have the master passphrase before revoking and re-enrolling. If you see `device_revocation_incomplete`, the local Credential Manager record was removed but passkeys may remain. Resolve the WebAuthn error on this machine and retry `device revoke` with the same `--vault` path. Cancellation and timeout discard the result. A legacy RSA provider window may still need to be dismissed manually.

Keep the master passphrase for recovery and other machines. Sync transfers the standard age vault. Each device needs its own enrollment.

### How run selects a prompt

A nonempty `ALLKEY_PASSPHRASE` takes priority over a valid vault session. If neither is available, the table below applies. An incorrect supplied credential stops the request.

`--non-interactive` takes priority over `--prompt <mode>`, followed by the `prompt` field in `~/.allkey/config.json`, then `tty`. To enable desktop handling across launchers, add `"prompt": "auto"` to the existing configuration.

| Mode | Enrolled local desktop | Other local calls | SSH |
|---|---|---|---|
| `tty` (default) | Hidden terminal input only | Hidden terminal input only | Hidden terminal input only |
| `auto` | Device verification first, even from a terminal | Hidden input with a terminal, otherwise try a local password dialog | Hidden terminal input only |
| `gui` | Device verification first | Local password dialog only | Refuse |
| `never` or `--non-interactive` | No prompt | No prompt | No prompt |

Both stdin and stderr must be terminals for hidden input. Pipes belong to the child. Any of `SSH_CONNECTION`, `SSH_CLIENT` and `SSH_TTY` disables desktop prompts even with X11 forwarding. Setting `CI` disables `auto` and `gui` prompts. Use `--non-interactive` for unattended launches even with a PTY.

`exec` is for trusted human use and leaves output unredacted. With all three streams attached to terminals it follows the table above. With any stream redirected and no explicit `ALLKEY_PASSPHRASE`, it cannot reuse a session. Fresh local desktop approval requires an explicit `--prompt gui`. A configured default cannot enable it and `--non-interactive` still disables prompts. Look for the `unredacted exec` label.

`list --json` and `show --json` only use existing credentials. Interactive management prompts identify the operation and vault filename and prefer an enrolled device on a local desktop terminal. Windows prints the summary to the terminal before invoking Hello. Only explicit `--stdin` data input allows a pipe with a terminal on stderr. Without credentials or an eligible terminal, the command returns `vault_locked`. Native MCP never prompts. The separate `apply` confirmation rules still apply.

`recovery` exports the entire vault. Even with `--json`, all three streams must be terminals and you must enter the master passphrase again. Environment variables, sessions and device verification cannot authorize this export. Use a trusted terminal without recording, logging or agent control.

### Approve a desktop request

Check the program and vault filenames and up to three key or preset names. Additional items appear as a count. A request for `--all` is marked explicitly. Arguments, full paths and secret values stay out of the dialog. Filenames can be imitated. **Approve only commands you initiated.**

- Use device verification or explicitly switch to the master passphrase. Without enrollment, enter the passphrase directly. Linux asks for the scope before collecting the passphrase.
- Leave sharing off for one run. **Share this vault for 15 minutes** creates a 900-second session only after successful vault verification. Other applications, terminals and keys are in scope.
- Desktop requests for the same vault share a lock. Waiters recheck the cache. Only a shared session lets them proceed. Allow 60 seconds for queuing, prompts and device verification, plus time to decrypt and start the child.
- Cancellation, timeout, authentication failure or failure to save a requested session stops the command before it starts. To try another method, initiate a new request yourself.

| Platform | Device verification | Session storage and requirements |
|---|---|---|
| macOS | macOS 14+ with Secure Enclave. CryptoKit HPKE seals the passphrase. The login Keychain holds the sealed record. Private key use requires user presence through Touch ID or another system method | A separate Keychain entry and expiry timestamp. Source builds need Swift and a macOS 14+ SDK. Distribution remains a single binary |
| Windows | Local console with a compatible Windows Hello provider. WebAuthn API v6 and later use a device-bound passkey PRF and ChaCha20-Poly1305. Credential Manager stores only ciphertext. Existing RSA-OAEP SHA-256 bindings and older APIs keep the original path. The passphrase limit is 190 UTF-8 bytes | User-scoped DPAPI-encrypted file. Remote Desktop cannot open this prompt. Enrollment makes no TPM guarantee |
| Linux | No device enrollment. Local X11 or Wayland sessions need `pinentry-qt`, `pinentry-gnome3` or `pinentry-gtk-2` in `/usr/bin` | Secret Service cache reads search unlocked entries only. The kernel keyring via `keyctl` from `keyutils` is also supported. On headless systems use a terminal or unlock ahead of time |

Linux runs `/usr/bin/secret-tool` and `/usr/bin/keyctl` independently of `PATH`. If `secret-tool` was installed elsewhere, WebDAV cannot read or clear its old keyring password either. Check the installation path before reconfiguring WebDAV to avoid its existing `0600` file fallback (`cloud-webdav.cred`, reversible Base64). This is separate from opt-in vault session files.

On systems with systemd seats, logind must confirm an active local graphical session for the calling process with `LockedHint=no`. Detached services may need a prior unlock from a local terminal. Without systemd seats, desktop checks rely on the display environment and `XDG_SESSION_TYPE`.

Linux checks for `pinentry-qt`, `pinentry-gnome3` and `pinentry-gtk-2` in that order and uses the first one it finds. The GNOME system prompt (GCR 3 or 4) leaves **Share this vault for 15 minutes** unchecked by default. Qt and GTK 2 offer separate buttons. Enter the vault master passphrase in pinentry and check the scope on the approval button. A successful system fingerprint check with `fprintd` cannot unlock an allkey vault on Linux.

### Mac binding upgrades and trust boundaries

- New bindings use the login Keychain’s default application access controls. Rebuilding or replacing an ad-hoc signed executable may require renewed Keychain authorization or prevent reading a binding. Verify the build first. Private key use still requires user presence.
- Some v1 preview builds allowed other apps running as the same user to read the sealed record and request system verification with their own explanation. Only approve requests you initiated. This version will not unlock with v1 records. On `device_reenrollment_required`, make sure you know the master passphrase, then run `allkey device revoke` followed by `allkey device enroll` for the same vault in a trusted terminal. Use the same `--vault` path on both commands. A legacy record takes precedence even if a new binding exists. When prompted by `run`, you can still use the master passphrase. No automatic deletion or migration occurs.
- Revocation removes the local Keychain record. It cannot recall previously copied records or end shared sessions. Address any potentially exposed credentials separately if you suspect an unintended approval.
- Prompts require a logged-in local console. The dialog periodically rechecks the session and rejects a reported screen lock. Some macOS versions omit the lock hint, so lock detection is best effort.

### Check authorization scope on a Linux desktop

Use a local graphical terminal and a locked test vault containing only a dummy `DEMO_KEY`. Leave both `DEMO_KEY` and `ALLKEY_PASSPHRASE` unset in the shell. The child prints `OK` only if it receives a nonempty test value and keeps that value hidden.

1. Run `allkey run --prompt gui -k DEMO_KEY -- sh -c 'test -n "$DEMO_KEY" && echo OK'`. Choose **Run once** and enter the passphrase. Expect `OK`.
2. Run `allkey run --non-interactive -k DEMO_KEY -- sh -c 'test -n "$DEMO_KEY" && echo OK'`. Expect `vault_locked` with no dialog.
3. Repeat step 1 and choose 15-minute sharing. Step 2 should now print `OK`. Run `allkey lock` and repeat step 2 to confirm it returns `vault_locked` again.

### Start and end sessions

```sh
allkey unlock --ttl 900            # Master passphrase, 15 minutes
allkey unlock --device --ttl 900   # Alternative with a local binding
allkey lock                        # End the session, keep enrollment
allkey device revoke               # Remove enrollment, keep any active session
```

Automatic unlock during `init` and explicit `unlock` (including `--device`) retain the 8-hour default. Set `--ttl` in seconds up to 4294967295. Zero means one second. Queuing, device approval and vault verification for `unlock --device` share a 60-second deadline, checked again before storing the session. Desktop sharing always lasts 15 minutes. Some backends clean up expired records upon the next access. The optional Base64 file fallback is reversible and requires explicit `--allow-file-cache` with ordinary `init` or `unlock`. Desktop sharing and `unlock --device` cannot enable it.

Enrollment, revocation and `unlock --device` require a local desktop terminal outside SSH and CI. Lock and revoke at the old path before moving the vault. Re-enroll after changing its passphrase. Locking cannot clear a passphrase already set in another process's environment.

### Long-running jobs and MCP

A service launched at 09:05 with a session that expires at 09:15 still has its injected keys at 09:20. Restarting or reading the vault again requires fresh access.

| Workload | When credentials are checked | After expiry |
|---|---|---|
| `allkey run --non-interactive -k API_KEY -- my-daemon` | Once at start. Select only necessary keys and prefer a foreground service | Existing processes keep their environment. A restart needs valid credentials |
| Native `allkey mcp` over stdio | Each protected call to `allkey_list`, `allkey_notes_mask` or `allkey_notes_commit` checks access without prompting | The server stays up. Unlock in the same user and cache context and retry the affected call |
| External HTTPS MCP service | Once if wrapped in `run`, or per request if it invokes allkey separately | The respective rule above applies. The external service handles transport security and authorization. allkey has no HTTPS listener or remote approval flow |

A systemd service may run under a different account, session or keyring. Verify access in that context and avoid automatic restart loops when locked. Enrollment cannot renew a session or guarantee unattended restarts. Keep master passphrases out of arguments, chat, service units and MCP requests.

The CLI drops the full vault before spawning the child and retains the matching data needed to redact stdout and stderr. Redaction cannot cover HTTP responses, files or other output channels. Only run trusted programs. Stop affected processes and revoke or rotate keys at the provider when access must end.

### Troubleshooting

| Error on stderr | Action |
|---|---|
| `vault_locked` | Check the mode and local desktop or terminal. Alternatively run `allkey unlock --ttl 900` in the same user context |
| `prompt_cancelled` or `prompt_timeout` | Check the request source and launcher timeout. Leave any retry to the user |
| `device_unavailable` | Check platform support and enrollment. Use the master passphrase or revoke a stale binding and enroll again |
| `keyring_unavailable` | Check the OS store or start a fresh one-time request. Linux can use `libsecret-tools` or `keyutils` |
