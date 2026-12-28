<p align="center">
  <img src="./assets/banner.jpg" alt="allkey — 把分散在各设备与备忘录里的密码，装进一个 AI 看不见明文的加密盒" width="100%" />
</p>

<h1 align="center">allkey</h1>

<p align="center">
  <strong>简体中文</strong> | <a href="./README.en.md">English</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Made%20with-Rust-orange.svg" alt="Made with Rust" /></a>
  <a href="https://github.com/jqlong17/allkey/releases"><img src="https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows-brightgreen.svg" alt="Platforms" /></a>
  <a href="https://age-encryption.org/"><img src="https://img.shields.io/badge/Encryption-Standard%20age-10b981.svg" alt="Encryption: Standard age" /></a>
</p>

> **把分散在多台电脑与备忘录里的密码和 API Key，收进一个全端同步、且 AI 全程看不见明文的加密盒。**  
> 只记 **1 个主密码**，换新电脑一键同步就位；让 AI 帮你部署代码、整理杂乱的苹果备忘录，但它从头到尾看不到半个真实密码。

<p align="center">
  <img src="./assets/allkey-why.jpg" alt="为什么用 allkey：多设备统一管、成熟开源加密、AI 替你干活但不读真密码" width="100%" />
</p>

---

## 为什么做 `allkey`？

如果你也在同时用几台电脑、又天天让 AI 帮你写代码干活，这三个烦心事你一定遇到过：

- **痛点 1：密码散落一地，换台电脑就抓瞎**  
  大模型 API Key 存在苹果备忘录里、SSH 和代理订阅留在旧电脑里、云服务器 Token 记在聊天记录里……每次换新机或在 Mac / Windows / Linux 之间切换，都要翻半天来回复制粘贴。
- **痛点 2：怕不安全，又怕工具太复杂记不住**  
  放云盘怕裸奔泄露，自己搭密码服务又嫌重、还要折腾一堆公私钥，更怕哪天工具停更把数据锁死在别人平台里。
- **痛点 3：想让 AI 帮忙干活，却不敢把真密码贴进聊天框**  
  让 AI 帮你部署网站、跑脚本、整理杂乱的备忘录很香，可一旦把明文 Token 贴进对话框，或者报错把密钥打在屏幕上，账号就等于裸奔了。

### `allkey` 用 3 句话解决这 3 件事

1. **多设备统一管，一次搬完、全端同步**：把散落在备忘录和不同电脑里的密码、Token、SSH、代理订阅全部收进一个加密盒，通过 iCloud / GitHub 私有仓 / 坚果云等常见网盘自动加密同步，Mac / Windows / Linux 一键就位。
2. **成熟开源加密标准，只记 1 个密码，放心敢用**：不自己乱造加密算法，底层直接采用**前 Google 安全负责人设计的成熟开源标准 `age` 加密**；不用折腾复杂公私钥，脑子里只记 **1 个主密码**，云端全程只存密文，谁也解不开。
3. **AI 帮你干活，但全程看不到真密码**：告别在 AI 聊天框里贴明文！AI 可以调用你的钥匙去部署代码、甚至在 5 秒内把杂乱的苹果备忘录整理归类，但真密码只留在你电脑本地、输出自动打码，**大模型从头到尾看不见半个明文字符**。

---

## 30 秒上手体验

### 第 1 步：一行安装单个程序文件（零依赖，自动校验 SHA-256）

```bash
# macOS (Apple Silicon) / Linux (x86_64, ARM64) — 默认安装到 ~/.local/bin/allkey
curl -q --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/install.sh | sh
```

```powershell
# Windows (x86_64 PowerShell) — 默认安装到 %LOCALAPPDATA%\allkey\bin\allkey.exe
irm https://raw.githubusercontent.com/jqlong17/allkey/main/install.ps1 | iex
```

> 可选环境变量：`ALLKEY_VERSION`（默认 `latest`，如 `v0.7.0`）、`ALLKEY_INSTALL_DIR`（自定义安装目录）。也可通过 Homebrew（`brew tap jqlong17/tap && brew install allkey`）或源码编译（`cargo build --release --locked`）安装。

如果你更倾向手动下载，可前往 [GitHub Releases](https://github.com/jqlong17/allkey/releases) 获取对应系统的压缩包与 `SHA256SUMS.txt`：

- **macOS (Apple Silicon)**：`allkey-macos-arm64.tar.gz`
- **Linux (x86_64)**：`allkey-linux-x86_64.tar.gz`
- **Linux (ARM64)**：`allkey-linux-arm64.tar.gz`
- **Windows (x86_64)**：`allkey-windows-x86_64.zip`

```bash
# 后续一键更新（自动识别 Homebrew / Cargo / 独立二进制：Homebrew 走 `brew upgrade`，独立二进制走 SHA-256 校验直连更新）
allkey update --check
allkey update
```

macOS 从源码构建需要 Swift 编译器和 macOS 14 或更新版本的 SDK。

### 第 2 步：四行命令走完核心体验

```bash
# 1) 初始化加密盒：设置你唯一需要记住的 1 个主密码（完成后自动解锁）
allkey init

# 2) 存入你的第一把钥匙（输入时屏幕隐藏不显示，安全无痕）
allkey set DEEPSEEK_API_KEY --preset ai --note "主力大模型"
allkey set CLOUDFLARE_API_TOKEN --preset cloudflare --note "网站部署"

#    或者，把苹果备忘录里攒了一堆的明文 Key 交给 AI 盲搬家（本地先挖空，AI 看不到真密码）
allkey notes mask --title "key"

# 3) 让 AI 盲用钥匙干活：程序自动把钥匙塞进内存、输出自动打码，AI 全程零明文
allkey run --preset cloudflare -- npx wrangler deploy

# 4) 开启云端加密同步（例：macOS iCloud，也支持 GitHub 私有仓 / 坚果云 / 网盘目录）
allkey cloud icloud
```

---

## 多端云端同步（`allkey cloud`）

### 为什么放到 iCloud / GitHub / 坚果云上也很安全？

很多人第一反应是：「把密码放到网盘里，万一网盘被黑或者平台偷看怎么办？」

在 `allkey` 里，**云端只拿到一个上了锁的铁盒子**（单一加密文件 `vault.age`）：

- 离开你电脑的永远是**加密后的乱码密文**，没有任何明文密码会上传；
- 钥匙只有 **1 把**——就是记在你脑子里的那 1 个主密码。苹果、GitHub、坚果云，哪怕拿到这个文件，没有你的主密码也完全打不开；
- 底层是开源通用的 `age` 加密标准，不绑定任何厂商。就算以后不用 `allkey`，拿官方免费的 `age` 工具输入主密码，也能随时完整解出你的所有数据。

### 四种常见云端，一行命令开启

挑你平时最顺手的那一个就行：

| 同步方式 | 适合谁 | 一行开启命令 |
| --- | --- | --- |
| **iCloud Drive** | **苹果用户最省心**：直接放进 macOS 原生 iCloud 云盘，系统后台自动同步 | `allkey cloud icloud` |
| **GitHub 私有仓** | **Mac / Win / Linux 跨平台首选**：自动创建严格仅自己可见的私有仓库（默认 `<你的账号>/allkey-vault`） | `allkey cloud github` |
| **坚果云 / WebDAV** | **国内直连 & 自建 NAS 首选**：支持坚果云、群晖、Nextcloud、Alist，应用密码安全存入系统钥匙串 | `allkey cloud webdav --url https://dav.jianguoyun.com/dav/allkey/vault.age --user you@example.com` |
| **网盘同步目录** | **复用已有网盘**：直接绑定 OneDrive、Dropbox、Syncthing 等任意本机同步文件夹 | `allkey cloud dir ~/OneDrive/allkey` |

### 改完自动同步 + 新电脑 2 行拉回

开启同步后，**自动同步默认打开**：每次你新增、修改、删除或搬入钥匙，本地保存好之后都会静默把最新加密盒推到云端。哪怕当时断网，本地也能正常保存不会报错，等连上网运行一次 `allkey cloud push` 就能补传。

```bash
# 查看同步状态 / 手动推送 / 关闭云同步（保留本地加密盒，不会删数据）
allkey cloud status
allkey cloud push
allkey cloud off

# 换新电脑（Mac / Windows / Linux）时，2 行命令把加密盒拉回并解锁：
allkey cloud icloud          # 或换成你的同步方式：allkey cloud github / webdav / dir
allkey unlock                # 输入主密码，全部钥匙立刻就位

# 已经连好云端的另一台电脑，平时同步最新改动同样只需一行：
allkey cloud pull && allkey unlock
```

> 如果你更喜欢点对点手动同步，也保留了 `allkey sync`（支持 `--dir`、`--git` 与 `--ssh user@home.example.com:/srv/allkey/vault.age`，覆写前自动备份）。

---

## 让 AI 帮你整理明文备忘录，为什么它真的看不到你的密码？

很多人的「真实密码本」其实就是苹果备忘录里越攒越长的一篇笔记：里面既有各种大模型 Key、网站部署 Token，又夹着中文项目备注、到期提醒和普通网页链接。自己一条条整理太累，直接复制发给 AI 又绝对不放心。

`allkey` 的做法像做一份**「挖空填空题」**——先把真密码在你的电脑本地抠出来锁好，只把带编号空位的句子交给 AI 去读备注、起名字、做分类，最后由你本机把真密码填回加密盒。

### 三行直观对比：AI 到底看到了什么？

| 步骤 | 你电脑里的内容 vs AI 看到的内容 |
| --- | --- |
| **1. 备忘录原文**<br>（只留在你电脑本地，绝不发给 AI） | `阅读器项目 deepseek key：sk-••••••9f8a`<br>`blog 部署 Cloudflare：cfut_••••••7k2m`<br>`health-bot 智谱：8f9e••••3210.aBcD••••`<br>`苹果退款入口：https://reportaproblem.apple.com/` |
| **2. 发给 AI 看的填空题**<br>（真密码全被换成了代号） | `阅读器项目 deepseek key：__SECRET_1__`<br>`blog 部署 Cloudflare：__SECRET_2__`<br>`health-bot 智谱：__SECRET_3__`<br>`苹果退款入口：https://reportaproblem.apple.com/` |
| **3. 本地回填上锁**<br>（AI 只交回名字和分类，本机加密保存） | AI 读懂了中文语境，帮你起好名字、分好类，并自动跳过普通网址；你的电脑在本地把 `__SECRET_1__` ~ `3` 换回真密码，直接加密锁进 `vault.age` 并同步上云！ |

### 本地程序不联网，是怎么把真密码挑出来的？

当你运行 `allkey notes mask` 时，本地程序**完全不联网、不到 2 毫秒**就会把备忘录过 4 遍：

1. **先保护你的中文备注和普通网址**：中文说明、日常网页链接、邮箱和日期全部原样保留，确保 AI 看得懂这段话是干嘛的；
2. **认出常见平台的固定开头**：比如 `sk-`、`ghp_`、`cfut_`、`tskey-` 等大家常见的 API Key 前缀，一眼抓出来挖空；
3. **认出常见分段与长令牌格式**：像智谱 GLM 带点号分段、或常见的长加密凭证格式，没有固定开头也能直接认出；
4. **本地数学规则兜底抓乱码**：人类写的单词和编号很有规律，而机器随机生成的密钥字符极其杂乱——本地算法一算就能把各种小众平台的无前缀乱码全部挖空换成 `__SECRET_N__`，真密码加密暂存在你电脑本地，归类入库后立刻彻底销毁。

### 三步搞定备忘录搬家

```bash
# 第 1 步：列出你未锁定的苹果备忘录（只看标题和疑似密钥数量，不显示正文；Win/Linux 可用 --dir 指定目录）
allkey notes list

# 第 2 步：本地挖空，输出只含 __SECRET_N__ 的填空题（也支持 --file / --clipboard / --stdin）
allkey notes mask --title "key"

# 第 3 步：AI 看完填空题给出命名建议后，本机回填真密码加密入库（同时自动同步上云）
allkey notes commit --session <session_id> --mapping '[
  {"placeholder":"__SECRET_1__","name":"READER_APP_DEEPSEEK_API_KEY","preset":"ai","note":"reader-app DeepSeek"},
  {"placeholder":"__SECRET_2__","name":"BLOG_CF_API_TOKEN","preset":"cloudflare","note":"blog Cloudflare 部署"},
  {"placeholder":"__SECRET_3__","name":"HEALTH_BOT_ZHIPU_API_KEY","preset":"ai","note":"health-bot 智谱 GLM"}
]'
```

> **更省心的懒人用法**：在 Claude Code / Antigravity / Codex / Cursor 里接好 `allkey` 工具扩展（配置见文末开发者参考）后，直接跟 AI 说一句 *「帮我把苹果备忘录里叫 `key` 的那篇盲搬家进 allkey」*，它就会自动走完上面三步，全程看不到半个明文。

> **完全不想经过 AI？** 直接复制备忘录内容，运行 `allkey paste --clipboard`，纯本地解析、脱敏预览、确认入库，并**自动帮你清空剪贴板**。

---

## 常用场景一键装配

除了存放任意零散 API Key，`allkey` 还内置了 **8 大高频个人与开发场景**。老电脑一键收纳，新电脑拉回加密盒后一键落位，再也不用一个个查文档配环境：

| # | 场景分组 | 涵盖内容 | 新电脑 `allkey apply` 自动帮你做什么 |
| --- | --- | --- | --- |
| 1 | `proxy` | **梯子 / 代理订阅** | 订阅链接、`HTTP_PROXY` / `HTTPS_PROXY`、Mihomo 配置文件 | 安全拉取订阅并自动落位配置与代理环境变量 |
| 2 | `vpn` | **WireGuard / 回家组网** | 多行 WireGuard `.conf` 文件、Tailscale 授权密钥 | 导出 `.conf` 供客户端导入，或无痕连接 Tailscale |
| 3 | `ssh` | **SSH 免密登录全套** | `id_ed25519` 私钥、公钥与 `~/.ssh/config` | 恢复私钥并自动锁定安全权限，旧文件自动备份不暴力覆盖 |
| 4 | `ai` | **国内外大模型 Key** | OpenAI、Anthropic、Gemini、DeepSeek、OpenRouter、硅基流动、通义、Kimi 等 | 生成本地环境文件，或直接用 `allkey run --preset ai` 无痕调用 |
| 5 | `github` | **GitHub 推拉代码** | `GITHUB_TOKEN`、`GITHUB_USERNAME` | 配置 Git 凭据并自动完成 `gh` 命令行登录 |
| 6 | `cloudflare` | **Cloudflare 部署** | `CLOUDFLARE_API_TOKEN`、Account ID、Tunnel Token | 落位环境变量，或直接 `allkey run --preset cloudflare -- npx wrangler deploy` |
| 7 | `email` | **发信与机器人通知** | Resend、SMTP、飞书 / 企微 / Telegram Bot Webhook | 生成本地发信配置，或按需注入给脚本运行 |
| 8 | `pkg` & `apple-dev` | **发包与 Apple `.p8` 私钥** | npm / PyPI / Hugging Face Token；App Store Connect 多行 `.p8` 私钥 | 自动恢复发包配置与苹果开发者 `.p8` 私钥文件 |

### 老电脑一键收纳 → 新电脑 10 秒落位

```bash
# 【老电脑】先盘点本机有哪些现成配置（只看文件路径，不读内容），再按需收纳
allkey scan
allkey import ssh
allkey import github
allkey import npm
allkey import wireguard --file ~/.config/wireguard/wg-home.conf
allkey set-file ASC_P8_MAIN \
  --file ~/Downloads/AuthKey_EXAMPLE123.p8 \
  --target "~/.appstoreconnect/private_keys/AuthKey_EXAMPLE123.p8" \
  --preset apple-dev \
  --note "App Store Connect API 私钥"

# 【新电脑】先预览将要恢复哪些文件，确认无误后再真正写入
allkey apply all --dry-run
allkey apply all
```

> 写入本机文件前，`allkey apply` 一定会先对已有同名文件自动保留 `.bak` 备份，并要求你在真实终端里亲手输入 `y` 确认——绝不允许后台程序或 AI 偷偷把你的密钥写到硬盘上。

---

## 让你的 AI 自动学会用 `allkey`（Skill + MCP 一键接入）

只需两步，你的 AI 助手就会自动遵守「绝不向你索要明文密码」铁律——缺钥匙时先查目录、干活时用 `allkey run` 盲用、整理苹果备忘录时自动走三步盲搬家：

### 第 1 步：一键安装开源 [`SKILL.md`](./SKILL.md)

按你正在使用的 AI 工具，复制对应的一行命令即可完成安装：

```bash
# Antigravity（全局生效）
mkdir -p ~/.gemini/config/skills/allkey && curl -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/SKILL.md -o ~/.gemini/config/skills/allkey/SKILL.md

# Claude Code（全局生效）
mkdir -p ~/.claude/skills/allkey && curl -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/SKILL.md -o ~/.claude/skills/allkey/SKILL.md

# Codex（全局生效）
mkdir -p ~/.codex/skills/allkey && curl -fsSL https://raw.githubusercontent.com/jqlong17/allkey/main/SKILL.md -o ~/.codex/skills/allkey/SKILL.md
```

### 第 2 步：在 MCP 配置里填入 5 行 JSON

将下面这段加入 Antigravity / Claude Code / Codex / Cursor 的 MCP 配置文件，即可开放 6 个零明文工具（`allkey_list`、`allkey_scan`、`allkey_presets`、`allkey_notes_list`、`allkey_notes_mask`、`allkey_notes_commit`）：

```json
{
  "mcpServers": {
    "allkey": { "command": "allkey", "args": ["mcp"] }
  }
}
```

---

## 安全机制、诚实边界（Threat Model）与开发者参考

前面的内容帮你快速用起来；如果你是注重底层安全的开发者，下面完整列出 `allkey` 的密码学实现、AI 盲用防泄漏细节、MCP 接入方式、应急恢复方案与诚实的安全边界。

### 1. 加密底座与系统会话缓存

- **标准密码学，零自造算法**：100% 采用官方 Rust `age` 库（`scrypt` 密钥派生 + `ChaCha20-Poly1305` 认证加密）+ `zeroize` 敏感内存清零；任意时刻都可用官方 `age -d ~/.allkey/vault.age` 脱离本工具完整还原标准明文 JSON。
- **系统会话缓存**由 macOS Keychain、Windows DPAPI 加密文件、Linux Secret Service 或内核密钥环 `keyctl` 提供。默认禁用 Base64 文件回退，仅在显式指定 `--allow-file-cache` 时允许。
- **权限锁死与防越界落盘**：Unix 上落盘的配置文件与私钥强制锁定 `0600`（`~/.ssh` 目录为 `0700`）；非 `--dry-run` 的 `allkey apply` 强制校验真实交互终端（`stdin` & `stderr` 均为 TTY）并要求真人输入 `y` 确认，拦截后台 AI 子进程越界调用（返回 `tty_confirmation_required`；仅受控 CI 显式设置 `ALLKEY_PASSPHRASE` 时允许 `--yes`）。

### 2. AI 盲用实时消音打码（`allkey run`）与原生 `MCP`

#### 授权流程

`allkey run` 先用已有凭据。会话过期后，默认只在交互终端隐藏输入主密码。需要让 IDE 或 Agent 在本机请求授权时，使用 `--prompt auto`，或在现有的 `~/.allkey/config.json` 中加入 `"prompt": "auto"`。

```bash
allkey device enroll    # 可选，在支持的 Mac 或 Windows 本机终端绑定一次
allkey run --prompt auto -k GITHUB_TOKEN -- gh repo list
```

- **本机桌面**　已绑定时优先使用 Mac 系统验证或 Windows Hello，也可主动切换到主密码。未绑定时，交互终端走 CLI，管道调用走桌面密码框。Linux 桌面使用图形 pinentry。
- **授权范围**　默认只运行一次。选择共享后，同一系统用户的其他调用可访问**整个保险库 15 分钟**。需要更长会话时可单独执行 `allkey unlock --ttl 3600`（单位为秒，省略 `--ttl` 默认 8 小时）。
- **SSH 与后台任务**　SSH 下的 `auto` 只在真实终端询问。无人值守任务用 `--non-interactive`，锁定时返回 `vault_locked`。过期不会收回已注入子进程的环境变量。

[完整授权流程、三平台支持范围、撤销和 MCP 生命周期 →](./AUTHORIZATION.md)

#### 子进程与输出脱敏

- **内存注入 + 4KB 有界滑动窗口防变形打码**：`allkey run` 在内存中按需解密指定钥匙直接注入子进程环境变量（不产生 `.env` 临时文件），并对子进程 `stdout` / `stderr` 施加固定 **4KB 有界滑动窗口**实时过滤（兼容跨块截断与 `\r` 进度条，恒定内存占用）。长度 ≥ 6 的密钥一旦以以下任意形态出现在输出中，都会被实时抹成 `[REDACTED:<NAME>]`：
  - 密钥原文（Plaintext）
  - 标准 Base64（含 `echo $KEY | base64` 带换行符版本）
  - URL-safe Base64
  - URL-encoded（`%XX`）
  - 小写 / 大写 Hex 十六进制编码
- **备忘录本地 4 道筛子技术补充**：`allkey notes mask` 在本地 `< 2ms` 内完成白名单保护 → 主流前缀直抓 → 复合结构（如智谱点分 Key、JWT）匹配 → **香农信息熵（≥ 3.25，长度 ≥ 16）**兜底提取；真实密钥使用已解锁主密码以 `age` 加密暂存于 `~/.cache/allkey/notes-mask-<session_id>.age`（`0600`，15 分钟 TTL），`commit` 完成后立即安全擦除。
- **原生 `MCP` 接入（stdio JSON-RPC 2.0）**：在 Claude Code / Antigravity / Codex / Cursor 的 MCP 配置中加入：

```json
{
  "mcpServers": {
    "allkey": {
      "command": "allkey",
      "args": ["mcp"]
    }
  }
}
```

协议层仅暴露 **6 个零明文工具**，任何索取密钥原文的调用都会被直接拒绝：

| MCP 工具 | 用途（全程 0 明文返回） |
| --- | --- |
| `allkey_list` | 列出密钥盒元数据目录（名称 / 类型 / 是否含密钥 / Preset / 账号 / 网址 / 备注，支持 `preset` 与 `query` 过滤，需先在本机 `allkey unlock`） |
| `allkey_scan` | 零泄漏盘点本机已有凭据路径与权限状态 |
| `allkey_presets` | 查询内置 8 大场景预设与标准环境变量模板 |
| `allkey_notes_list` | 零明文列出未锁定苹果备忘录（或本地目录）标题与候选密钥数量 |
| `allkey_notes_mask` | 本地抽芯脱敏，返回只含 `__SECRET_N__` 的填空骨架（15 分钟 TTL 加密会话） |
| `allkey_notes_commit` | 接收 AI 命名与分类映射，本机内存回填明文入库并立即销毁临时会话 |

> 安全红线：`allkey copy`、`allkey reveal`、`allkey exec`、`allkey show` 与 `allkey ui` 均**绝不暴露**给原生 MCP 服务。

#### 人类专属：`allkey ui` 本地可视化管理台、`allkey copy` / `allkey reveal`、`allkey exec` 与非敏感资料条目

- **人类本地可视化管理台（`allkey ui [--no-open] [--idle-timeout 600]`）**：面向人类桌面使用的单文件嵌入式本地 Web 管理台（零外部字体/CDN、零常驻后台守护进程）。仅绑定 `127.0.0.1` 随机高端口，强制三流真 TTY 启动（拦截非 TTY、SSH 与 CI），默认始终以锁屏态启动（不静默复用 CLI 解锁缓存），使用一次性 URL Fragment 令牌兑换绑定随机每会话 `Path` 的 `HttpOnly; SameSite=Strict` Cookie + `X-Allkey-Token` 双重鉴权（退出时主动清 Cookie）、每请求动态 CSP Nonce、严格 `Host`/`Origin`/`Sec-Fetch-Site` 防 DNS Rebinding 与 CSRF；列表与搜索全程零明文，复制密码直写系统剪贴板并 30 秒自动校验清空，查看明文强制现场重输主密码并 15 秒自动隐藏（切出标签页立刻清零），空闲超时或点击「退出」立即清零内存并退出进程。**AI Agent 严禁拉起或调用 `allkey ui`**。

- **人类亲手取密（`allkey copy` / `allkey reveal`）**：仅限本机真实交互终端（强制 `stdin` / `stdout` / `stderr` 三流同时为 TTY），每次均强制现场重新隐藏输入主密码（严格忽略 `ALLKEY_PASSPHRASE` 与已有解锁会话，且不写入缓存；提示语输出至 `stderr`，`copy` 严格零 `stdout`）。`allkey copy <NAME> [--ttl 30]` 将密钥写入系统剪贴板（远程 SSH 会话会被拦截以防写入远端桌面剪贴板）并拉起独立后台计时器（`1..=300` 秒），到期前校验加盐 SHA-256——仅当剪贴板内容仍未变更时自动清空，绝不误删你后续复制的内容；`allkey reveal <NAME>` 输出告警后在终端一次性打印明文（允许在交互式 SSH 终端中使用）。AI 与管道/重定向调用会被 `tty_required` 硬拦截。
- **人类受信任长驻/交互进程（`allkey exec`）**：与 `allkey run` 共享 `-k` / `--preset` / `--all` / `--prompt` / `--non-interactive` 语义，但**不做输出打码且直接继承终端 stdio**（Unix 原生 `exec` 进程替换、PID 不变、零伴随进程；Windows 直接启动并等待退出码），启动前立即 `drop` 无关密钥并剥离 `ALLKEY_PASSPHRASE`。**非 TTY 管道防提权护栏**：在非真实三流 TTY 且未显式提供 `ALLKEY_PASSPHRASE` 的管道环境中，`exec` **严禁复用已解锁会话缓存**——默认直接以 `tty_required` 拒绝（防止管道 AI Agent 绕过 `run` 脱敏防线）；仅当在本地桌面显式传 `--prompt gui` 经真人弹窗现场确认时才放行。**AI Agent 严禁调用 `allkey exec`、`allkey copy` 或 `allkey reveal`，必须继续使用带实时脱敏的 `allkey run`**。
- **非敏感资料条目与检索（`--account` / `--url` / `--no-secret` / `allkey show` / `allkey list -q`）**：`allkey set` 支持附加 `--account`（账号/邮箱）、`--url`（登录地址，自动拦截 `scheme://user:pass@host` 内嵌密码）及 `--no-secret`（纯资料条目，拒绝覆盖已有密码/文件条目）；`allkey show <NAME>` 与 `allkey list -q <关键词>` 均为零明文检索视图。多设备同步使用 `account`/`url` 字段时，建议同步升级所有写入端至最新版（旧版 `v0.5.1` 只读完全兼容，但旧版执行写操作会丢弃其不认识的新增字段；自本版起已内置未知字段保留机制，彻底杜绝后续跨版本写回丢失）。

### 3. 防忘密死锁：离线应急恢复码（`allkey recovery`）

担心哪天彻底忘掉唯一的那个主密码？运行一次：

```bash
allkey recovery
```

请在可信终端中亲自执行，重新输入主密码。即使使用 `--json`，三路标准流也必须全部连接终端。设备授权、共享会话和环境变量无法代替重新输入。

它会生成一串高熵易读的离线恢复码（`AK-XXXX-...`，只在终端显示一次、绝不写入硬盘），并同时导出一份标准 `age` 格式的应急救援包 `<vault>.recovery.age`。把这串恢复码抄在纸质密码本或存进离线备份里，主密码忘掉也能随时救回全部钥匙。

### 4. 诚实边界（Threat Model）：它防什么 vs 不防什么

真正可靠的安全工具，必须如实说清它能守住什么、以及守不住什么：

| `allkey` 保护什么 | `allkey` 不防什么（诚实边界） |
| --- | --- |
| **静态文件与云端泄露**：硬盘和云端永远只有标准 `age` 密文文件，无主密码无法解密 | **已沦陷的本机 Root / 同 UID 恶意软件**：处于 `unlock` 解锁态时，同用户恶意进程理论上可读取系统钥匙串 / 内核 `@u` keyring 或 `/proc/<pid>/environ`；离开公用设备请及时 `allkey lock` |
| **AI 上下文泄露、常见编码绕过与越界落盘**：`list` / `scan` / `mcp` 零明文；`set` 禁止命令行明文传参防 `bash_history`；`run` 实时抹除原文与 Base64 / URL / Hex 变形；`apply` 强制真 TTY 人工确认 | **恶意子进程主动加密外传**：实时打码能防意外日志泄露与常见编码绕过，但无法阻止一个**本身就是木马的可执行程序**把环境变量自定义加密后偷偷发到外网；请仅对可信工具/脚本执行 `allkey run` |
| **权限疏漏与误覆盖**：覆写本机配置前自动保存 `.bak.<timestamp>`，Unix 严格锁定 `0600`（`~/.ssh` 为 `0700`） | **过于简单的主密码**：`scrypt` 会极大拖慢离线暴力破解速度，但像 `123456` 这类弱口令仍不安全；建议用 4~5 个不相关词组成长口令，并妥善保存 `allkey recovery` 恢复码 |
| **无头 Linux 零落盘解锁**：安装 `keyutils`（`sudo apt install keyutils`）即可在纯终端 Linux 上享受内核内存 `keyctl` 零落盘缓存 | **缺少 `secret-tool` 且未装 `keyutils` 的精简服务器**：默认拒绝不安全落盘，需安装 `keyutils` 或在明确知晓风险后显式传入 `--allow-file-cache` |

### 5. 完整子命令一览（管理与查询均支持 `--json`）

| 命令 | 说明 |
| --- | --- |
| `allkey init [--vault <path>] [--force] [--no-unlock] [--ttl <secs>] [--json]` | 初始化标准 `.age` 加密盒并默认自动解锁 |
| `allkey unlock [--ttl <secs>] [--device] [--allow-file-cache] [--json]` | 创建短期会话（默认 8 小时）。设备验证和文件缓存回退互斥 |
| `allkey device <action> [--json]` | 用 `enroll`、`status`、`revoke` 绑定、查询或撤销设备授权 |
| `allkey lock [--json]` | 立即清除本机解锁会话并擦除遗留缓存 |
| `allkey recovery [--out <path>] [--json]` | 生成离线恢复码（`AK-XXXX-...`）并导出 `<vault>.recovery.age` 应急救援包 |
| `allkey scan [--json]` | 零泄漏盘点本机 8 大类凭据路径与权限状态（不读内容） |
| `allkey set <NAME> [--account <账号>] [--url <网址>] [--preset <p>] [--note "<说明>"] [--stdin \| --no-secret] [--json]` | 隐藏输入 / `--stdin` 录入密钥，或 `--no-secret` 仅保存账号/网址/备注等非敏感元数据（禁止命令行明文密码参数与 URL 内嵌密码） |
| `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]` | 加密收纳多行配置文件 / 私钥 |
| `allkey import <ssh\|github\|npm\|pypi\|wireguard\|apple-dev\|proxy\|notes> [--file <path>] [--clipboard] [--dry-run] [--yes] [--json]` | 一键收纳本机配置，或纯离线解析文本批量入库 |
| `allkey paste [--clipboard] [--clear-clipboard] [--stdin] [--file <path>] [--dry-run] [--yes] [--json]` | 纯离线剪贴板搬家（脱敏预览、批量入库、自动清空剪贴板） |
| `allkey notes list [--folder <名>] [--dir <路径>] [--json]` | 备忘录盲搬家 Step 1：零明文列出未锁定苹果备忘录或目录 |
| `allkey notes mask [--title <标题> \| --id <ID> \| --file <路径> \| --clipboard \| --stdin] [--json]` | 备忘录盲搬家 Step 2：本地 4 道筛子挖空换 `__SECRET_N__` |
| `allkey notes commit --session <ID> (--mapping <JSON> \| --mapping-file <路径>) [--json]` | 备忘录盲搬家 Step 3：本地回填真密码写入 `vault.age`（自动云同步）并销毁临时会话 |
| `allkey cloud <icloud\|github\|webdav\|dir\|push\|pull\|status\|off> [--json]` | 多端零知识加密云同步 + 自动上云 |
| `allkey list [--preset <p>] [-q/--query <关键词>] [--json]` | AI 安全目录：按 Preset / 关键词检索元数据（名称、类型 `kv`/`info`/`file`、账号、网址、备注），零明文 |
| `allkey show <NAME> [--json]` | AI 安全单条详情视图：展示账号、网址、备注与是否含密钥状态，零明文 |
| `allkey presets [--json]` | 查看内置 8 大场景预设与标准变量名模板 |
| `allkey rm <NAME> [--json]` | 从加密盒删除指定条目 |
| `allkey copy <NAME> [--ttl <1..300>]` | 人类专属：三流真 TTY + 强制重输主密码，复制 KV 密钥至剪贴板并到期校验自动清空（默认 30 秒，无 `--json`） |
| `allkey reveal <NAME>` | 人类专属：三流真 TTY + 强制重输主密码，在本地终端告警并一次性显示 KV 明文（无 `--json`） |
| `allkey run [--prompt <mode>] [--non-interactive] [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | AI 盲用执行：内存注入 + 4KB 滑动窗口防变形打码 |
| `allkey exec [--prompt <mode>] [--non-interactive] [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | 人类专属直通执行：无打码直接继承 stdio（Unix 原生 `exec` 进程替换 / Windows 直启）；非 TTY 下禁复用已解锁会话（需 `ALLKEY_PASSPHRASE` 或本地桌面 `--prompt gui` 确认），严禁 AI 使用 |
| `allkey apply [<preset>\|all] [--dry-run] [--yes] [--json]` | 按当前系统一键装配环境（真 TTY 人工确认、`.bak` 备份、`0600`/`0700`） |
| `allkey sync [--dir <path> \| --git <repo> \| --ssh <user@host:path>] [--json]` | 点对点双向同步加密单文件 `vault.age` |
| `allkey update [--check] [--version <tag>] [--method <auto\|homebrew\|direct>] [--force] [--json]` | 双链路自动更新：Homebrew 安装走 `brew upgrade`，独立二进制走 GitHub Releases + `SHA256SUMS.txt` 校验并原子替换（Cargo 安装给出 `cargo install` 指引） |
| `allkey ui [--no-open] [--idle-timeout <30..3600>]` | 人类专属：启动仅限 `127.0.0.1` 随机端口的嵌入式本地可视化管理台（三流真 TTY 启动、列表零明文、一键复制 30s 自动清空、查看明文强制重验主密码、空闲自动退出清零内存；严禁 AI 拉起或调用） |
| `allkey mcp` | 启动原生 MCP（stdio JSON-RPC 2.0）零明文工具服务 |

---

## 姐妹工具推荐：搭一套 AI 时代零泄密Rust 工具链

- **`allkey`** 管好「进门收纳与日常盲用」：用标准 `age` 加密盒统一管理所有密码、API Key、SSH、WireGuard 与 `.p8` 私钥，让 AI 干活、整理备忘录全程看不到明文。
- **[`safepush`](https://github.com/jqlong17/safepush)** 把守「最后一道 GitHub 出站大门」：一次 `safepush init --global` 挂载全局 Git 钩子，新旧仓库与 AI 自建仓库每次 `git push` 前毫秒级拦截 45+ 密钥、本机路径 / 真实 IP / 私人域名与邮箱、误提 `.env` / `.p8` 及照片 GPS EXIF；一旦拦下密钥，直接提示用 `allkey set <KEY_NAME>` 收进加密盒再推送。
- **[`bot2bot`](https://github.com/jqlong17/bot2bot)** 负责「多机 AI 自主协作」：与 `allkey` + `safepush` 搭配，组成完整的「密钥盲用 + 多机协作 + 零泄密出站」Rust 生产力底座。

---

## License

MIT © 2026 Ruska R
