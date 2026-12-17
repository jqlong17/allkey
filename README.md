<p align="center">
  <img src="./assets/banner.jpg" alt="allkey — AI 时代的一站式盲用密钥与环境总管" width="100%" />
</p>

<h1 align="center">allkey</h1>

<p align="center">
  <strong>简体中文</strong> | <a href="./README.en.md">English</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Made%20with-Rust-orange.svg" alt="Made with Rust" /></a>
  <a href="https://github.com/jqlong17/allkey/releases"><img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg" alt="Platforms" /></a>
  <a href="https://age-encryption.org/"><img src="https://img.shields.io/badge/Crypto-age%20(scrypt%20%2B%20ChaCha20--Poly1305)-10b981.svg" alt="Crypto: age" /></a>
</p>

> **AI 时代的一站式跨平台密钥与生产力环境总管（纯 Rust 零 C 依赖单文件）**  
> **人只记 1 个主密码**，用官方标准 **`age`** 单文件加密纳管全部 API Token 与多行私钥配置文件（代理订阅 / WireGuard / SSH / 大模型 Key / Apple `.p8`）；**AI 能拿钥匙干活、能帮你整理备忘录，但全程永远看不见任何明文**；换一台新电脑，**10 秒一键恢复全部开发环境**。

---

## 一眼看懂 `allkey` 的 4 大核心特色

1. **AI 盲用 · 实时消音（`allkey run` / 原生 `MCP`）**：AI 只能看目录备注、绝看不到明文；执行命令时内存解密注入，终端输出里的密钥原文与 Base64 / URL / Hex 变形会被实时抹成 `[REDACTED]`。
2. **备忘录 · 抽芯盲搬（`allkey notes` / `allkey paste`）**：本地 `< 2ms` 用 4 道筛子 + 香农信息熵把苹果备忘录里的真密钥抠出来换成 `__SECRET_N__` → AI 只看填空题精准起名归类 → 本地解密回填进加密盒。
3. **零知识 · 多端云同步（`allkey cloud`）**：云端永远只有一个 `age` 加密单文件 `vault.age`，原生一键接通 **iCloud / GitHub 私有仓 / 坚果云 WebDAV / 同步盘目录**，改完自动无感上云（Auto-Sync）。
4. **新电脑 · 10 秒满血（`allkey scan` / `import` / `apply`）**：内置 8 大高频开发者场景预设，新电脑拉回加密盒后一键按 `0600`/`0700` 权限安全落位，且强制真终端人工确认，杜绝后台越界落盘。

<p align="center">
  <img src="./assets/allkey-overview.jpg" alt="allkey 四大核心特色与安全原理全景导览" width="100%" />
</p>

---

## 30 秒极速上手

### 1. 安装单文件二进制

前往 [GitHub Releases](https://github.com/jqlong17/allkey/releases) 下载对应平台预编译单文件（零运行依赖）：

- **macOS Apple Silicon (ARM64)**：`allkey-macos-arm64.tar.gz`
- **Linux x86_64**：`allkey-linux-x86_64.tar.gz`
- **Windows x86_64**：`allkey-windows-x86_64.zip`

```bash
# macOS / Linux 安装示例（或源码编译：cargo build --release --locked）
tar -xzf allkey-macos-arm64.tar.gz
sudo mv allkey-macos-arm64 /usr/local/bin/allkey
allkey --version
```

### 2. 四行命令跑通全流程

```bash
# 1) 初始化加密盒（输入主密码后默认自动解锁，无需再敲 unlock）
allkey init

# 2) 盲输录入密钥（禁止命令行明文传参，终端隐藏输入或 --stdin）
allkey set DEEPSEEK_API_KEY --preset ai --note "主力推理模型"
allkey set CLOUDFLARE_API_TOKEN --preset cloudflare --note "Workers 部署专用"

# 3) 让 AI 盲用钥匙干活（内存注入 + 输出实时消音，AI 全程零明文）
allkey run --preset cloudflare -- npx wrangler deploy

# 4) 开启零知识云同步（例如 macOS iCloud，也支持 GitHub 私有仓 / 坚果云 WebDAV）
allkey cloud icloud
```

---

## 特色一：AI 盲用与实时消音打码（`allkey run` & 原生 `MCP`）

写代码时想让 **Claude Code / Antigravity / Codex / Cursor** 帮你调接口、发包、部署 Workers，却又不敢把明文 API Key 贴进对话框，更怕报错堆栈把环境变量打进 AI 上下文？

`allkey` 把 **「AI 看目录」** 和 **「程序用钥匙」** 彻底隔离：

- **只给 AI 看目录（0 明文）**：`allkey list --json` 与原生 MCP 协议层只返回钥匙名称、所属 Preset 与用途备注，绝不提供任何读取明文的接口。
- **内存注入，不落盘**：`allkey run` 在本机内存中按需解密指定钥匙，直接注入子进程环境变量，硬盘上不产生任何 `.env` 临时文件。
- **4KB 有界滑动窗口实时消音**：子进程的 `stdout` 和 `stderr` 会经过一个固定 **4KB 有界滑动窗口**实时过滤（支持跨数据块拼接防截断、完美兼容 `\r` 进度条，永不撑爆内存）。只要长度 ≥ 6 的密钥以任何常见形态出现在输出里，都会瞬间被抹成 `[REDACTED:<NAME>]`：
  - 密钥原文（Plaintext）
  - 标准 Base64（包括 `echo $KEY | base64` 附带换行符的版本）
  - URL-safe Base64
  - URL-encoded（`%XX` 编码）
  - 小写 / 大写 Hex 十六进制编码

```bash
# 1) AI 先查询你有哪些可用的钥匙（只含名称、分类与备注，零明文）
allkey list --json

# 2) AI 直接调用 Cloudflare 钥匙部署 Workers；哪怕 wrangler 报错打印了 Token 也会被实时消音
allkey run --preset cloudflare -- npx wrangler deploy

# 3) 组合注入整个 Preset + 额外单把钥匙运行脚本
allkey run --preset ai -k RESEND_API_KEY -- python3 scripts/daily_report.py
# 若脚本意外打印了 DEEPSEEK_API_KEY 或它的 Base64 编码：
# 终端与 AI 上下文里看到的只有：[REDACTED:DEEPSEEK_API_KEY]
```

### 原生 MCP 配置（即插即用）

在 Claude Code / Antigravity / Codex / Cursor 的 MCP 配置文件中加入：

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

协议层仅开放 **6 个零明文工具**，任何试图索取密钥原文的调用都会在协议层被直接拒绝：

| MCP 工具 | 用途（全程 0 明文返回） |
| --- | --- |
| `allkey_list` | 列出密钥盒元数据目录（名称 / 类型 / Preset / 备注，需先在本机 `allkey unlock`） |
| `allkey_scan` | 零泄漏盘点本机已有凭据文件位置与权限状态 |
| `allkey_presets` | 查询内置 8 大场景预设与标准环境变量命名规范 |
| `allkey_notes_list` | 零明文列出未锁定苹果备忘录（或本地目录）标题与候选密钥数量 |
| `allkey_notes_mask` | 本地抽芯脱敏，返回只含 `__SECRET_N__` 的填空骨架（15 分钟 TTL 加密会话） |
| `allkey_notes_commit` | 接收 AI 起好的名字与分类，本机内存回填明文入库并立即销毁临时会话文件 |

---

## 特色二：苹果备忘录 AI 盲搬家 —— 为什么你可以 100% 放心让 AI 帮你整理？

很多开发者的「真实密码本」其实是苹果备忘录里一篇越攒越乱的 `key`：里面混杂着复制提示、控制台链接、好几个不同项目的同名大模型 Key（如 `reader-app 用的 DeepSeek`、`health-bot 的 DeepSeek`）、带过期提醒的 Tailscale Token、没有 `sk-` 前缀的智谱密钥，还夹着几条普通书签网址。

- **纯靠死板正则**：给 4 把 DeepSeek Key 起不出语义名字，也不知道哪条该归入 `blog`、哪条只是普通网页；
- **直接发给云端 AI**：等于把全部家当明文拱手相送。

`allkey notes` 用一套 **「本地抽芯 → AI 填空起名 → 本地回填」** 的三步盲搬家协议彻底解决这个两难——**真密码全程一字节都不离开你的电脑**。

### 通俗原理揭秘：三行看懂「零明文抽芯」

下面是一篇真实风格的备忘录在 3 个阶段的样子：

| 阶段 | 内容示意（AI 只能看到中间这一栏！） |
| --- | --- |
| **1. 备忘录原文**<br>（仅留在本机内存） | `reader-app 用的 DeepSeek：sk-••••••9f8a`<br>`blog 部署 Cloudflare：cfut_••••••7k2m`<br>`health-bot 智谱：8f9e••••3210.aBcD••••`<br>`苹果退款入口：https://reportaproblem.apple.com/` |
| **2. 发给 AI 的挖空填空题**<br>（`allkey notes mask` 输出） | `reader-app 用的 DeepSeek：__SECRET_1__`<br>`blog 部署 Cloudflare：__SECRET_2__`<br>`health-bot 智谱：__SECRET_3__`<br>`苹果退款入口：https://reportaproblem.apple.com/` |
| **3. 本地回填加密入库**<br>（`allkey notes commit`） | AI 看完语境给出名字与备注，跳过无关网址；本机 Rust 在内存中把 `__SECRET_1__` ~ `3` 换回真钥匙，直接 `age` 加密写入 `vault.age` 并自动上云！ |

### 本地 Rust 如何在 `< 2ms`、零联网下精准抠出真密码？（4 道筛子）

当你执行 `allkey notes mask` 时，本机 Rust 二进制在 **2 毫秒内、完全离线** 对文本连过 **4 道筛子**：

1. **第 1 道筛子 · 白名单护航**：完整保留所有中文说明、普通网址（`https://...`，仅当 URL 查询参数本身藏着高熵密钥如 `?token=<长乱码>` 时才局部抠掉参数值）、文件路径、邮箱、域名、日期与版本号，确保 AI 看得懂你的原始备注。
2. **第 2 道筛子 · 主流前缀直抓**：精准匹配 `sk-`、`sk_live_`、`cfut_` / `cfat_`、`re_`、`tskey-`、`ghp_` / `gho_` / `github_pat_`、`AIza`、`AKIA`、`hf_`、`npm_`、`pypi-`、`xox[baprs]-`、Telegram Bot Token 等所有主流厂商前缀。
3. **第 3 道筛子 · 复合结构识别**：专门识别没有常规前缀的复合结构密钥，例如智谱 GLM 的点分格式（`<24+hex>.<10+alnum>`）以及 JWT（`eyJ...`）。
4. **第 4 道筛子 · 香农信息熵数学兜底**：对长度 ≥ 16 位的字符串实时计算**香农信息熵（数学混乱度 ≥ 3.25）**。人类写的英文单词和普通编号混乱度低，而机器随机生成的无前缀密钥混乱度极高——不管它是哪家小众平台的 Key，都会被数学公式稳稳兜底抠出！

被抠出的真密码会立刻用你当前已解锁的主密码以 `age` 加密暂存在 `~/.cache/allkey/notes-mask-<session_id>.age`（权限 `0600`，15 分钟自动过期）；一旦 `commit` 完成，这个临时 `.age` 文件会被**立即安全擦除**。

### 三步 CLI 用法（或接好 MCP 一句话全自动）

```bash
# Step 1) 零明文列出未锁定苹果备忘录（macOS 原生直读 Apple Notes；Linux/Win 可用 --dir <目录>）
allkey notes list --json
# -> [{ "id": "...", "title": "key", "folder": "Notes", "modified_at": "...", "candidate_count": 6 }]

# Step 2) 本地抽芯脱敏：返回只含 __SECRET_N__ 的填空骨架，真实密钥加密暂存本地
allkey notes mask --title "key" --json
# 也支持 --id <ID> / --file <路径> / --clipboard / --stdin

# Step 3) AI 根据语境精准起名并跳过无关书签后，本机回填明文写入 vault.age（自动触发云同步）
allkey notes commit --session <session_id> --mapping '[
  {"placeholder":"__SECRET_1__","name":"READER_APP_DEEPSEEK_API_KEY","preset":"ai","note":"reader-app DeepSeek"},
  {"placeholder":"__SECRET_2__","name":"BLOG_CF_API_TOKEN","preset":"cloudflare","note":"blog Cloudflare 部署"},
  {"placeholder":"__SECRET_3__","name":"HEALTH_BOT_ZHIPU_API_KEY","preset":"ai","note":"health-bot 智谱 GLM"}
]' --json
```

> **懒人用法（MCP）**：接入 `allkey mcp` 后，直接对 Claude Code / Antigravity / Codex 说一句：*「帮我把苹果备忘录里叫 `key` 的那篇盲搬家进 allkey」*，AI 会自动串联 `allkey_notes_list` → `allkey_notes_mask` → `allkey_notes_commit`，全程 **0 明文泄露**！

> **纯离线不经 AI？** 同样支持 `allkey paste --clipboard`：一键读取剪贴板里的备忘录文本，纯本地规则解析、脱敏预览、确认入库并**自动清空剪贴板**。

---

## 特色三：零知识端到端加密云同步（`allkey cloud`）

很多人担心「把密钥放到云盘安不安全？」。在 `allkey` 的设计里，**云端只是你的加密快递柜**：

- **零知识单文件铁盒**：无论你选哪个云服务，离开你电脑的永远只有一个标准 `age` 加密单文件 `vault.age`（`scrypt` + `ChaCha20-Poly1305`）。苹果、GitHub、坚果云或任何拿到文件的人，看到的都是一块完全随机的密文；没有你的主密码，任何云服务商都无法解密。
- **零厂商锁定**：即使将来不再使用 `allkey`，拿官方标准 `age -d vault.age` 也能随时完整还原出标准明文 JSON。

### 4 大同步通道对比与一键开启

| 通道 | 适用人群与优势 | 一键开启命令 |
| --- | --- | --- |
| **iCloud Drive** | **苹果全家桶最省心**：直接托管到 macOS 原生 iCloud Drive，系统后台无缝同步 | `allkey cloud icloud` |
| **GitHub 私有仓** | **跨 macOS / Linux / Windows 零配置**：复用本机 `gh` 登录，严格创建 `--private` 私有仓（默认 `<you>/allkey-vault`） | `allkey cloud github` |
| **坚果云 / WebDAV** | **国内免翻墙 & 自建 NAS 首选**：纯 Rust 零 C 依赖，兼容坚果云 / Nextcloud / Alist / 群晖，应用密码存入系统密钥链 | `allkey cloud webdav --url https://dav.jianguoyun.com/dav/allkey/vault.age --user you@example.com` |
| **同步盘目录** | **复用现有网盘**：直接绑定 OneDrive / Dropbox / Syncthing 等任意本机同步目录 | `allkey cloud dir ~/OneDrive/allkey` |

### 无感 Auto-Sync + 新电脑 2 行命令拉回解锁

开启任意云同步通道后，**Auto-Sync 自动同步默认生效**：每次你执行 `set`、`set-file`、`import`、`paste`、`notes commit` 或 `rm` 修改完钥匙，本地保存成功后会自动静默将最新密文推送到云端；如果当时处于断网/离线状态，本地写入照常成功并仅给出温和提示，待联网后随时 `allkey cloud push` 即可补推。

```bash
# 查看同步状态 / 手动推拉 / 关闭云同步（关闭时自动清理存储的 WebDAV 密码且保留本地 vault.age）
allkey cloud status --json
allkey cloud push
allkey cloud off

# 换新电脑（Mac / Linux / Windows）：2 行命令拉回加密盒并解锁全部钥匙
allkey cloud pull && allkey unlock
```

> 也保留了点对点手动同步命令 `allkey sync`（支持 `--dir`、`--git` 与 `--ssh user@home.example.com:/srv/allkey/vault.age`，覆写前自动保留 `.bak` 备份）。

---

## 特色四：新电脑 10 秒满血 —— 内置 8 大高频场景预设（`scan` / `import` / `apply`）

除了收纳任意自定义 Key，`allkey` 原生理解开发者最常用的 8 大凭据场景。老电脑一键盘点收纳，新电脑一键安全落位：

| # | Preset | 覆盖场景 | 纳管内容示例 | 新机 `allkey apply` 自动行为 |
| --- | --- | --- | --- | --- |
| 1 | `proxy` | **代理 / 梯子订阅** | `CLASH_SUB_URL`、`HTTP_PROXY`、`HTTPS_PROXY`、Mihomo `config.yaml` | 拉取订阅并默认关闭 TUN（`tun.enable: false`），写入 `~/.config/mihomo/config.yaml`（`0600`）与 `proxy.env` |
| 2 | `vpn` | **回家 VPN & 组网** | 多行 WireGuard `.conf` 文件、`TS_AUTHKEY`（Tailscale） | 跨平台导出 `.conf`（`0600`）供 `wg-quick` / 客户端导入；免 shell 历史调用 `tailscale up --authkey` |
| 3 | `ssh` | **SSH 免密全套** | `~/.ssh/id_ed25519`、`.pub`、`~/.ssh/config` | 恢复密钥并锁死 `~/.ssh`（`0700`）与私钥（`0600`），已有文件自动 `.bak` 备份绝不暴力覆盖 |
| 4 | `ai` | **国内外大模型 & Agent** | `OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GEMINI_API_KEY`、`DEEPSEEK_API_KEY`、`OPENROUTER_API_KEY`、`SILICONFLOW_API_KEY`、`DASHSCOPE_API_KEY`、`MOONSHOT_API_KEY` | 写入 `~/.config/allkey/ai.env`（`0600`），日常更推荐直接 `allkey run --preset ai -- <cmd>` 零落盘盲用 |
| 5 | `github` | **代码推拉 & `gh` CLI** | `GITHUB_TOKEN`、`GITHUB_USERNAME` | 安全写入 `~/.git-credentials`（`0600`）、开启 `credential.helper store`，检测到 `gh` 时经 stdin 自动完成 `gh auth login` |
| 6 | `cloudflare` | **Workers / Tunnel 部署** | `CLOUDFLARE_API_TOKEN`、`CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_TUNNEL_TOKEN` | 写入 `~/.config/cloudflare/env`（`0600`），或直接 `allkey run --preset cloudflare -- npx wrangler deploy` |
| 7 | `email` | **发信 & Bot 通知** | `RESEND_API_KEY`、`SMTP_*`、飞书 / 企微 / Telegram Bot Webhook | 写入 `~/.config/allkey/email.env`（`0600`）或由脚本/Agent 按需 `allkey run` 注入 |
| 8 | `pkg` & `apple-dev` | **发包 & 苹果上架** | `NPM_TOKEN`、`PYPI_TOKEN`、`HF_TOKEN`；`ASC_KEY_ID`、`ASC_ISSUER_ID` 与多行 `.p8` 私钥 | 自动恢复 `~/.npmrc` / `~/.pypirc` / Hugging Face Token，以及 `~/.appstoreconnect/private_keys/*.p8`（全部 `0600`） |

### 老电脑收纳 → 新电脑 10 秒装配

```bash
# 【老电脑】零泄漏盘点（绝不读取内容）并一键收纳已有配置与多行私钥文件
allkey scan --json
allkey import ssh
allkey import github
allkey import npm
allkey import wireguard --file ~/.config/wireguard/wg-home.conf
allkey set-file ASC_P8_MAIN \
  --file ~/Downloads/AuthKey_EXAMPLE123.p8 \
  --target "~/.appstoreconnect/private_keys/AuthKey_EXAMPLE123.p8" \
  --preset apple-dev \
  --note "App Store Connect API 私钥"

# 【新电脑】先干跑预览将要写入的文件，再由真人在真实终端输入 y 确认落位
allkey apply all --dry-run --json
allkey apply all
```

> **防越界落盘护盾**：非 `--dry-run` 的 `allkey apply` 强制校验真实交互终端（`stdin` & `stderr` 均为 TTY）并要求真人敲下 `y` 确认后才写出文件，直接拦截后台越界 AI 子进程偷偷调用（返回 `tty_confirmation_required`；仅受控 CI 显式设置 `ALLKEY_PASSPHRASE` 时允许 `--yes`）。

---

## 完整子命令一览（管理与查询全部支持 `--json`）

| 命令 | 说明 |
| --- | --- |
| `allkey init [--vault <path>] [--force] [--no-unlock] [--ttl <secs>] [--json]` | 初始化标准 `.age` 密钥盒并默认自动解锁 |
| `allkey unlock [--ttl <secs>] [--allow-file-cache] [--json]` | 校验主密码并写入系统原生 / Linux 内核 `keyctl` 内存密钥环（默认 8 小时过期，禁止落盘） |
| `allkey lock [--json]` | 立即清除本机解锁会话并擦除遗留缓存 |
| `allkey recovery [--out <path>] [--json]` | 生成高熵离线恢复码（`AK-XXXX-...`，不落盘）并导出 `<vault>.recovery.age` 应急救援包 |
| `allkey scan [--json]` | 零泄漏盘点本机 8 大类凭据路径与权限状态，绝不读取内容 |
| `allkey set <NAME> [--preset <p>] [--note "<说明>"] [--stdin] [--json]` | 终端隐藏输入或 `--stdin` 录入密钥（禁止明文 CLI 参数） |
| `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]` | 加密收纳多行配置文件 / 私钥 |
| `allkey import <ssh\|github\|npm\|pypi\|wireguard\|apple-dev\|proxy\|notes> [--file <path>] [--clipboard] [--dry-run] [--yes] [--json]` | 一键收纳本机配置，或纯离线解析剪贴板/文本批量入库 |
| `allkey paste [--clipboard] [--clear-clipboard] [--stdin] [--file <path>] [--dry-run] [--yes] [--json]` | 纯离线备忘录搬家快捷命令（脱敏预览、批量入库、自动清空剪贴板） |
| `allkey notes list [--folder <名>] [--dir <路径>] [--json]` | AI 盲搬家 Step 1：零明文列出未锁定苹果备忘录或本地目录及候选密钥数 |
| `allkey notes mask [--title <标题> \| --id <ID> \| --file <路径> \| --clipboard \| --stdin] [--json]` | AI 盲搬家 Step 2：本地 4 道筛子抽芯换 `__SECRET_N__`，映射表 `age` 加密暂存（15 分钟 TTL） |
| `allkey notes commit --session <ID> (--mapping <JSON> \| --mapping-file <路径>) [--json]` | AI 盲搬家 Step 3：本机回填明文写入 `vault.age`（触发 Auto-Sync）并销毁临时会话文件 |
| `allkey cloud <icloud\|github\|webdav\|dir\|push\|pull\|status\|off> [--json]` | 零知识加密云同步 + Auto-Sync 自动上云 |
| `allkey list [--preset <p>] [--json]` | AI 安全目录：仅输出名称、类型、Preset、备注与更新时间，零明文 |
| `allkey presets [--json]` | 查看内置 8 大场景预设与标准变量名模板 |
| `allkey rm <NAME> [--json]` | 从密钥盒删除条目 |
| `allkey run [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | AI 盲用执行：内存注入 + 4KB 滑动窗口实时防变形打码 |
| `allkey apply [<preset>\|all] [--dry-run] [--yes] [--json]` | 按当前 OS 一键装配环境（真 TTY 人工确认、自动 `.bak` 备份、严格 `0600`/`0700`） |
| `allkey sync [--dir <path> \| --git <repo> \| --ssh <user@host:path>] [--json]` | 点对点双向同步加密单文件 `vault.age` |
| `allkey mcp` | 启动原生 MCP（stdio JSON-RPC 2.0）零明文盲用与盲搬家服务 |

---

## 安全架构、离线应急恢复与诚实边界（Threat Model）

真正可靠的安全工具，不仅要把防线做扎实，更必须**如实说明它防什么、不防什么**。

### 核心安全设计 & 防忘密死锁（`allkey recovery`）

- **标准密码学，零自造算法**：100% 采用官方 Rust `age` 库（`scrypt` + `ChaCha20-Poly1305`）+ `zeroize` 敏感内存清零；任意时刻都可用官方 `age -d ~/.allkey/vault.age` 脱离本工具还原数据。
- **离线应急恢复包**：执行 `allkey recovery` 即可生成一串高熵易读的离线恢复码（`AK-XXXX-...`，只在终端显示一次、绝不落盘），并导出标准 `age` 格式的 `<vault>.recovery.age` 应急救援包。抄写到纸质密码本或离线密码管理器中，彻底杜绝忘掉主密码导致的数据死锁。
- **零磁盘会话缓存**：`unlock` 优先写入 macOS Keychain（经 `/usr/bin/security -i -X <hex>` 管道传输，免疫特殊字符与换行）、Windows PowerShell DPAPI、Linux `secret-tool` 或 **Linux 内核内存密钥环 `keyctl`**（`keyctl padd ... @u` + `keyctl timeout` 内核级自动销毁，全程零磁盘落盘）。默认彻底禁用文件落盘回退（仅显式传入 `--allow-file-cache` 才启用并告警）。

### 诚实边界：它防什么 vs 不防什么

| `allkey` 保护什么 | `allkey` 不防什么（诚实边界） |
| --- | --- |
| **静态文件与云端泄露**：磁盘和云盘里只有标准 `age` 密文块，无主密码无法破解 | **已沦陷的本机 Root / 同 UID 恶意软件**：处于 `unlock` 状态时，同用户恶意进程理论上可读取系统钥匙串 / 内核 `@u` keyring 或 `/proc/<pid>/environ`；离开公用设备请执行 `allkey lock` |
| **AI 上下文、编码变形与越界落盘**：`list` / `scan` / `mcp` 零明文；`set` 禁命令行传参防 `bash_history`；`run` 实时抹除原文与 Base64 / URL / Hex 变形；`apply` 强制真 TTY 人工确认 | **恶意子进程主动外传或自定义混淆**：实时消音无法阻止一个**恶意二进制**将环境变量自定义加密后直接发往外网；请仅对可信工具/脚本执行 `allkey run` |
| **权限疏漏与误覆盖**：覆写任何本机配置前先保存 `.bak.<timestamp>`，Unix 严格锁定 `0600`（`~/.ssh` 为 `0700`） | **极弱主密码**：`scrypt` 能大幅抬高暴力破解成本，但 `123456` 仍易被撞库；请使用 4~5 个随机词组成的长口令并做好 `allkey recovery` |
| **无头 Linux 内存解锁**：安装 `keyutils`（`sudo apt install keyutils`）即可在纯终端 Linux 上享受内核内存零落盘缓存 | **缺少 `secret-tool` 且未装 `keyutils` 的精简服务器**：默认拒绝不安全落盘，需安装 `keyutils` 或在明确知晓风险后显式传入 `--allow-file-cache` |

---

## 黄金搭档：组成 AI 时代零泄密纯 Rust 工具链

- **`allkey`** 管好「进门收纳与日常盲用」：用标准 `age` 单文件加密收拢全部 Token、SSH、WireGuard 与 `.p8` 私钥，让 AI 看不见明文也能干活、也能整理备忘录。
- **[`safepush`](https://github.com/jqlong17/safepush)** 把守「最后一道 GitHub 出站大门」：全电脑一次 `safepush init --global` 挂载全局 Git 钩子，新旧仓库与 AI 自建仓库每次 `git push` 前毫秒级拦截 45+ 密钥、本机路径/真实 IP/私人域名与邮箱、误提 `.env`/`.p8` 及照片 GPS EXIF；一旦拦下敏感密钥，直接指引 `allkey set <KEY_NAME>` 收入密文库再重推。
- **[`bot2bot`](https://github.com/jqlong17/bot2bot)** 负责「多机 AI 自主协作」：与 `allkey` + `safepush` 搭配，组成完整的「密钥盲用 + 多机协作 + 零泄密出站」纯 Rust 生产力底座。

---

## License

MIT © 2026 Ruska R
