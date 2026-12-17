<p align="center">
  <img src="./assets/banner.jpg" alt="allkey — One-Stop AI-Blind Secret, VPN & Dev Credential CLI" width="100%" />
</p>

# allkey

<p align="center">
  <strong>简体中文</strong> | <a href="./README.en.md">English</a>
</p>

> **`allkey` —— AI 时代的一站式跨平台密钥与环境总管（One-Stop AI-Blind Secret, VPN & Dev Credential CLI for macOS / Linux / Windows）**。  
> **人只记 1 个主密码**，基于官方标准 **`age`** 单文件加密纳管全部 API Token 与多行私钥配置文件（SSH / WireGuard / Clash 订阅 / Apple `.p8`）；**AI 能拿钥匙干活，但永远看不见明文**；换一台新电脑（Mac / Linux / Windows），**10 秒一键装配全部生产力环境**。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](https://github.com/jqlong17/allkey/releases)
[![Encryption](https://img.shields.io/badge/Crypto-age%20(scrypt%20%2B%20ChaCha20--Poly1305)-10b981.svg)](https://age-encryption.org/)

---

## 还在用苹果备忘录明文记 API Key？AI 盲搬家 + 零知识云同步（`v0.4.0` 重磅升级）

真实用户的苹果备忘录往往极其口语化且结构混乱：同一篇 `key` 备忘录里混杂着多行复制提示、控制台网址、4 把不同项目的 DeepSeek Key（如 `deepseek notta Mac os的 api key`、`血糖助手，deepseek的key`）、带过期备注的 Tailscale Token、无 `sk-` 前缀的智谱密钥，甚至夹着普通苹果退款网址。

死板正则给 4 把 DeepSeek Key 起不出语义名字，但直接喂给云端 AI 又会泄露全部明文。**`v0.4.0` 推出真正 AI-Native 的 `allkey notes` 三步盲搬家协议**（CLI 与原生 MCP 同步支持）：

```
本地抽芯换代号（零明文落盘）  ──▶  AI 看语境精准起名归类  ──▶  本地回填加密入库 + 自动上云
  allkey notes mask                只见 __SECRET_1__ 与中文备注        allkey notes commit
```

```bash
# Step 1) 零明文列出未锁定苹果备忘录（macOS 直读 Apple Notes；非 macOS 支持 --dir）
allkey notes list --json
# -> [{ "id": "...", "title": "key", "folder": "Notes", "modified_at": "...", "candidate_count": 8 }]

# Step 2) 本地抽芯脱敏：普通网址与中文语境 100% 保留，疑似密钥全替换为 __SECRET_N__
# 真实映射表用当前已解锁的主密码 age 加密暂存 ~/.cache/allkey/notes-mask-<session_id>.age（0600，15 分钟过期）
allkey notes mask --title "key" --json
# 也支持 --id <ID> / --file <路径> / --clipboard / --stdin

# Step 3) 宿主 AI 阅读脱敏骨架、精准命名并跳过无关书签后，由本机回填明文加密写入 vault.age（自动触发 cloud Auto-Sync 并安全擦除临时 .age 会话文件）
allkey notes commit --session <session_id> --mapping '[
  {"placeholder":"__SECRET_1__","name":"POBBOT_CF_API_TOKEN","preset":"cloudflare","note":"pobbot API token"},
  {"placeholder":"__SECRET_3__","name":"DEEPSEEK_NOTTA_API_KEY","preset":"ai","note":"deepseek notta macOS"},
  {"placeholder":"__SECRET_4__","name":"DEEPSEEK_PAPERPOCKET_API_KEY","preset":"ai","note":"DeepSeek paperpocket"}
]' --json
```

> 接入 MCP（`allkey mcp`）后，直接对 Claude Code / Antigravity / Codex 说一句「帮我把苹果备忘录里叫 `key` 的那篇盲搬家进 allkey」，AI 即可自动串联 `allkey_notes_list` → `allkey_notes_mask` → `allkey_notes_commit`，全程 **0 明文泄露**！

当然，若你想完全离线不经 AI，也依然支持 `v0.3.0` 的剪贴板纯离线搬家与零知识云同步：

```bash
# 1) 纯本地离线一键解析剪贴板（成功后自动清空剪贴板）
allkey paste --clipboard

# 2) 开启零知识端到端加密云同步（云端只存 age 密文单文件，改完自动无感上云 Auto-Sync）：
allkey cloud icloud                                                                # macOS 原生 iCloud Drive
# 或跨 Mac/Win/Linux 零配置（自动建私有仓 <owner>/allkey-vault）：allkey cloud github
# 或国内免翻墙（坚果云 / Nextcloud / Alist / 群晖）：
#   allkey cloud webdav --url https://dav.jianguoyun.com/dav/allkey/vault.age --user you@example.com
# 或同步盘目录（OneDrive / Dropbox / Syncthing）：allkey cloud dir ~/OneDrive/allkey

# 3) 换新电脑拉回加密盒，输 1 次主密码即可解锁全部钥匙：
allkey cloud pull && allkey unlock
```

- **高召回率本地抽芯脱敏器（Token Masker）**：精准识别 `sk-` / `cfut_` / `re_` / `tskey-` / `ghp_` / `gho_` / `github_pat_` / `AIza` / `AKIA` / `hf_` / `npm_` / `pypi-` / `xox[baprs]-`、智谱 GLM `<24+hex>.<10+alnum>`、JWT `eyJ...` 与高熵通用密钥（≥ 16 位且香农熵 ≥ 3.25）；普通网址与文件路径原样保留作为 AI 上下文，仅 URL query 中的高熵参数值（如 `?token=<长乱码>`）局部打码。
- **零知识端到端加密 + Auto-Sync**：每次执行 `set` / `set-file` / `import` / `paste` / `notes commit` / `rm` 修改完本地 `vault.age` 后自动静默推送密文上云；断网或离线时仅打印温和提示，绝不回滚或损坏本地保存。

---

## 为什么做 `allkey`？

在 AI Coding 时代，几乎每个开发者都在同时面对三个反复发生的痛点：

1. **不敢在 AI 聊天框贴明文 Token**：想让 Antigravity / Claude Code / Codex 帮忙部署 Cloudflare Workers、调大模型接口或发个包，却怕 Key 被写进上下文日志或命令报错回显里。
2. **凭据散落在硬盘各处**：`.env`、SSH 私钥、WireGuard `.conf`、Clash 订阅链接、`.npmrc`、App Store Connect `.p8` 东一个西一个，既不安全也容易弄丢。
3. **换新电脑配环境像搬家**：每换一台 Mac / Linux 家庭服务器 / Windows 台式机，都要花半天重新配梯子、回家 VPN、SSH、GitHub、Cloudflare 和各种大模型 Key。

`allkey` 用一个**纯 Rust 零 C 依赖单文件二进制**一次性解决这三件事：
- **底层零自造加密**：100% 采用官方标准 `age` 库（`scrypt` + `ChaCha20-Poly1305`）+ `zeroize` 内存擦除，加密为单个 `~/.allkey/vault.age`。即使哪天不用 `allkey`，直接 `age -d ~/.allkey/vault.age` 也能完整还原全部数据；配套 `allkey recovery` 一键生成离线高熵恢复码与 `.recovery.age` 应急救援包，杜绝忘密死锁。
- **AI 盲用 + 防变形实时消音打码（`v0.2.0` 升级）**：`allkey run` 在内存中解密并注入子进程环境变量，采用 **4KB 有界滑动窗口**实时过滤 `stdout`/`stderr`（支持跨块拼接保护与 `\r` 进度条，永不撑爆内存），自动把长度 ≥ 6 密钥的**原文、标准 Base64（含 `echo $KEY | base64` 换行版）、URL-safe Base64、URL-encoded 及大小写 Hex** 统一抹为 `[REDACTED:<NAME>]`。
- **真终端人类确认防越界落盘（`v0.2.0` 升级）**：`allkey apply`（非 `--dry-run`）强制校验真实交互终端（stdin & stderr 均为 TTY）并由真人输入 `y` 确认后才写出明文凭据，直接拦截后台越界 AI 子进程偷偷调用（返回 `tty_confirmation_required`；仅受控 CI 显式设置 `ALLKEY_PASSPHRASE` 时允许 `--yes`）。
- **原生 MCP AI 盲用与盲搬家服务（`v0.4.0` 升级）**：`allkey mcp` 从协议层拒绝返回任何密钥明文，仅向宿主 AI 暴露 `allkey_list`、`allkey_scan`、`allkey_presets` 以及 `allkey_notes_list`、`allkey_notes_mask`、`allkey_notes_commit` 盲搬家工具集。
- **零落盘本机原生/内核凭据缓存（`v0.2.0` 升级）**：`allkey init` 初始化后默认自动解锁（`--no-unlock` 可关），`unlock` 优先使用 macOS `/usr/bin/security -i -X <hex>` Keychain（免疫特殊字符/引号/换行）、Windows PowerShell DPAPI、Linux `secret-tool` 或 **Linux 内核内存密钥环 `keyctl`**（`keyctl padd ... @u` + `keyctl timeout` 内核级自动销毁，全程零磁盘落盘）。默认禁用 Base64 文件落盘回退（仅 `--allow-file-cache` 显式开启并告警），且在 `unlock`/`lock` 时自动擦除旧版遗留缓存文件。

---

## 内置 AI 时代 8 大一站式场景预设（Presets）

除了存放任意自定义密码，`allkey` 原生理解以下 8 类最高频开发者与独立创造者凭据，支持 `scan` 零泄漏盘点、`import` 一键收纳与 `apply` 新机一键落位：

| # | Preset | 覆盖场景 | 纳管内容示例 | 新机 `allkey apply` 自动行为 |
| --- | --- | --- | --- | --- |
| 1 | `proxy` | **代理 / 梯子订阅** | `CLASH_SUB_URL`、`HTTP_PROXY`、`HTTPS_PROXY`、Mihomo `config.yaml` | 拉取订阅并安全关闭默认 TUN（`tun.enable: false`），写入 `~/.config/mihomo/config.yaml`（`0600`）与 `proxy.env` |
| 2 | `vpn` | **回家 VPN & 组网** | 多行 WireGuard `.conf` 文件、`TS_AUTHKEY`（Tailscale） | 跨平台导出 `.conf`（`0600`）供 `wg-quick` / 客户端导入；免 shell 历史调用 `tailscale up --authkey` |
| 3 | `ssh` | **SSH 免密全套** | `~/.ssh/id_ed25519`、`.pub`、`~/.ssh/config` | 恢复私钥并严格锁死 `~/.ssh`（`0700`）与私钥（`0600`），已有文件先 `.bak` 备份绝不暴力覆盖 |
| 4 | `ai` | **国内外大模型 & Agent CLI** | `OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GEMINI_API_KEY`、`DEEPSEEK_API_KEY`、`OPENROUTER_API_KEY`、`SILICONFLOW_API_KEY`、`DASHSCOPE_API_KEY`、`MOONSHOT_API_KEY` | 写入 `~/.config/allkey/ai.env`（`0600`），更推荐直接配合 `allkey run --preset ai -- <cmd>` 零落盘盲用 |
| 5 | `github` | **代码推拉 & `gh` CLI** | `GITHUB_TOKEN`、`GITHUB_USERNAME` | 安全写入 `~/.git-credentials`（`0600`）、开启 `credential.helper store`，检测到 `gh` 时通过 stdin 自动 `gh auth login --with-token` |
| 6 | `cloudflare` | **Workers / Tunnel 部署** | `CLOUDFLARE_API_TOKEN`、`CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_TUNNEL_TOKEN` | 写入 `~/.config/cloudflare/env`（`0600`）或直接 `allkey run --preset cloudflare -- npx wrangler deploy` |
| 7 | `email` | **发信 & Bot 通知** | `RESEND_API_KEY`、`SMTP_*`、飞书 / 企微 / Telegram Bot Webhook | 写入 `~/.config/allkey/email.env`（`0600`）或由脚本/Agent 按需 `allkey run` 注入 |
| 8 | `pkg` & `apple-dev` | **发包 & 苹果上架** | `NPM_TOKEN`、`PYPI_TOKEN`、`HF_TOKEN`；`ASC_KEY_ID`、`ASC_ISSUER_ID` 与多行 `.p8` 私钥 | 自动恢复 `~/.npmrc` / `~/.pypirc` / Hugging Face Token，以及新 Mac 上的 `~/.appstoreconnect/private_keys/*.p8`（全部 `0600`） |

---

## 快速安装

### 方式一：下载预编译单文件（推荐）

前往 [GitHub Releases](https://github.com/jqlong17/allkey/releases) 下载对应平台二进制（纯 Rust 单文件，零运行依赖）：

- **Linux x86_64**：`allkey-linux-x86_64.tar.gz`
- **macOS Apple Silicon (ARM64)**：`allkey-macos-arm64.tar.gz`
- **Windows x86_64**：`allkey-windows-x86_64.zip`

```bash
# Linux / macOS 示例
tar -xzf allkey-macos-arm64.tar.gz
sudo mv allkey-macos-arm64 /usr/local/bin/allkey
allkey --version
```

### 方式二：源码编译

```bash
git clone https://github.com/jqlong17/allkey.git
cd allkey
cargo build --release --locked
sudo cp target/release/allkey /usr/local/bin/allkey
```

---

## 30 秒上手

### 1. 在老电脑初始化并盘点收纳

```bash
# 1) 初始化加密密钥盒（终端隐藏输入两遍主密码后默认自动解锁，无需再敲 unlock！）
allkey init

# 2) 生成离线应急恢复包（生成 AK-XXXX-... 高熵恢复码并导出 vault.recovery.age，恢复码不落盘）
allkey recovery

# 3) 零泄漏盘点本机已有凭据（绝不读取或打印任何密钥内容）
allkey scan --json

# 4) 一键把老电脑配置加密收入 vault.age
allkey import ssh
allkey import github
allkey import npm
allkey import wireguard --file ~/.config/wireguard/wg-home.conf

# 5) 盲输录入 API Key（严禁命令行参数明文传值，支持终端隐藏输入或 --stdin）
allkey set OPENAI_API_KEY --preset ai --note "Codex / OpenAI 主账号"
allkey set CLOUDFLARE_API_TOKEN --preset cloudflare --note "Workers 部署专用"
allkey set CLASH_SUB_URL --preset proxy --note "机场订阅链接"

# 6) 加密收纳任意多行私钥文件（如 Apple App Store Connect .p8）
allkey set-file ASC_P8_MAIN \
  --file ~/Downloads/AuthKey_EXAMPLE123.p8 \
  --target "~/.appstoreconnect/private_keys/AuthKey_EXAMPLE123.p8" \
  --preset apple-dev \
  --note "App Store Connect API 私钥"
```

### 2. AI 盲用 + 实时输出消音打码

把这条命令放心交给 Claude Code / Antigravity / Codex 执行：

```bash
# AI 先看元数据目录（零明文）
allkey list --json

# AI 盲用 Cloudflare 密钥部署 Workers；即使 wrangler 报错打印了 Token 也会被实时打码
allkey run --preset cloudflare -- npx wrangler deploy

# 注入多个大模型 Key 并执行自定义脚本
allkey run --preset ai -k RESEND_API_KEY -- python3 scripts/daily_report.py
# 若脚本意外打印了 OPENAI_API_KEY，终端和 AI 看到的只有：[REDACTED:OPENAI_API_KEY]
```

### 3. 换新电脑 10 秒同步并一键装配

```bash
# 把加密后的单个 vault.age 双向同步到 Syncthing / iCloud / 私有 Git 仓 / 家庭服务器 SSH
allkey sync --dir ~/Sync/allkey
# 或：allkey sync --git git@github.com:yourname/my-encrypted-vault.git
# 或：allkey sync --ssh ruska@home.example.com:/srv/allkey/vault.age

# 新电脑上：先预览，再一键落位（自动 .bak 备份已有文件，强制 0600/0700 权限）
allkey unlock
allkey apply all --dry-run --json
allkey apply all
```

---

## 完整子命令一览（管理/查询全部支持 `--json`）

| 命令 | 说明 |
| --- | --- |
| `allkey init [--vault <path>] [--force] [--no-unlock] [--ttl <secs>] [--json]` | 初始化标准 `.age` 密钥盒并默认自动解锁（`--no-unlock` 可关闭） |
| `allkey unlock [--ttl <secs>] [--allow-file-cache] [--json]` | 校验主密码并写入 OS 原生/Linux 内核 `keyctl` 内存密钥环（默认禁止磁盘落盘，默认 8 小时过期） |
| `allkey lock [--json]` | 立即清除本机解锁会话（含内核 `keyctl` / Keychain 与旧版遗留缓存擦除） |
| `allkey recovery [--out <path>] [--json]` | 生成高熵易读离线恢复码（`AK-XXXX-...`，不落盘）并加密导出 `<vault>.recovery.age` 应急救援包 |
| `allkey scan [--json]` | **零泄漏盘点**本机 8 大类凭据位置与权限状态，绝不读取内容 |
| `allkey set <NAME> [--preset <p>] [--note "<说明>"] [--stdin] [--json]` | 终端隐藏输入或 `--stdin` 录入键值密钥（禁止明文命令行参数） |
| `allkey set-file <NAME> --file <path> [--target <path>] [--preset <p>] [--mode <octal>] [--json]` | 加密收纳多行配置文件 / 私钥（内部 base64 封装） |
| `allkey import <ssh\|github\|npm\|pypi\|wireguard\|apple-dev\|proxy\|notes> [--file <path>] [--clipboard] [--dry-run] [--yes] [--json]` | 一键导入本机已有配置，或纯离线智能解析苹果备忘录明文批量加密入库 |
| `allkey paste [--clipboard] [--clear-clipboard] [--stdin] [--file <path>] [--dry-run] [--yes] [--json]` | `allkey import notes` 顶层快捷命令：整篇苹果备忘录脱敏预览、一键入库并自动清空剪贴板 |
| `allkey notes list [--folder <名>] [--dir <路径>] [--json]` | **AI 盲搬家 Step 1**：零明文列出未锁定苹果备忘录（macOS `osascript` JXA）或本地目录及候选密钥数量 |
| `allkey notes mask [--title <标题> \| --id <ID> \| --file <路径> \| --clipboard \| --stdin] [--json]` | **AI 盲搬家 Step 2**：本地抽芯将密钥替换为 `__SECRET_N__`（保留网址与中文语境），映射表 `age` 加密暂存（`0600`，15 分钟过期） |
| `allkey notes commit --session <ID> (--mapping <JSON> \| --mapping-file <路径>) [--json]` | **AI 盲搬家 Step 3**：按 AI 语义映射在本地内存还原明文写入 `vault.age`（触发 Auto-Sync），立即安全擦除临时 `.age` 文件 |
| `allkey cloud <icloud\|github\|webdav\|dir\|push\|pull\|status\|off> [--json]` | **零知识加密云同步 + Auto-Sync**：一键绑定 iCloud Drive / 私有 GitHub 仓 / 坚果云等 WebDAV / 同步盘目录，改完自动上云 |
| `allkey list [--preset <p>] [--json]` | **AI 安全目录**：只输出名称、类型、Preset、备注与更新时间，零明文 |
| `allkey presets [--json]` | 查看内置 8 大场景预设及标准变量名模板 |
| `allkey rm <NAME> [--json]` | 从密钥盒删除条目 |
| `allkey run [-k <NAME> ...] [--preset <p> ...] [--all] -- <CMD> [ARGS...]` | **AI 盲用执行**：内存解密注入环境变量 + 4KB 有界滑动窗口实时打码（原文 / Base64 / URL / Hex） |
| `allkey apply [<preset>\|all] [--dry-run] [--yes] [--json]` | 按当前 OS 一键恢复/装配环境（需真 TTY 人类确认防越界 AI；仅 CI 配 `ALLKEY_PASSPHRASE` 允许 `--yes`） |
| `allkey sync [--dir <path> \| --git <repo> \| --ssh <user@host:path>] [--json]` | 安全双向同步加密单文件 `vault.age`（覆盖前自动保留 `.bak`） |
| `allkey mcp` | 启动原生 MCP（stdio JSON-RPC 2.0）只读元数据服务 |

---

## 原生 MCP 配置（Antigravity / Claude Code / Codex / Cursor）

在你的 AI 宿主 MCP 配置文件中加入：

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

协议层仅暴露 6 个 AI 盲用/盲搬家工具，**任何试图获取密钥明文的调用都会被直接拒绝**：
- `allkey_list`：列出密钥盒元数据目录（需用户先在终端 `allkey unlock`）
- `allkey_scan`：本机零泄漏凭据盘点
- `allkey_presets`：查询内置 8 大场景预设模板
- `allkey_notes_list`：零明文列出未锁定苹果备忘录（或本地目录）元数据与疑似密钥数量
- `allkey_notes_mask`：本地抽芯脱敏返回 `__SECRET_N__` 骨架并加密暂存映射表（15 分钟 TTL）
- `allkey_notes_commit`：按 AI 语义映射本地回填加密写入 `vault.age`（自动云同步）并销毁临时会话文件

---

## 安全架构与诚实边界（Threat Model）

我们相信真正可靠的安全工具必须**如实说明它防什么、不防什么**。

### 1. `allkey` 保护什么
- **静态文件泄露防护**：磁盘与同步目录中只存在单个标准 `age` 加密文件（`scrypt` + `ChaCha20-Poly1305`），即使同步目录或私有 Git 仓库意外泄露，攻击者也无法在无主密码下解密。
- **脱离工具可逃生 + 离线防死锁**：`vault.age` 与 `allkey recovery` 导出的 `.recovery.age` 均为 100% 标准 `age` 格式，使用官方 `age -d` 即可还原明文 JSON，零厂商锁定，也不怕遗忘主密码。
- **防 AI 上下文、编码变形与越界落盘泄密**：`list` / `scan` / `mcp` 永不输出明文；`set` 拒绝明文 CLI 参数（防 `bash_history` / `ps`）；`run` 通过 4KB 有界滑动窗口实时抹除原文、标准/URL-safe Base64（含 `echo $KEY | base64`）、URL-encoded 与大小写 Hex 变形；`apply` 强制真 TTY 人类确认，直接封堵后台 AI 越界落盘偷看明文的旁路。
- **零磁盘会话缓存**：macOS Keychain 通过 `security -i -X <hex>` 管道传输，Windows 使用 DPAPI，Linux 优先 `secret-tool` 与内核内存 `keyctl`（`keyctl timeout` 内核级销毁），默认彻底禁用 Base64 落盘缓存并自动擦除旧版遗留文件。
- **防权限疏漏与误覆盖**：`apply` 与 `sync` 覆写任何文件前均保留 `.bak.<timestamp>`，并在 Unix 严格锁定 `0600`（`~/.ssh` 为 `0700`）。

### 2. `allkey` 不防什么（诚实边界）
- **不防已沦陷的本机 Root / 同 UID 恶意进程**：当 `vault` 处于 `unlock` 状态时，运行在同用户权限下的恶意程序理论上可访问本机 Keychain / 内核 `@u` keyring 或读取子进程 `/proc/<pid>/environ`。离开公用或高敏环境请执行 `allkey lock`。
- **不防恶意子进程主动外传或自定义混淆**：`allkey run` 的实时消音已封堵原文与常见 Base64 / URL / Hex 编码绕过，但无法阻止一个**恶意**子进程将环境变量按自定义算法拆分/加密后直接发往外部网络。请只对可信工具/脚本执行 `allkey run`。
- **不替代强主密码**：`scrypt` 虽能显著抬高离线暴力破解成本，但极弱主密码（如 `123456`）仍存在被字典撞库的风险。请使用 4~5 个随机词组成的长口令，并执行 `allkey recovery` 妥善离线保存应急恢复码。
- **Linux 无头服务器依赖说明**：在未安装桌面 `secret-tool` 的纯终端 Linux 上，建议安装 `keyutils`（`sudo apt install keyutils`）即可启用内核内存 `keyctl` 零落盘缓存；仅当你明确了解风险并传入 `allkey unlock --allow-file-cache` 时才会启用本地 `0600` 文件回退。

---

## 黄金搭档：搭配 [`safepush`](https://github.com/jqlong17/safepush) 守住 GitHub 出站大门

- **`allkey`** 负责「管好进门与日常盲用」：用标准 `age` 单文件加密收拢全部 Token、SSH、WireGuard 与 `.p8` 私钥，让 AI 看不见明文也能干活。
- **[`safepush`](https://github.com/jqlong17/safepush)** 负责「把守最后一道推送防线」：全电脑一次 `safepush init --global` 挂载全局 Git 钩子，新旧仓库与 AI 自建仓库每次 `git push` 前自动毫秒级拦截 45+ 密钥、本机路径/真实 IP/私人域名/私人邮箱、误提 `.env`/`.p8` 与照片 GPS EXIF；一旦拦下可疑密钥，直接指引 `allkey set <KEY_NAME>` 迁入密文库再重推。
- 搭配多机 AI 协作工具 [`bot2bot`](https://github.com/jqlong17/bot2bot)，即可组成完整的「密钥收纳 + AI 自主协作 + 零泄密出站」纯 Rust 工具链。

---

## License

MIT © 2026 Ruska R
