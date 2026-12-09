# keep-my-token (`kmt`)

跨平台、面向全局 AI Agents 的**零上下文泄露凭据管理器**（支持 Linux / macOS / Windows，纯 Go 单二进制）。

## 核心特性

1. **双安全级别隔离**：
   - **普通安全级别（`standard` / `env`）**：通过 `kmt run -i <id> -- <cmd>` 仅向子进程注入环境变量，拦截 `env`/`printenv`，并对 `stdout`/`stderr` 进行跨分块流式脱敏（原始明文 / Base64 / URL 编码）。
   - **高安全级别（`high` / `session`）**：面向 SSH 密码、私钥、跳板机等高敏凭据，拒绝导出环境变量；通过一次性本地 IPC 票据在后台完成登录、擦除内存密钥后，交出 **`tmux` 共享会话**（支持人类 `kmt session attach` 实时旁观/接管）或 **跨平台内置会话（Windows / 无 tmux 环境无缝回退）**。
2. **防篡改对话内审批（HMAC-SHA256 + 离线 iPhone PWA）**：
   - 审批码将 `30s时间窗 | cred_id | grant`（如 `15m`、`1h` 或单次 `1x`）一起做 HMAC-SHA256 签名，AI 无法篡改租约时长、无法掉包目标凭据，且单次消费防重放。
   - 二进制内置单文件离线 iPhone PWA 签名器（纯 JS HMAC-SHA256，零外部依赖），通过 `kmt approval serve-signer` 在 Safari 添加到主屏幕即可离线使用。
3. **元数据与密文彻底分离**：
   - 明文目录 `~/.kmt/catalog.yaml` 供 Agent 通过 `kmt search` / `kmt info` 查找凭据句柄。
   - 密文默认存入系统原生钥匙串（macOS Keychain / Windows Credential Manager / Linux Secret Service），无头 Linux / 容器自动降级为 `AES-256-GCM + Argon2id` 加密文件（`~/.kmt/vault.enc`）。
4. **静态分级权限（Profile RBAC）**：
   - 通过 `KMT_PROFILE` 或 `--profile` 控制不同 Agent 的访问范围（内置 `default`、`standard-only`、`readonly`、`ops`，可通过 `kmt profile init` 自定义）。
5. **双层登录 Quirk Skill 体系**：
   - `~/.kmt/quirks/<id>.yaml`：结构化 SSH 登录剧本（老旧 KEX/Cipher、Keyboard-Interactive、跳板机 `expect/send` 菜单交互、登录后初始化命令）。
   - `~/.kmt/quirks/<id>.md`：面向 Agent 的环境避坑 Skill 笔记，通过 `kmt info` / `kmt session open` 自动呈现，并支持 Agent 用 `kmt quirk note` 沉淀经验（自动脱敏）。

## 文档与规划

- [方案调研报告](docs/01-survey.md)
- [架构设计方案](docs/02-architecture.md)
- [开发计划与路线图 (TODO)](TODO.md)
- [全局 Agent Skill 模板](skills/keep-my-token/SKILL.md)

## 快速开始

```bash
# 编译当前平台二进制
make build

# 交叉编译 macOS / Linux / Windows 五端二进制
make build-all

# 安装全局 Agent Skill
make install-skill
```

### 1. 录入与使用普通凭据（Env 模式）
```bash
./kmt add github-read --service github --tier standard --env-var GITHUB_TOKEN --tags "git,readonly" --desc "GitHub 只读查询"
./kmt search github
./kmt run -i github-read -- curl -s -H "Authorization: Bearer \$GITHUB_TOKEN" https://api.github.com/user
```

### 2. 录入与使用高安全 SSH 凭据（共享会话模式）
```bash
./kmt add prod-bastion --service ssh --tier high --tags "prod,ssh" --host 10.0.1.50:2222 --user ops --desc "生产跳板机"
# 可选：补充 sudo 密码槽位
./kmt add prod-bastion --slot sudo_pass

# 打开预认证共享会话（Linux/macOS 有 tmux 时自动用 tmux，Windows/无 tmux 自动用内置会话）
./kmt session open --id prod-bastion
./kmt session exec --id prod-bastion "uptime && df -h"
# 人类随时可以接入共享窗口旁观或接管（tmux 模式）
./kmt session attach --id prod-bastion
./kmt session close --id prod-bastion
```

### 3. 开启防篡改对话审批与 iPhone 离线签名器
```bash
# 初始化审批主密钥（仅显示一次 64 位 Hex）
./kmt approval init

# 局域网临时托管离线 PWA，在 iPhone Safari 打开并「添加到主屏幕」
./kmt approval serve-signer

# 给敏感凭据开启审批保护
./kmt add prod-db --tier high --require-approval --host 10.0.1.60 --user ops

# AI 收到 APPROVAL_REQUIRED 后向人类索要审批码（如 15m-482913 或 1x-482913）并解锁
./kmt session open --id prod-db --approval 15m-482913
```

### 4. 防离线恶意软件扫库：内存驻留解锁（零磁盘密钥文件）
在文件加密模式（`KMT_VAULT_BACKEND=file` 或无头 Linux）下，`kmt` **默认绝不在磁盘上保存 `.vault.key`**。开机/登录后只需解锁一次，主密码仅驻留在后台进程内存中，到期自动锁库擦除：
```bash
# 输入主密码在内存中解锁 12 小时（磁盘不留任何明文密钥）
./kmt unlock --ttl 12h

# 查看安全状态（确认 Disk Keyfile: NONE）
./kmt vault status

# 离开电脑或无需使用时随时立即锁库并擦除内存
./kmt lock
```
