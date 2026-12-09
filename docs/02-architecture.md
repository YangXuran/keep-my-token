# `keep-my-token` 定制架构设计方案 (v1)

基于你的核心诉求——**去掉繁琐的人工审批，聚焦“零明文入上下文”、按安全等级分流（普通走环境变量 / 高敏走预认证共享会话）、跨平台 CLI（Linux / macOS / Windows），并沉淀登录 Quirk Skill**——整理了以下可直接落地的架构方案。

---

## 1. 核心架构总览：两级隔离 + 统一跨平台 CLI

系统以**单二进制 CLI (`kmt`) + 按需拉起的本地守护进程 (`kmt-daemon`)** 为核心，元数据目录、加密仓库与 Quirk Skill 知识库三者分离：

```mermaid
flowchart LR
    Agent["任意全局 Agent<br/>(CLI / Skill / MCP)"] -->|"1. kmt search / info"| Catalog[("目录与 Quirk 库<br/>(明文 JSON/YAML + Markdown)")]
    Agent -->|"2. 按安全级别调用"| CLI["kmt CLI (Go 单二进制)"]
    
    CLI -->|"普通级别 (Standard)"| Mode1["Env 注入模式<br/>kmt run --id X -- cmd"]
    CLI -->|"高安全级别 (High / SSH)"| Mode2["预认证共享会话模式<br/>kmt session open --id Y"]
    
    Mode1 -->|"读取密文"| Vault[("跨平台加密库<br/>Keychain / CredMgr / AES-GCM")]
    Mode2 -->|"一次性 IPC Ticket"| Vault
    
    Mode1 -->|"子进程隔离 + 输出脱敏"| Out1["干净的 stdout/stderr"]
    Mode2 -->|"自动完成登录 + 抹除凭据"| Mux["共享终端会话<br/>Linux/macOS: tmux<br/>Windows: 内置 PTY 会话"]
    Mux -->|"返回会话句柄 + Quirk 指南"| Agent
```

---

## 2. 双安全级别执行机制设计

### 2.1 普通安全级别（`tier: standard`）：受控环境变量注入
面向 API Token、普通服务密钥等，不强依赖网络代发，但要解决“防止 Agent 直接把密钥打印进上下文”的问题：

* **用法**：`kmt run --id github-read -- gh pr list` 或多凭据注入 `kmt run -i qweather -i joplin -- python script.py`
* **为什么不推荐 `eval $(kmt export)`？**
  如果直接输出 `export TOKEN=xxx` 给当前 Shell，Agent 的工具输出流会直接捕获这段文本，明文立即进入 LLM 上下文。
* **安全兜底机制（轻量但有效）**：
  1. **进程隔离注入**：仅将凭据写入子进程的 `env`，父 Shell 与命令行参数（`ps aux`）均不可见。
  2. **基础防泄密规则**：默认禁止直接包裹 `env`、`printenv`、`set` 等纯打印环境变量的命令（可配置开关）。
  3. **实时输出擦除（Output Scrubbing）**：`kmt run` 接管子进程的 `stdout`/`stderr`，在吐回给 Agent 之前，自动扫描并将本次注入的原始密钥（及其 Base64 形态）替换为 `[REDACTED:github-read]`。哪怕脚本报错把 Header 打出来了，也不会污染上下文。

### 2.2 高安全级别（`tier: high`）：预认证共享会话（`tmux` / 跨平台 PTY）
面向 **SSH 密码/私钥、跳板机（Bastion）、数据库交互客户端、带特殊交互提示的登录**。你的思路非常契合业界最佳实践——**把“认证过程”和“使用过程”彻底拆开**。

#### 安全登录流程（如何保证 `ps aux` 和 `tmux` 历史里都不留密码？）
切忌使用 `tmux new-session "sshpass -p PASS ssh ..."`（密码会暴露在进程列表和 tmux 命令历史中）。推荐采用 **一次性票据驱动（Ticketed Auth Driver）**：

```mermaid
sequenceDiagram
    participant Agent as "AI Agent"
    participant KMT as "kmt CLI / Daemon"
    participant Driver as "kmt _auth-driver (运行在 tmux 内)"
    participant Remote as "目标服务器 / 跳板机"

    Agent->>KMT: 1. kmt session open --id prod-bastion
    KMT->>KMT: 生成 5 秒有效的一次性 IPC Ticket
    KMT->>Driver: 2. 启动 tmux 会话 (socket: kmt) 并运行内部驱动
    Driver->>KMT: 3. 凭 Ticket 通过本地 Socket 换取凭据与 Login Quirk 剧本
    Driver->>Remote: 4. 自动执行 SSH/私钥/密码/跳板机菜单交互登录
    Note over Driver: 5. 登录成功 -> 内存擦除密钥 -> 清空 tmux 历史缓冲区
    KMT-->>Agent: 6. 返回会话句柄 (如 tmux -L kmt attach -t s_prod) + 环境 Quirk 指南
    Agent->>Driver: 7. 通过 tmux send-keys / capture-pane 或 kmt session exec 执行业务命令
```

* **额外红利 —— 人机共享窗口**：因为会话托管在 `tmux`（指定独立 socket 如 `tmux -L kmt`），**人类随时可以执行 `kmt session attach <id>` 实时旁观 Agent 操作，或直接接管排障**，且 Agent 全程碰不到任何私钥或密码。

---

## 3. 跨平台支持方案（Linux / macOS / Windows）

为实现三端一致体验且零运行时依赖，建议采用 **Go 语言单二进制** 实现：

| 模块 | macOS | Linux (桌面 / 无头服务器) | Windows |
| :--- | :--- | :--- | :--- |
| **密文存储后端** | 系统 Keychain (`go-keyring`) | 桌面用 Secret Service；无头服务器自动降级为本地加密文件（`AES-256-GCM` + Argon2id / 机器密钥） | Windows Credential Manager (`wincred`) |
| **共享会话后端** | 优先原生 `tmux`；未安装时自动回退内置 PTY 守护进程 | 优先原生 `tmux`；容器/极简环境回退内置 PTY 守护进程 | **内置 ConPTY 会话守护进程**（原生支持，不强求装 `tmux`）；若在 WSL/MSYS2 下检测到 `tmux` 也可复用 |
| **统一 Agent 操作接口** | Agent 既可以直接用 `tmux -L kmt ...`，也可以统一用跨平台命令 `kmt session exec <id> "<cmd>"`、`kmt session read <id>`，屏蔽三端差异 | 同左 | 同左 |

> [!TIP]
> 提供统一的 `kmt session exec / send / read / close` 封装非常关键：在 macOS/Linux 底层它可以透传给 `tmux`（保留人类 `attach` 的爽感），在 Windows 底层则无缝映射到内置 ConPTY 会话，这样所有 Agent 的 Skill 指令完全跨平台通用！

---

## 4. 登录 Quirk 的 Skill 记录与复用体系

现实中大量内网主机、跳板机、旧设备都有各种奇葩的登录与操作怪癖（Quirks）。设计一个**双层 Quirk 体系**，将“机器执行的登录步骤”与“给 Agent 看的避坑 Skill”解耦但绑定在同一凭据下：

### 4.1 目录结构设计（位于 `~/.kmt/`）
```text
~/.kmt/
├── catalog.yaml           # 凭据元数据（ID、标签、安全等级、环境变量名、关联 Quirk）
├── vault.enc              # 加密文件后端（无头 Linux 或便携模式使用）
└── quirks/                # Quirk Skill 目录（纯文本，可 Git 同步/备份，绝不含密钥！）
    ├── prod-bastion.yaml  # 结构化登录剧本（给 kmt 认证驱动执行）
    └── prod-bastion.md    # 面向 Agent 的 Skill 笔记（连上后的操作怪癖与注意事项）
```

### 4.2 示例：结构化登录 Quirk (`prod-bastion.yaml`)
处理跳板机二次验证、奇怪提示符、菜单选择、编码问题：
```yaml
id: prod-bastion
transport: ssh # 支持 ssh / pty-cmd
host: 10.0.1.50:2222
user: ops
auth_quirks:
  prefer_keyboard_interactive: true  # 某些堡垒机禁用 password 仅支持 keyboard-interactive
  legacy_kex_algorithms: true        # 兼容老旧 SSH 加密套件
login_steps:
  - expect: "Opt>"                   # 堡垒机菜单提示符
    send: "2\n"                      # 选择 2 号目标机
  - expect: "password for ops:"
    send: "{{secret:sudo_pass}}\n"   # 引用 Vault 中的密文占位符
  - expect: "\\$|#"                  # 见到 Shell 提示符即判定登录就绪
post_login_init:
  - "export TERM=xterm-256color"
  - "export LANG=en_US.UTF-8"
```

### 4.3 示例：Agent 侧 Quirk Skill (`prod-bastion.md`)
当 Agent 运行 `kmt info prod-bastion` 或 `kmt session open prod-bastion` 时，自动连带返回这份精简 Skill，帮 Agent 少走弯路：
```markdown
---
credential_id: prod-bastion
updated_at: 2026-12-09
---
# prod-bastion 使用注意事项 (Quirks)
- **环境限制**：此机器无外网、未安装 `jq`，解析 JSON 请用 `python3 -m json.tool`。
- **目录约定**：业务日志位于 `/data/logs/app/`，禁止直接 `cat` 大文件，请用 `tail -n 200`。
- **会话保持**：堡垒机空闲 10 分钟会断开，长耗时任务请放到后台 `nohup`；退出时不要输入 `exit`，直接停止操作或执行 `kmt session close`。
```

* **自进化能力**：提供 `kmt quirk note <id> "发现新坑点..."` 命令，允许 Agent 在排查完一次奇怪的登录/环境问题后，**自动把经验沉淀回 Quirk Skill 文件**（写入前经过密钥脱敏校验，防止把敏感信息写进笔记），下次任何全局 Agent 连接同一目标时都能直接复用。

---

## 5. 权限分层与全局 Agent 接入方式

不需要人工弹窗审批，分级权限可以通过 **“凭据等级 × Agent Profile 策略”** 静态规则实现：

1. **凭据查找（Discovery）**：
   - `kmt search <keyword>`：支持按服务名、标签、描述模糊搜索，返回 `id`、`tier`、`mode`（`env` 或 `session`）以及是否有 `quirk`。
2. **静态分级隔离（RBAC without HITL）**：
   - 支持配置不同的 Agent 身份（如 `KMT_PROFILE=readonly`、`KMT_PROFILE=dev`、`KMT_PROFILE=ops`），未配置时走默认策略。
   - 每个 Profile 声明允许访问的 `tier` / `tags`（例如给普通代码助手只开放 `standard` 级别和 `dev` 标签的凭据；运维专用 Agent 才允许开启 `prod` 标签的 `high` 级别共享会话）。
3. **全局接入**：
   - 一份全局 `~/.agents/skills/keep-my-token/SKILL.md`，教会所有 Agent 仅用 4 条核心命令：`kmt search`、`kmt run`、`kmt session open/exec/read/close`、`kmt quirk note`。
   - 后续按需补一个薄的 `kmt mcp` 子命令，直接复用同一套 Go 核心逻辑。
