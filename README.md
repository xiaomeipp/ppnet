# ppnet

macOS / Linux / Windows 常驻系统级网址白名单防火墙。

开启 `ppnet on` 后，系统会严格依据 `~/.ppnet/config.yml` 中的白名单，**仅允许白名单内的网址 / 域名 / IP 联网访问，其余所有外网连接一概拦截**；执行 `ppnet off` 后立即恢复正常联网。

## 支持平台

- **macOS**（Apple Silicon `arm64` & Intel `x86_64`）：PF 内核防火墙 + `LaunchDaemon` + `networksetup`/`mDNSResponder`
- **Linux**（`x86_64` & `aarch64` 静态 musl 二进制，通用兼容 **Ubuntu 20.04 / NOI Linux 2.0 / 22.04 / 24.04+** 等发行版）：`nftables` 优先 + `iptables`/`ip6tables` 自动回退 + `systemd` + `systemd-resolved`/`/etc/resolv.conf` 自动适配
- **Windows**（Windows 10 / 11 `x86_64`）：WFP（Windows Filtering Platform）动态内核防火墙 + Windows Service（`SYSTEM` 权限常驻）+ Named Pipe（`\\.\pipe\ppnet`）+ PowerShell DNS 接管

## 工作原理

`ppnet` 采用 **系统内核防火墙 + 本地 DNS 代理常驻守护进程** 双层架构：

1. **常驻系统守护进程（macOS `LaunchDaemon` / Linux `systemd`）**：
   - 安装时以 `root` 注册系统服务，通过受限权限 Unix Socket（macOS `/var/run/ppnet/ppnet.sock`，Linux `/run/ppnet/ppnet.sock`）接收命令。
   - **日常执行 `ppnet on` / `ppnet off` / `ppnet status` 无需 `sudo`**。
   - 关闭状态下（`OFF`）不占用 53 端口、不修改系统 DNS、不启用任何防火墙规则，对系统零干扰。
2. **本地 DNS 代理 (`127.0.0.1:53` UDP + TCP)**：
   - `ppnet on` 时接管系统 DNS 至 `127.0.0.1`（Linux 上与 `systemd-resolved` 的 `127.0.0.53:53` 不冲突），拦截非白名单域名（返回 `NXDOMAIN` / `REFUSED`）。
   - 对命中白名单的域名（支持 `*.github.com` 通配符与自动子域名），转发至原始上游 DNS，并在返回响应前**实时提取 A / AAAA / HTTPS(ipv4hint/ipv6hint) 记录中的 IP 动态加入内核防火墙白名单集合**，兼容 CDN 动态 IP 与 CNAME 跳转。
3. **内核防火墙（macOS PF `anchor "ppnet"` / Linux `nftables` `table inet ppnet` 或 `iptables` `PPNET_OUT`）**：
   - 仅放行回环 (`lo`/`lo0`)、DHCP、可选局域网、root 守护进程到上游 DNS 的 53 端口以及白名单 IP/CIDR 集合。
   - 与系统已有 `ufw`、`firewalld`、Docker 规则完全隔离，关闭时一键清空零残留。
4. **崩溃与重启安全**：
   - 修改系统 DNS 前会将原始 DNS 配置持久化至状态文件（macOS `/Library/Application Support/ppnet/state.json`，Linux `/var/lib/ppnet/state.json`）。
   - 无论正常 `ppnet off`、进程退出还是异常断电重启，都能自动恢复原始网络配置，同时提供 `sudo ppnet recover` 一键紧急恢复。

## 安装与更新

### 方式 A：一行命令安装（推荐，适用于任意 macOS / Ubuntu Linux，无需 Rust）

- **国内无代理机器（走镜像加速）**：
  ```bash
  curl -fsSL https://ghfast.top/https://raw.githubusercontent.com/xiaomeipp/ppnet/main/install.sh | sudo PPNET_MIRROR=https://ghfast.top sh
  ```
- **可直连 GitHub 的机器（macOS / Linux）**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/xiaomeipp/ppnet/main/install.sh | sudo sh
  ```
- **Windows 10 / 11（以管理员身份打开 PowerShell）**：
  ```powershell
  # 国内无代理（走镜像）：
  $env:PPNET_MIRROR="https://ghfast.top"; irm https://ghfast.top/https://raw.githubusercontent.com/xiaomeipp/ppnet/main/install.ps1 | iex

  # 可直连 GitHub：
  irm https://raw.githubusercontent.com/xiaomeipp/ppnet/main/install.ps1 | iex
  ```

### 方式 B：从源码编译安装

仅需 Rust 工具链（零外部 Crate 依赖，离线秒级编译）：

```bash
cargo build --release
sudo ./target/release/ppnet install
```

### 一键自更新（支持国内无代理自动镜像回退）

任意已安装 `ppnet` 的 Mac 只需一条命令即可自动拉取 GitHub 最新 Release、校验 SHA256 并平滑重启常驻守护进程（保留 `~/.ppnet/config.yml`）：

```bash
# 默认：直连失败后自动回退内置镜像 (ghfast.top / gh-proxy.com / ghproxy.net)
sudo ppnet update

# 显式指定镜像（跳过直连超时等待，速度更快）：
sudo ppnet update --mirror https://ghfast.top

# 如果当前处于 ppnet on 开启状态，可自动临时关闭并在更新完成后恢复：
sudo ppnet update --auto-off

# 仅直连（禁用镜像回退）或指定代理：
sudo ppnet update --mirror none
sudo ppnet update --proxy http://127.0.0.1:7890

# 指定版本或强制重装：
sudo ppnet update --version v0.2.0 --force
```

也可以在 `~/.ppnet/config.yml` 的 `settings` 下写入 `update_mirror: https://ghfast.top`（或你自建的 Cloudflare Worker 反代地址），以后直接敲 `sudo ppnet update` 就会默认走该镜像。

### 发布新版本（GitHub Actions 自动构建）

修改 `Cargo.toml` 中的 `version` 并提交后，推送 `v*` 标签即可自动编译 `arm64` + `x86_64` 并发布 GitHub Release：

```bash
git tag v0.1.0
git push origin main --tags
```

安装完成后：
- 命令已安装至 `/usr/local/bin/ppnet`
- 常驻服务已注册并启动：`/Library/LaunchDaemons/com.ppnet.daemon.plist`
- 默认配置文件已生成：`~/.ppnet/config.yml`

## 日常使用（无需 sudo）

```bash
# 查看/编辑白名单配置
vim ~/.ppnet/config.yml

# 开启白名单拦截（仅允许 config.yml 中的白名单联网）
ppnet on

# 查看当前状态、拦截统计、以及最近被拦截的域名（排查页面资源依赖非常方便）
ppnet status

# 内置应用预设白名单（一键放行微信、QQ、ToDesk，不误放腾讯视频/新闻等网站）
ppnet preset list
ppnet preset on wechat qq     # 开启状态下自动热重载生效
ppnet preset off qq
ppnet preset show wechat

# 动态添加白名单（如果 ppnet 当前为 ON，自动重载立即生效）
ppnet add https://docs.python.org "*.pypi.org"

# 列出当前白名单规则（带序号）
ppnet list

# 按域名或 list 序号移除白名单（支持单个/多个/范围，ON 状态下自动重载）
ppnet rm docs.python.org
ppnet rm 2
ppnet rm 1 3
ppnet rm 2-4

# 手动编辑 ~/.ppnet/config.yml 后热重载
ppnet reload

# 测试某网址/域名/IP 是否会被放行
ppnet test https://api.github.com https://www.baidu.com

# 查看守护进程日志
ppnet logs -n 50
ppnet logs -f

# 关闭白名单拦截并恢复原始网络
ppnet off
```

## Chrome 子资源自动放行扩展（可选）

如果某些白名单网站（如 `acgo.cn` 等）引用了大量第三方 CDN / OSS 静态资源、API 或验证码子框架，不想把几十个第三方域名都写进 `~/.ppnet/config.yml`，可以安装内置的 Chrome 扩展：

```bash
# 一键导出 Chrome 扩展至 ~/.ppnet/chrome-extension 并注册 Native Messaging 桥接（无需 sudo）
ppnet ext install

# 查看桥接状态 / 卸载桥接
ppnet ext status
ppnet ext uninstall
```

然后打开 Chrome 访问 `chrome://extensions/` → 开启右上角「开发者模式」→ 点击「加载已解压的扩展程序」→ 选择 `~/.ppnet/chrome-extension`。

工作原理与安全保证：
- **不污染 `config.yml`**：扩展仅把白名单标签页发起的第三方子资源（CSS / JS / 图片 / 字体 / XHR / `sub_frame` 等，**排除 `main_frame` 主页跳转**）临时授权到守护进程内存（默认 TTL 10 分钟），`ppnet off` 或移除主域名后立即失效。
- **零侵入、完全可选**：不安装任何 HTTPS 根证书，通过 Native Messaging 复用本机 `ppnet.sock`。**不安装此扩展时，`ppnet` 照常独立运行，不受任何影响。**

## 配置文件说明 (`~/.ppnet/config.yml`)

```yaml
# 可选：内置应用预设白名单 (wechat, qq, todesk)
presets:
  - wechat
  - qq

whitelist:
  # 支持完整 URL（自动提取主机名）、精确域名、通配符域名、IP 或 CIDR
  - https://github.com
  - "*.githubusercontent.com"
  - "*.githubassets.com"
  - docs.rs
  - crates.io
  # - 140.82.112.0/20

settings:
  # 输入 example.com 时是否自动允许其子域名 (*.example.com)，默认 true
  auto_subdomains: true

  # 是否允许局域网访问 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 等)，默认 true
  allow_lan: true

  # 拦截策略: return (立即拒绝连接，无超时等待) 或 drop (静默丢包)，默认 return
  block_policy: return

  # DNS 拦截响应码: nxdomain 或 refused，默认 nxdomain
  dns_block_rcode: nxdomain

  # 本地 DNS 代理监听地址，默认 127.0.0.1:53
  dns_listen: 127.0.0.1:53

  # 备用上游 DNS（当自动检测系统原有 DNS 不可用时使用）
  fallback_dns:
    - 223.5.5.5
    - 8.8.8.8
    - 1.1.1.1

  # 定时刷新白名单静态域名 IP 的间隔（秒，0 表示禁用），默认 60
  refresh_interval_secs: 60

  # 开启 ppnet 时是否断开已建立的旧连接，确保非白名单长连接立即失效，默认 true
  kill_existing_connections: true

  # 重启电脑后是否自动保持开启状态（默认 false，重启后自动恢复正常网络）
  persist_on_boot: false
```

## 卸载与紧急恢复

```bash
# 紧急恢复网络（即使守护进程被异常终止也可一键恢复 DNS 与 PF）
sudo ppnet recover
# 如需强制将所有活跃网卡 DNS 重置为自动 DHCP：
sudo ppnet recover --force-dhcp

# 彻底卸载系统常驻服务（保留 ~/.ppnet/config.yml）
sudo ppnet uninstall
```

## 注意事项

- **域名级放行**：配置文件支持写完整 URL（如 `https://github.com/org/repo`），`ppnet` 会自动提取其域名（`github.com`）在 DNS 与 PF 层做全协议放行（不区分具体 URL Path）。
- **第三方资源域名**：现代网页常加载静态资源 CDN（如 `github.com` 依赖 `*.githubassets.com`、`*.githubusercontent.com`）。开启后若某白名单页面样式缺失，可运行 `ppnet status` 查看「最近被拦截的域名」并用 `ppnet add` 一键补全。
- **53 端口冲突**：如果本机正在运行占用 `127.0.0.1:53` 的软件（如 Clash/Surge Fake-IP DNS、dnsmasq、OrbStack DNS 等），请先关闭对应软件的 53 端口接管后再运行 `ppnet on`。
