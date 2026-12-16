# Shion Agent 协作规范

本文件是独立 `shion-agent` 仓库的协作规范（`CLAUDE.md` 通过 `@AGENTS.md` 引用）。主控（`shion-api` + `shion-ui`）位于同级独立仓库 `../shion/`。

## 仓库结构

- `cmd/shion-agent/`：程序入口、CLI、组件装配与优雅重启
- `internal/`：核心业务实现（`transport`、`api`、`managed`、`xray`、`probe`、`tools`、`certificates`、`geodata`、`warp`、`selfupdate`、`runtimeassets` 等）
- `xray-core/` 与 `xray-core/reality/`：嵌套 Git 子模块，通过 `go.work` 本地联编
- `tools/sign/`：独立标准库 Ed25519 签名与清单验签模块（检查时须 `GOWORK=off`）
- `scripts/` / `.github/`：纯 bash 的 `check.sh`（本地检查）与 `build.sh`（`build` 本地离线构建、`publish-local` 本地测试 S3 发布、`publish` 仅在 Release 工作流中发布），单一 Release 工作流（`v*.*.*` tag 触发，不在 CI 中运行检查）

## 工作边界与安全契约

- 先读实际代码与测试再做最小必要修改；保留其他协作者未提交变更，不格式化无关文件。
- 除非用户明确要求，禁止修改 `xray-core/**`；未获授权不执行 `git commit` / `push` 或 R2/S3 发布。
- 通信协议变更须与主控仓库 `../shion/shion-api/` 保持兼容；受控端 JSON 统一使用 `strictjson` 解码（新增主控字段须同步声明，否则同步会被拒绝）。仅"窥视"错误码或协议版本、随后再严格解码完整文档的位置可用 `encoding/json`，并须注释原因；本地状态文件与第三方响应（如 Cloudflare WARP）不在此列。
- Agent 从 `master_url`（HTTPS）主动建立 WSS 连接，首帧 `auth` 发送 `token` 和 `instance_id`，同客户端新连接接管旧连接。心跳、探针、Xray 同步和管理 RPC 统一使用 JSON 文本帧，RPC 直接分发到进程内 handler。主控迁移探针通过 HTTPS `Authorization: Bearer <token>` 校验 `target_digest`。
- 授权使用单份 `entries`，首次同步按主控基线自动补齐账户和网卡日流量，按 `reset_sequence` 与周期单调合并。`offline_action` 默认 `keep_running`，可配置 `stop`。
- 遵循现有 manager、context 取消与并发锁规范，后台 goroutine 必须可停止；涉及并发逻辑须补充 `-race` 测试。
- 优雅重启（`restartAgent()`）须在 `syscall.Exec` 前有序停止服务、排空运维任务并 flush SQLite 账本。
- 发布验签固定公钥 `internal/selfupdate/public-key.txt`，清单域前缀 `"shion-agent-release\n"`；禁止提交 `scripts/.env`、私钥、Token、数据库与日志。**正式发布只在 Release 工作流中进行**（签名私钥与 R2 凭据只存在于 GitHub Environment `release`），`build.sh publish` 在 GitHub Actions 之外拒绝执行；本地联调测试 S3 使用 `build.sh publish-local`（默认读取 `scripts/.env`，禁止指向 Cloudflare R2，仅在加 `--force` 时跳过版本递增与条件写头）。构建产物不落仓库目录：`scripts/build.sh` 只在临时目录构建并在结束时删除，需要保留时用 `--output <仓库外的空目录>`；`make build` 默认只做编译校验（输出到 `/dev/null`），`OUTPUT=<dir>` 才保留二进制。脚本只用 bash（兼容 macOS bash 3.2），须通过 `shellcheck --severity=style`；Action 固定到 commit SHA。
- 标准运行路径：二进制 `/usr/local/bin/shion-agent`、配置 `/etc/shion-agent/config.yml`、状态 `state_dir`（默认 `/var/lib/shion-agent`：`xray/`、`geodata/`、`managed/`、`tools/`、`instance-id`，由 `config.Paths()` 派生，禁止再写死路径）、日志 `/var/log/shion-agent`、单元 `shion-agent.service`。旧版布局（`/etc/shion-agent` 下的 GEO 与伪装站内容、`xray/` 下的运维状态）启动时经 `cmd/shion-agent/layout.go` 一次性迁移。
- `tools_enabled` 同时管控工具脚本与证书部署后命令；证书文件只能写入 `certificate_paths` 白名单目录（错误码 `path_not_allowed` / `command_disabled`）。主控仍被完全信任可下发配置与文件，安全模型以此为前提。

## 测试要求

本项目**不追求高测试覆盖率**，**单元测试不必覆盖所有功能，仅针对核心代码编写即可**，只守护高风险核心不变量：

- **禁止 Docker / 容器构建测试**：日常开发与验证禁止执行 Docker 镜像构建或拉起容器做冒烟/集成测试，除非用户明确要求。
- **仅针对核心代码覆盖**：策略执行与计费账本（限速、限额、连接数、IP 过滤/绑定、SQLite 持久化与并发 `-race` 安全）；授权热更新与 `strictjson` 跨端协议边界；证书部署/自更新验签等安全敏感路径。非核心外围功能不强制补单测。
- **明确不写的测试**：
  - 禁止为薄封装、常量/默认值、日志文案、脱敏截断细节或内部锁/字段实现单独补零散测试文件。
  - 禁止为运维脚本（升级/卸载）堆砌重度 Mock `systemd`/`flock` 环境的沙箱矩阵测试（脚本以 `bash -n` 与 `shellcheck` 为主，至多保留极简语法/主路径校验）。
  - 禁止在非核心外围模块（如探针背压、GEO 下载重试、FakeSite 状态机组合）堆砌大量低概率排列组合测试。
- **组织原则**：按包内核心职责聚合，**禁止为单个 bug 零散新开 `*_test.go`**；优先用少量高信号行为测试（配表驱动）覆盖主路径与并发安全。

## 验证命令

```sh
./scripts/check.sh --ci     # 完整检查（打 vX.Y.Z tag 前须通过）：gofmt + shellcheck + vet + tools/sign(-race) + test(-race) + 双架构编译
./scripts/check.sh --fast   # 开发快速检查：跳过 -race 与双架构编译
./scripts/build.sh build 0.0.1    # 本地离线双架构构建并输出 SHA256（不访问网络，产物用完即删；--output <空目录> 保留）
./scripts/build.sh publish-local 0.1.1 [--env-file scripts/.env] [--force]  # 本地构建签名并上传测试 S3（禁止指向 R2）
```
