---
name: bits2lib
description: 在 CTF 中解 n-day / web 利用题时使用。按源码或 URL 指纹、报错症状检索 CVE 记录与可执行 recipe，核对前置条件后用变量适配并验证，拿到 flag 后把新变体回写 catalog。适用于"这题用了什么已知漏洞 / 某版本有什么洞 / 这个报错像哪个 CVE / 有没有现成 exp 能改"这类场景。
---

# BITs2Lib（b2l）

仓库根目录即工作目录时，`b2l` 已可用（否则先 `uv sync`）。全部命令支持 `--json`，优先解析 JSON。

## 流程

1. **指纹**：有源码目录 → `b2l fp <dir> --json`；有在线目标 → `b2l fp <url> --json`。看 `candidates[]` 的 `score`/`confidence`/`matched`。
2. **检索**：`b2l find "<关键词或报错片段>" --no-auth --no-oob --json`；可加 `--cls rce`、`--goal rce|file_read|auth_bypass`、`--tag nextjs`。失败后可 `b2l find --response runs/xxx.json --json`。
3. **核对**：`b2l show <id> --json` → 检查 `vuln.precondition`（auth/oob/need）、`vuln.affects`、`recipes[].manifest.verified.lab`、`vuln.pocs`（`pocs` 是上游原始变体收藏：有 `commit`/`verdict`/`entry`/`local`，不是可执行 recipe，禁止直接跑；需要时读其源码整理成新 recipe 变体——`pocs[].local` 如 `pocs/owner__repo/` 是随仓库入仓的真实 PoC 代码，离线直接 Read/grep）、`notes`。不满足前置条件就不要硬打。
4. **试打**：`b2l run <id> -r <recipe> -t <target> --dry --json` 确认 argv/env，再执行不带 `--dry` 的命令；结果里看 `success`、`stdout`、`log_file`。
5. **回写**：赛中新适配的利用用 `b2l new <CVE> --class <cls> --goal <goal> --recipe <variant>` 建变体；把指纹依据/踩坑写进 `notes.md`；`b2l validate` 必须过。

## recipe 契约（改写 exploit.py 时遵守）

- 从环境变量取参：`B2L_TARGET`、`B2L_<VAR>`（如 `B2L_CMD`）。
- stdout 打印证据；`expected_regex` 匹配 stdout+stderr 判成功，缺省看退出码。
- `probe.py` 必须无害（只读）；`exploit.py` 失败要有非零退出码和可读的错误信息。

## 约束

- 每个方向 10 分钟时间盒；超时换关键词、换 `--goal`、换候选。
- 不原地改 `verified.lab: true` 的 recipe；赛中变体单独建 recipe。
- 不编造版本号/链接；不确定写进 notes 的 TODO。
- 不提交 `index/`、`runs/`。
