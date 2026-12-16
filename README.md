# BITs2Lib

> CTF 战队的 n-day 知识库与可执行利用配方库。为**人**（`b2l tui` / `b2l find`）和**编码智能体**（pi：`AGENTS.md` + `.pi/skills/bits2lib/` + `b2l --json`）共用而设计，赛场全程离线可用。

**为什么不是"带搜索的 exploit 文件夹"**：CTF 里 n-day 的瓶颈不是搜不到，而是搜到了用不了。公开 PoC 大多是 dump —— 没有版本区间与前置条件、没有指纹、硬编码地址、只在作者机器上跑过。BITs2Lib 里一条漏洞 = **规范化记录（`vuln.yml`）+ 带 lab 的可执行 recipe + 验收状态（`verified`）**，能被检索、被智能体按变量适配、被 CI 在断网容器里自动取 flag 验证。

## 快速开始

需要 [uv](https://docs.astral.sh/uv/) 与 Python ≥ 3.11。

```bash
uv sync                                  # 建虚拟环境并安装 b2l
uv run b2l --help
uv run b2l find react                     # 混合检索（默认 FTS5；配置了本地 embedding 服务则自动融合向量）
uv run b2l fp ./src                       # 题目源码依赖指纹 → 候选 CVE 排序
uv run b2l fp http://10.1.3.7:8080        # 在线指纹（header / body 标记）
uv run b2l show CVE-2025-55182            # 前置条件 / 指纹 / recipe / 踩坑
uv run b2l web                            # 本地 Web UI（给人用）：http://127.0.0.1:8787/
uv run b2l run CVE-2025-55182 -r rsc-rce -t http://10.1.3.7:8080 --dry
uv run b2l validate                       # schema + recipe 完整性校验（CI 也跑）
```

`index/` 与 `runs/` 是本地生成物（已 gitignore）；首次 `find` 若索引缺失或 catalog 有改动会自动重建。

## CLI

| 命令 | 作用 |
|------|------|
| `b2l find [query...]` | 混合检索。过滤：`--cls`（前缀，`rce` 命中 `rce/deserialization`）、`--goal`、`--tag`、`--auth`/`--no-auth`、`--oob`/`--no-oob`、`--response FILE`（把 HTTP 响应 / 报错 / `runs/*.json` 当症状查）、`--top`、`--lexical` |
| `b2l fp <dir\|url>` | 指纹 → 候选 CVE 排序（`score` / `rules` / `confidence` / `matched`） |
| `b2l show <id>` | 查看记录 + recipe manifest + notes；支持别名（`React2Shell`） |
| `b2l run <id> [-r recipe] [-t target] [-v K=V] [--dry]` | 生成执行计划 / 执行 recipe；每次运行写 `runs/<ts>-<cve>-<recipe>.json` |
| `b2l lab <up\|down\|ps\|logs> <id> [-r recipe]` | 驱动 recipe 的 `lab/docker-compose.yml`（或 `labs/<CVE>/`） |
| `b2l index build [--embed]` / `b2l index stats` | 构建 / 查看本地索引（`--embed` 需配置 embedding 服务） |
| `b2l validate` | 校验 catalog 与 recipe；有 error 退出码 1 |
| `b2l new <CVE> --class <cls> [--goal] [--title] [--recipe name]` | 为赛中新漏洞 / 新变体建骨架（不覆盖已有文件） |
| `b2l web [--port 8787] [--host 127.0.0.1] [--no-open]` | 本地 Web UI（给人查索引）：检索 + goal/免认证/免外带过滤 + 详情面板 + 一键复制 `b2l run ... --dry` + 指纹匹配页（目录路径或 URL） |
| `b2l tui [query...]` | 终端版：fzf 模糊搜 + 右侧预览（无 fzf 时退回普通列表） |

所有子命令都支持 `--json`，输出为**纯 JSON**（stdout 只有 JSON），智能体直接解析。

### Web UI（`b2l web`）

- 纯 stdlib `http.server` + 单个 `webui.html`（内联 CSS/JS），**零前端构建、零 CDN**，断网可用；只监听 `127.0.0.1`，数据全部来自本地 catalog。
- 「漏洞检索」页：输入即搜（130ms 防抖）、`GOAL` 筛选 / 免认证 / 免外带开关、`↑↓` 选条目，右侧详情含前置条件、受影响版本、指纹规则、recipe 命令（复制的是带 `--dry` 的安全版）、notes.md、踩坑笔记与参考链接；自动适配系统暗色模式与窄屏。
- 「指纹匹配」页：粘贴题目源码目录（服务端本机路径）或 `http://target`，列出候选 CVE、命中规则与置信度。
- JSON 接口（同 CLI 语义）：`GET /api/search`（参数 `q/cls/goal/tag/auth/oob/limit/lexical`）、`GET /api/show?id=`、`GET /api/fp?target=`、`GET /api/meta`。

## 仓库结构

```
catalog/
  vulns/<year>/<CVE>.yml            # 规范化漏洞记录
  recipes/<year>/<CVE>/<name>/      # 可执行 recipe：recipe.yaml + probe.py + exploit.py + notes.md (+ lab/)
ingest/
  sources.yaml                      # 上游源清单（M2 采集流水线读取）
  README.md                         # 抓取/归一/去重/打分/沙箱验收 设计
src/bits2lib/                       # b2l 实现（cli / index / fingerprint / runner …；web.py + webui.html 为 Web UI）
tests/                              # pytest
labs/                               # 跨 recipe 共享靶场（可选）
AGENTS.md                           # 给 pi 的仓库级操作手册
.pi/skills/bits2lib/SKILL.md        # pi 渐进披露技能包
index/  runs/                       # 生成物（gitignore）
```

## 漏洞记录 schema（`catalog/vulns/**/*.yml`）

| 字段 | 说明 |
|------|------|
| `id` / `aliases` / `title` | CVE 编号，别名（如 `React2Shell`、`CVE-2025-66478`），标题 |
| `class` / `cwe` | 如 `rce/deserialization`、`CWE-502` |
| `goal` | `rce` \| `file_read` \| `file_write` \| `auth_bypass` \| `ssrf` \| `leak` \| `other` |
| `severity` / `disclosed` / `added` | CVSS 等级、披露日期、入库日期 |
| `tags` | 技术栈与特征标签（`nextjs`、`反序列化`、`2shell`…） |
| `affects` | 受影响产品列表：`product` / `ecosystem` / `versions` / `fixed` |
| `fingerprint.headers` / `.body` / `.deps` | 确定性指纹：header 子串（空值=仅检查存在）、body 子串、依赖包名 + 版本区间 |
| `precondition` | `auth`（none/user/admin）、`oob`（none/dns/http/any）、`need`（人话前置条件列表） |
| `recipes` | `dir`（相对 `catalog/`）、`name`、`summary` |
| `notes` | CTF 变体与踩坑（中文可被 FTS 命中） |
| `references` / `provenance` | 出处链接、来源与许可备注 |

版本区间语法（`src/bits2lib/rules.py`）：`>= <= > < = != ^ ~`、`x` 通配、`a - b` 闭区间、`||` 并联、空格/逗号为 AND。依赖清单支持 npm（package.json/lock v1–v3）、composer、PyPI（requirements/pyproject）、Maven（pom.xml）、Go（go.mod）、Ruby（Gemfile.lock）。

```yaml
id: CVE-2025-55182
title: "React2Shell：React Server Components Flight 协议不安全反序列化 RCE"
aliases: [React2Shell, CVE-2025-66478]
class: rce/deserialization
cwe: CWE-502
goal: rce
tags: [react, nextjs, rsc, nodejs, 反序列化, 免认证, 2shell]
affects:
  - product: next
    ecosystem: npm
    versions: ">=15.0.0 <15.0.5 || >=15.1.0 <15.1.9 || ..."
fingerprint:
  headers: {x-powered-by: Next.js}
  body: ["self.__next_f.push"]
  deps:
    - {pkg: next, ecosystem: npm, range: ">=15.0.0 <15.0.5 || ..."}
precondition: {auth: none, oob: none, need: ["目标启用 RSC（App Router 默认满足）"]}
recipes:
  - {dir: recipes/2025/CVE-2025-55182/rsc-rce, name: rsc-rce, summary: "..."}
```

## recipe 契约

`recipe.yaml`：

```yaml
name: rsc-rce
goal: rce
entry: exploit.py            # python 或 bash（runtime）
probe: probe.py              # 无害探测，必须只读
vars:
  - {name: TARGET, required: true, desc: "目标根 URL"}
  - {name: CMD, required: false, default: "id", desc: "要执行的命令"}
expected_regex: "uid=\\d+"   # 对 stdout+stderr 匹配判定 success；缺省看退出码 0
timeout: 60
noise: low
needs: []                    # 如 network-egress；CI 默认断网
verified: {lab: false}       # 只有 CI 在 lab 里取到 flag 才可置 true（并写 commit/date）
```

- 入口脚本从环境变量取参：`B2L_TARGET`、每个 var 的 `B2L_<NAME>`（大写，如 `B2L_CMD`、`B2L_PATH`）；另给 `B2L_CVE`、`B2L_RECIPE`。
- 证据写 stdout；退出码 0 表示动作已执行。每次 `b2l run` 的结果（含 stdout/stderr）落在 `runs/*.json`，失败后直接 `b2l find --response runs/xxx.json`。
- `--dry` 只打印 `argv` + `env`，**不发任何请求**。
- 反例：只在 `notes.md` 写"某仓库有 PoC"不算入库；recipe 必须可执行、可断言。

## 检索与离线

- **词法**：SQLite FTS5 BM25；CJK 以 bigram 方式入索引，中文症状（"反序列化"、"内存破坏"）也能命中。
- **向量（可选）**：只要设置了 `B2L_EMBED_BASE_URL`（任何 OpenAI 兼容 `/embeddings`：本地 MLX server、Ollama、llama.cpp server、vLLM），`index build --embed` 时写入向量，`find` 时与词法做 RRF 融合；服务不可达自动降级为词法，不阻塞。
- **完全离线**：索引（SQLite 文件）+ 本地模型就是全部依赖，赛场断网不影响 `find/fp/show/run`。本地 MoE 模型由 pi 自己接入（`~/.pi/agent/models.json`），本库不绑定任何模型。

```bash
export B2L_EMBED_BASE_URL=http://127.0.0.1:8080/v1
export B2L_EMBED_MODEL=bge-m3
uv run b2l index build --embed
```

## 写回（赛中沉淀）

```bash
uv run b2l new CVE-2026-12345 --class rce/deserialization --goal rce --title "…" --recipe my-variant
# 填 catalog/vulns/<year>/<CVE>.yml 与 catalog/recipes/<year>/<CVE>/<name>/
uv run b2l validate
```

不要原地改 `verified.lab: true` 的 recipe：赛中适配写成新变体 recipe 或 `notes.md`，赛后复核合入并重建索引。完整流程见 `AGENTS.md` 与 `ingest/README.md`。

## 开发

```bash
uv sync
uv run pytest -q
uv run b2l validate
```

## Roadmap

- [x] **M0** 骨架：schema、catalog 加载/校验、`find/show/validate/new`、3 条种子记录（`CVE-2025-55182`、`CVE-2025-29927`、`CVE-2026-109618`，recipe 为桩）
- [x] **M1** 检索与指纹：FTS5+CJK、可选向量 RRF、目录/URL 指纹、`run --dry` / 运行日志 / 断言
- [x] **M1+** 本地 Web UI：`b2l web`（检索 / 过滤 / 详情 / 命令复制 / 指纹匹配 / 暗色与窄屏适配，离线零新依赖）
- [ ] **M2** 采集流水线（`ingest/`）+ 首批 30–50 条 S 级精校 + `labs/` + CI 自动取 flag 置 `verified`
- [ ] **M3** pi 联调 + 模拟赛演练（造变体题测从拿到题到出 flag 的耗时）
