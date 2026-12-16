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
| `b2l ingest harvest <CVE...> \| --file list.txt [--clone N] [--meta-file m.json]` | **批量采集（主命令）**：给一批 CVE，自动 搜索→克隆→静态扫描→写入/合并记录 `pocs`；新 CVE 生成自动记录（启发式 cls/goal），已有记录只合并 pocs |
| `b2l ingest discover <CVE> [--top N] [--clone N]` | 按 CVE 在 GitHub 搜 PoC 仓库（按 star 排序），可顺手浅克隆前 N 个到 `upstream/pocs/` 并把 commit 钉进 `ingest/lock.json` |
| `b2l ingest clone <owner/repo>` / `b2l ingest fetch [id...]` | 克隆/更新单个 PoC 仓库；或拉取 `ingest/sources.yaml` 里的 git 源 |
| `b2l ingest scan` | 对已克隆上游做静态安全扫描（high→blocked / medium→review / clean） |
| `b2l ingest report [CVE]` | 汇总候选：star / 许可 / commit / 扫描结论（`--json` 可机读） |
| `b2l ingest sources` | 列出源清单与锁定 commit |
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
  sources.yaml                      # 上游源清单
  lock.json                         # 已钉死的上游 commit / 许可 / star（入库）
  README.md                         # 抓取/归一/去重/打分/沙箱验收 设计 + 已实现的 ingest 命令
src/bits2lib/                       # b2l 实现（cli / index / fingerprint / runner …；web.py + webui.html 为 Web UI；ingest/ 为采集）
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
| `pocs` | 上游收藏的原始 PoC 变体（已克隆、钉 `commit`、`entry` 入口猜测、`verdict` 静态扫描结论、`stars`、`license`、`note`）；一个 CVE 可挂多个 exp，尚未整理成 recipe |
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

## 采集流水线（`b2l ingest`，M2）

`upstream/`（克隆的上游源码）与 `ingest/cache/` 不入库，入库存 `ingest/lock.json`（url + commit + 许可 + star）与 `upstream/candidates/<CVE>.json` 的发现记录。已实现的流程：

```bash
b2l ingest harvest --file 2026_kev.txt --clone 2 --top 8 --meta-file meta.json   # 批量采集（推荐入口）
b2l ingest discover CVE-2025-55182 --top 12 --clone 4   # 单 CVE：GitHub 仓库搜索 → 候选表 + 克隆前 4 个（钉 commit）
b2l ingest clone tani2shell/php2shell-lab               # 补一个指定仓库
b2l ingest scan                                         # 静态安全扫描（混淆 eval、反连、挖矿、持久化、恶意 install hook、二进制…）
b2l ingest report                                       # 一页看清每个 CVE 有哪些候选、哪些已克隆、扫描结论
```

- `harvest` 是**广泛搜集期**的主命令：不做 lab 验收、不整理 recipe。新 CVE 自动建记录（标题/分类/标签由 `--meta-file` 或仓库描述启发式推断，标 `auto-collected`，notes 写明「待人工精校」）；已有记录只按 repo 合并/更新 `pocs`，不动人工字段。GitHub 搜索无 token 限 10 次/分钟，`--sleep`（默认 6.5s）自动控速，遇 403/429 会等 65s 重试。
- `--meta-file` 是可选 JSON：`{CVE: {title, cls, goal, tags, notes, references, ...}}`，本轮从 CISA KEV 的 `vulnerabilityName / vendorProject / product / dateAdded / requiredAction` 自动生成，所以自动记录的标题与 KEV 备注是准的。

- 扫描 verdict：`blocked`（有 high：禁止在宿主机运行，只能人工审阅其源码）/ `review`（有 medium：需人过目）/ `clean`。本轮实测：`ejpir/CVE-2025-55182-research`、`9bie/php2shell-bypass-aslr-exp` 为 blocked（前者演示脚本里写了持久化代码，后者带 php 源码压缩包和二进制 dump），`ikow/php2shell-poc`、`tani2shell/php2shell-lab` 为 review，其余 clean。
- 归一化 / 聚类打分 / 断网沙箱自动验收仍是 `ingest/README.md` 里的设计目标，尚未全部编码；本轮的 S 级条目是「机器发现 + 人工精校」入库的。

### 2026 年大洞批量收录（2026-12-16）

`b2l ingest discover --clone` 批量跑了 24 个 2026 CVE，对命中的 22 个建了记录（共 60+ 个 `pocs` 变体，全部浅克隆 + 静态扫描 + 钉 commit）；Flowise `CVE-2026-46442`、NextChat `CVE-2026-7644` 在 GitHub 搜索为 0 结果暂未入库。

- **Linux/虚拟化 pwn**：`CVE-2026-31431` Copy Fail、`CVE-2026-43284` Dirty Frag、`CVE-2026-46300` Fragnesia、`CVE-2026-80521` AF_UNIX GC 容器逃逸、`CVE-2026-99999` PwnEscape（KVM guest→host）
- **Web/中间件**：`CVE-2026-41940` cPanel & WHM 认证绕过（cpanel2shell）、`CVE-2026-34486` Tomcat Tribes、`CVE-2026-34197` ActiveMQ Jolokia、`CVE-2026-33032` Nginx-UI、`CVE-2026-39363` Vite 任意文件读、`CVE-2026-33453` Camel camel-coap、`CVE-2026-42779` Apache MINA 反序列化、`CVE-2026-42945` NGINX Rift、`CVE-2026-21440` AdonisJS、`CVE-2026-45659` SharePoint WS-Fed
- **AI 组件**：`CVE-2026-45829` ChromaDB ChromaToast、`CVE-2026-42208` LiteLLM Proxy SQLi、`CVE-2026-133968` MONAI Label（KEV）
- **企业/Windows**：`CVE-2026-41089` Netlogon LongLogon、`CVE-2026-48282` ColdFusion（CVSS 10，KEV）、`CVE-2026-59310` vCenter Syslog（KEV）、`CVE-2026-93616` Check Point Management Server（KEV）
- 已有记录也补了 `pocs`：`CVE-2025-55182`（4）、`CVE-2025-29927`（2）、`CVE-2026-109618`（8）、`CVE-2026-109619`（5）

> `pocs` 里的 `verdict=blocked` 很多是内核/逃逸/反连类 PoC 的正常特征（带二进制、`/dev/tcp`、写 `authorized_keys` 等），语义是「别在宿主机直接跑，先人工审阅」；kernel LPE 类不提供可被 `b2l run` 在运行者本机自动执行的 recipe。

**批量 harvest 两轮（2026-12-16 晚）**：用 `b2l ingest harvest --file … --clone 2 --meta-file kev_meta.json` 从 CISA KEV 的 251 条 `CVE-2026-*` 里挑 CTF 相关的 web / AI / 企业软件条目，自动收录 **40 个**（全部 0 error，均生成自动记录，`auto-collected` 标签，KEV 的 title/日期/requiredAction 写进 notes）：Langflow ×3、LiteLLM ×2、Marimo、Metabase、MLflow、Kestra、GPUStack、Drupal ×2、Gitea、GitLab、WordPress ×2、TeamCity ×2、Apache Axis、Apache Roller、GeoServer ×2、Starlette、Vite、Puppet Enterprise、JFrog Artifactory、FortiMail、Zimbra、GNU InetUtils、LiteSpeed cPanel 插件、vCenter、WSO2、Plex ×2、Barracuda ESG、Rejetto HFS、Adobe Commerce/Magento、IBM Aspera Faspex、N-able MailAssure、OpenSSH 等。当前合计 **66 条记录 / 147 个 pocs 变体 / 138 个钉 commit 的上游仓库**（clean 107 · review 10 · blocked 30）。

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

- [x] **M0** 骨架：schema、catalog 加载/校验、`find/show/validate/new`、种子记录
- [x] **M1** 检索与指纹：FTS5+CJK、可选向量 RRF、目录/URL 指纹、`run --dry` / 运行日志 / 断言
- [x] **M1+** 本地 Web UI：`b2l web`（检索 / 过滤 / 详情 / 命令复制 / 指纹匹配 / 暗色与窄屏适配，离线零新依赖）
- [x] **M2 上半** 采集流水线（`b2l ingest`：discover / clone / scan / report / fetch，lock 钉 commit）+ 首批 S 级 4 条真实 recipe：
  - `CVE-2025-55182` React2Shell → `rsc-rce`（nuclei 模板 / assetnote / msanft 改编，含无害侧信道 probe 与 next@15.1.0 lab）
  - `CVE-2025-29927` Next.js middleware 绕过 → `middleware-bypass`（多版本头值轮试，含 next@14.2.24 lab）
  - `CVE-2026-109618` PHP2Shell → `session-lfi`（链 A，改编自 ikow，MIT）与 `modphp-oom`（链 D，vendored 0xgh057r3c0n，MIT），共享 php:8.4.26-apache lab
  - 新增 `CVE-2026-109619`（FPM 残留态 UAF，记录入库，暂无公开免费 recipe）
- [x] **M2 扩展** 2026 年大洞批量收录：新增 `pocs` 收藏层（schema / 索引 / `show` / Web UI 渲染 `poc×N` 与「上游 PoC 收藏」面板），22 条 2026 CVE + 60+ 个变体入库（Copy Fail、cPanel 41940、Tomcat 34486、ChromaDB 45829、Netlogon 41089、ColdFusion 48282、vCenter 59310、MONAI Label 133968 等，见上）
- [~] **M2 下半（进行中，策略调整）** 当前阶段以**广泛搜集**为唯一目标：`b2l ingest harvest` 批量把 2026 大洞（CISA KEV 的 `CVE-2026-*` 251 条、月度必修清单等）收进 `pocs` 层。**lab 验收 / recipe 精校 / 跑通验证暂缓**——先广撒网，跑通问题后置；已有 4 条 recipe 的 lab 文件保留，`verified.lab` 一律保持 false。
- [ ] **之后** 搜集够了再回头：从热门 `pocs` 里挑条目整理成可执行 recipe、写 lab、置 `verified`、接 CI
- [ ] **M3** pi 联调 + 模拟赛演练（造变体题测从拿到题到出 flag 的耗时）
