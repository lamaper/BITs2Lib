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
| `b2l ingest vendor [--cve CVE]... [--repo owner/repo]... [--dry-run]` | 把已克隆的 PoC **过滤后复制进仓库** `pocs/<owner>__<repo>/`（真实代码随仓库离线可用），并写 `pocs[].local` 与 lock 的 `vendored` |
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
pocs/<owner>__<repo>/               # 入仓的真实 PoC 代码（ingest vendor 从 upstream 过滤复制，离线可读；见 pocs/README.md）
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
| `pocs` | 上游收藏的原始 PoC 变体（钉 `commit`、`entry` 入口猜测、`verdict` 静态扫描结论、`stars`、`license`、`note`、`local` = 仓库内 vendored 真实代码目录 `pocs/<owner>__<repo>`）；一个 CVE 可挂多个 exp，尚未整理成 recipe |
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

`upstream/`（克隆的完整上游源码，≈2GB 工作树）与 `ingest/cache/` 不入库；**过滤后的真实 PoC 代码入仓在 `pocs/<owner>__<repo>/`**，入库存 `ingest/lock.json`（url + commit + 许可 + star + vendored 统计）与 `upstream/candidates/<CVE>.json` 的发现记录。已实现的流程：

```bash
b2l ingest harvest --file 2026_kev.txt --clone 2 --top 8 --meta-file meta.json   # 批量采集（推荐入口）
b2l ingest discover CVE-2025-55182 --top 12 --clone 4   # 单 CVE：GitHub 仓库搜索 → 候选表 + 克隆前 4 个（钉 commit）
b2l ingest clone tani2shell/php2shell-lab               # 补一个指定仓库
b2l ingest scan                                         # 静态安全扫描（混淆 eval、反连、挖矿、持久化、恶意 install hook、二进制…）
b2l ingest report                                       # 一页看清每个 CVE 有哪些候选、哪些已克隆、扫描结论
b2l ingest vendor [--cve CVE ...] [--dry-run]           # 把 upstream 克隆过滤复制进仓库 pocs/（真实代码随仓库走）
```

- `harvest` 是**广泛搜集期**的主命令：不做 lab 验收、不整理 recipe。新 CVE 自动建记录（标题/分类/标签由 `--meta-file` 或仓库描述启发式推断，标 `auto-collected`，notes 写明「待人工精校」）；已有记录只按 repo 合并/更新 `pocs`，不动人工字段。GitHub 搜索无 token 限 10 次/分钟，`--sleep`（默认 6.5s）自动控速，遇 403/429 会等 65s 重试。
- `--meta-file` 是可选 JSON：`{CVE: {title, cls, goal, tags, notes, auth, oob, need, references, ...}}`。带上 title/class/goal/notes 时记录会写明「人工整理元数据 + harvest 自动搜集 pocs」，否则标「自动收录、待人工精校」；`auth/oob/need` 可覆盖 precondition（不填时 auth 默认 none，priv_esc 默认 user）。

- 扫描 verdict：`blocked`（有 high：禁止在宿主机运行，只能人工审阅其源码）/ `review`（有 medium：需人过目）/ `clean`。本轮实测：`ejpir/CVE-2025-55182-research`、`9bie/php2shell-bypass-aslr-exp` 为 blocked（前者演示脚本里写了持久化代码，后者带 php 源码压缩包和二进制 dump），`ikow/php2shell-poc`、`tani2shell/php2shell-lab` 为 review，其余 clean。
- 归一化 / 聚类打分 / 断网沙箱自动验收仍是 `ingest/README.md` 里的设计目标，尚未全部编码；本轮的 S 级条目是「机器发现 + 人工精校」入库的。

### 本地真实 PoC 代码（`pocs/`，2026-12-17）

之前 `pocs[]` 只存 repo / url / commit，`upstream/` 又被 gitignore——换机器或赛场断网时只有链接、没有代码。现在 `b2l ingest vendor` 把已克隆的上游仓库**过滤后复制进仓库** `pocs/<owner>__<repo>/`：

- **429/430 个锁定仓库已入仓：6201 个文件、33.3 MB**（唯一空仓库 `arpit-bansal15/cve-2026-48282-pentest-lab` 只有无法入选的二进制/大文件）。270 条记录的 `pocs[].local` 已写入 `pocs/<owner>__<repo>`，`b2l show`、`b2l show --json` 与 Web 详情都会显示，断网可直接 `grep` / Read。
- 过滤规则（`src/bits2lib/ingest/vendor.py`）：跳过 `.git`、`node_modules`/`vendor`/`target`/`build`/`dist` 等依赖与构建目录、二进制/压缩包/图片/字体、lock 文件、单文件 >200KB；每仓库预算 1MB，按「根目录文件 > 路径含 exploit/poc/rce 等关键词 > 代码/文档扩展名 > 其余」优先级选，满了跳过。完整工作树（约 2.0GB，含 .git 3.5GB）仍在本机 `upstream/pocs/`（gitignore），需要更大范围时可 `b2l ingest vendor --cve <CVE>` 或调大 `--budget-bytes` / `--max-file-bytes` 重跑。
- 出处与许可：commit 钉在 `ingest/lock.json`（`pocs.<repo>.vendored = {path, files, bytes, skipped}`）；上游自带的 LICENSE / NOTICE 会随根目录文件优先入仓；上游未声明许可的代码仅作内部参考，见 `pocs/README.md`。

### 2026 年大洞批量收录（2026-12-16）

`b2l ingest discover --clone` 批量跑了 24 个 2026 CVE，对命中的 22 个建了记录（共 60+ 个 `pocs` 变体，全部浅克隆 + 静态扫描 + 钉 commit）；Flowise `CVE-2026-46442`、NextChat `CVE-2026-7644` 在 GitHub 搜索为 0 结果暂未入库。

- **Linux/虚拟化 pwn**：`CVE-2026-31431` Copy Fail、`CVE-2026-43284` Dirty Frag、`CVE-2026-46300` Fragnesia、`CVE-2026-80521` AF_UNIX GC 容器逃逸、`CVE-2026-99999` PwnEscape（KVM guest→host）
- **Web/中间件**：`CVE-2026-41940` cPanel & WHM 认证绕过（cpanel2shell）、`CVE-2026-34486` Tomcat Tribes、`CVE-2026-34197` ActiveMQ Jolokia、`CVE-2026-33032` Nginx-UI、`CVE-2026-39363` Vite 任意文件读、`CVE-2026-33453` Camel camel-coap、`CVE-2026-42779` Apache MINA 反序列化、`CVE-2026-42945` NGINX Rift、`CVE-2026-21440` AdonisJS、`CVE-2026-45659` SharePoint WS-Fed
- **AI 组件**：`CVE-2026-45829` ChromaDB ChromaToast、`CVE-2026-42208` LiteLLM Proxy SQLi、`CVE-2026-133968` MONAI Label（KEV）
- **企业/Windows**：`CVE-2026-41089` Netlogon LongLogon、`CVE-2026-48282` ColdFusion（CVSS 10，KEV）、`CVE-2026-59310` vCenter Syslog（KEV）、`CVE-2026-93616` Check Point Management Server（KEV）
- 已有记录也补了 `pocs`：`CVE-2025-55182`（4）、`CVE-2025-29927`（2）、`CVE-2026-109618`（8）、`CVE-2026-109619`（5）

> `pocs` 里的 `verdict=blocked` 很多是内核/逃逸/反连类 PoC 的正常特征（带二进制、`/dev/tcp`、写 `authorized_keys` 等），语义是「别在宿主机直接跑，先人工审阅」；kernel LPE 类不提供可被 `b2l run` 在运行者本机自动执行的 recipe。

**批量 harvest 两轮（2026-12-16 晚）**：用 `b2l ingest harvest --file … --clone 2 --meta-file kev_meta.json`，从 CISA KEV 的 251 条 `CVE-2026-*` 里挑 CTF 相关的 web / AI / 企业软件条目，自动收录 **40 个**（全部 0 error，均生成自动记录，`auto-collected` 标签，KEV 的 title/日期/requiredAction 写进 notes）：Langflow ×3、LiteLLM ×2、Marimo、Metabase、MLflow、Kestra、GPUStack、Drupal ×2、Gitea、GitLab、WordPress ×2、TeamCity ×2、Apache Axis、Apache Roller、GeoServer ×2、Starlette、Vite、Puppet Enterprise、JFrog Artifactory、FortiMail、Zimbra、GNU InetUtils、LiteSpeed cPanel 插件、vCenter、WSO2、Plex ×2、Barracuda ESG、Rejetto HFS、Adobe Commerce/Magento、IBM Aspera Faspex、N-able MailAssure、OpenSSH 等。

### 经典常考老洞清单（118 条，人工整理 + harvest）

按「框架/组件的考点就那么几个」人工整理了 118 个经典老洞（每条手写 title / class / goal / tags / 考点备注，`classic` 标签），分两批 harvest（第一批 `--clone 2`，第二批 `--clone 1`），**118/118 建记录、0 error**；其中 110 条带 pocs（共 170+ 个变体），8 条因 GitHub 按 CVE 号搜不到仓库或克隆失败暂时 0 pocs（`CVE-2018-1000130`、`CVE-2018-1260`、`CVE-2021-21351`、`CVE-2024-21216`、`CVE-2024-23636`、`CVE-2025-27818`、`CVE-2026-24781`、`CVE-2026-43997`，待换关键词补）。vm2 另用关键词搜到「通用逃逸合集」仓库（`rvzsec/VM2-Exploit`、`jakabakos/vm2-sandbox-escape-exploits`）挂到了 37466 / 29199 / 22709。

- **Spring / Java 生态（49）**：Spring4Shell 22965 · Spring Cloud Gateway 22947 · Spring Messaging 2018-1270 · Spring Data REST 2017-8046 · Spring Data Commons 2018-1273 · Spring Cloud Function 22963 · Spring WebFlow 2017-4971 · Spring Security OAuth2 2018-1260 · Log4Shell 44228 · Fastjson 2017-18349 / 25845 · Shiro-550 2016-4437 / Shiro-721 2019-12422 · Struts2 S2-016/045/052/057/061/062 · WebLogic 2015-4852 / 2017-10271 / 2018-2628 / 2019-2725 / 2020-14882 / 2024-21216 · Tomcat Ghostcat 2020-1938 / PUT 2017-12615 / 2025-24813 · JBoss 2017-12149 · Dubbo 2019-17564 · Confluence 2021-26084 / 2022-26134 / 2023-22527 · Jenkins 2016-0792 / 2018-1000861 / 2019-1003000 / 2024-23897 · SnakeYAML 2022-1471 · XStream 2020-26217 / 2021-21351 · Jackson 2017-7525 · Solr 2019-17558 · Druid 2021-25646 · ActiveMQ 2016-3088 / 2023-46604 · RocketMQ 2023-33246 · Flink 2020-17519 · SOFARPC 2024-23636 · Jolokia 2018-1000130 · Kafka Connect 2025-27818
- **PHP（11）**：PHP-CGI 2012-1823 / 2024-4577 · PHP-FPM 2019-11043 · Laravel 2018-15133 / 2021-3129 / 2025-54068 · Drupalgeddon2 2018-7600 · phpMyAdmin 2018-12613 · PHPUnit 2017-9841 · Cacti 2022-46169 · glibc iconv→PHP filter chain 2024-2961
- **Node.js（17）**：vm2 系列 10 个（2022-36067、2023-29017/29199/30547/32314/37466/37903、2026-22709/24781/43997）· node-serialize 2017-5941 · lodash 2019-10744 / 2021-23337 · EJS 2022-29078 · qs 2022-24999 · jsonwebtoken 2022-23529
- **Python / AI（6）**：Langflow 2025-3248 · Ollama 2024-37032 · Ray 2023-48022 · PyTorch 2025-32434 · Django 2021-35042 / 2022-34265
- **Web 服务器 / 中间件 / DB / DevOps / OS（35）**：Apache httpd 2021-41773 / 42013 · Nginx 2017-7529 / 2021-23017 · Grafana 2021-43798 / 2024-9264 · GitLab 2021-22205 / 2023-7028 · Redis 2022-0543 · PostgreSQL 2019-9193 · Elasticsearch 2015-1427 · runc 2019-5736 / 2024-21626 · cgroup 2022-0492 · K8s 2018-1002105 · F5 2020-5902 / 2022-1388 · Nacos 2021-29441 · Jira 2019-11581 · Zerologon 2020-1472 · PrintNightmare 2021-34527 · BlueKeep 2019-0708 · EternalBlue 2017-0144 · ProxyLogon 2021-26855 · ProxyShell 2021-34473 · vCenter 2021-21972 / 22005 · Citrix 2019-19781 · Webmin 2019-15107 · DirtyCOW 2016-5195 · DirtyPipe 2022-0847 · PwnKit 2021-4034 · sudo 2019-14287 / 2021-3156 · OverlayFS 2023-0386

### 框架类 / 好改写专题（108 条，2026-12-17）

针对「框架自带入口、默认暴露、payload 换个目标/命令就能改写」的洞，人工整理了 **108 条**（统一打 `framework` 标签，notes 写成「机制 / 入口 / 改写点 / 修复版本」四段，AI 可直接照着改）：

- **Java / Spring 生态（44）**：Spring Security OAuth2 `2016-4977`、Spring MVC `2018-1271`、Spring Data MongoDB `2022-22980`、Spring WebMvc.fn `2024-38816` / `2024-38819`、Spring Cloud Config `2020-5405` / `2020-5410`、Workspace ONE Freemarker `2022-22954`、Text4Shell `2022-42889`、Tika `2018-1335`、OFBiz ×4（`2020-9496` / `2021-26295` / `2023-49070` / `2023-51467`）、Velocity `2020-13936`、MyBatis `2020-26945`、Bitbucket `2022-36804`、Nexus ×3（`2019-7238` / `2020-10199` / `2020-10204`）、Openfire `2023-32315`、Unomi `2020-13942`、Log4j 1.2 `2019-17571`、Groovy `2015-3253`、Jenkins CLI `2017-1000353`、Solr `2019-0193` / `2017-12629`、Jackson `2019-12384`、XStream `2021-39144`、Dubbo `2021-25641` / `2021-43297`、Shiro 绕过 ×3（`2020-1957` / `2020-13933` / `2020-17523`）、Struts2 `2011-3923` / `2016-3081` / `2024-53677`、H2 ×2（`2021-42392` / `2022-23221`）、WebLogic ×3（`2018-2894` / `2020-2551` / `2021-2394`）、Confluence `2019-3396`、TeamCity `2024-27198`
- **PHP（10）**：ThinkPHP `2018-20062` / `2019-9082`、Laravel `2024-52301`、Symfony `2024-50340` / `2026-46626`、Joomla `2015-8562` / `2023-23752`、Drupal `2019-6340`、phpMyAdmin `2016-5734`、Zabbix `2022-23131`
- **Python（15）**：Django `2019-14234` / `2020-9402` / `2020-7471` / `2025-64459`、Jinja2 `2024-56326` / `2024-56201` / `2025-27516`、Gradio `2024-1561`、aiohttp `2024-23334`、PyYAML `2020-14343`、Pillow `2023-50447`、Superset ×2、Airflow `2020-11978` / `2020-11981`
- **Node（22）**：Handlebars ×3（`2019-19919` / `2021-23369` / `2021-23383`）、node-tar ×2、jQuery File Upload `2018-9206`、jQuery XSS ×2、Express `2024-29041` / `2024-43796`、path-to-regexp `2024-45296`、body-parser `2024-45590`、serialize-javascript `2020-7660`、flat `2020-36632`、minimist `2021-44906`、Next.js `2024-34351` / `2024-46982`、express-fileupload `2020-7699`、ws `2024-37890`、semver `2022-25883`、terser `2022-25858`、Kibana `2019-7609`
- **Ruby / Rails（6）**：`2013-0156`、`2018-3760`、`2019-5418`、`2019-5420`、`2020-8163`、GitLab `2023-2825`
- **网关 / Web 服务器 / DB / Windows（11）**：httpd `2017-15715` / `2019-0211`、IIS `2017-7269` / `2015-1635`、MySQL `2016-6662` / `2012-2122`、Exchange `2020-0688` / `2022-41040` / `2022-41082`、APISIX `2022-24112`、ingress-nginx `2025-1974`

**harvest**：三批各 36 条，**108/108 建记录、0 error**；94/108 带 pocs（177 个变体）。14 条按 CVE 搜不到仓库暂为 0 pocs（`CVE-2015-3253`、`2018-1271`、`2020-26945`、`2020-36632`、`2020-5405`、`2021-32803`、`2022-25858`、`2022-25883`、`2023-50447`、`2024-29041`、`2024-37890`、`2024-43796`、`2024-45296`、`2026-46626`）。其中用关键词搜索补了 6 条：Struts2 `S2-009` / `S2-032`（`abc123info/Struts2VulsScanTools`、`Abs1n7he/Struts2scan`、`sowish/S2-032`）、Jinja2 三条（`Marven11/Fenjing`、`Jieyab89/...payload-`）、Velocity `2020-13936`（`GoSecure/template-injection-workshop`、`malworm/velocity-payload-shell`）；`CVE-2019-9082` 复用了 `2018-20062` 的 ThinkPHP 5.X 通用工具 `NS-Sp4ce/thinkphp5.XRce`。

**当前总量：292 条记录 / 485 个 `pocs` 变体 / 430 个钉 commit 的上游仓库**（verdict：clean 337 · review 33 · blocked 115；goal：rce 193 · auth_bypass 24 · file_read 22 · priv_esc 19 · other 16 · leak 12 · ssrf 6）。`validate` 0 error / 292 warning（均为自动/经典/框架记录的「未验证 lab / 无 affects 指纹」预期告警）。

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
- [x] **M2 扩展 2** 框架类 / 好改写专题 108 条（`framework` 标签，notes = 机制/入口/改写点/修复版本；harvest 三批 + 关键词补 6 条 0-poc），全库 292 条记录 / 485 pocs / 430 钉 commit 仓库
- [~] **M2 下半（进行中，策略调整）** 当前阶段以**广泛搜集**为唯一目标：`b2l ingest harvest` 批量把 2026 大洞（CISA KEV 的 `CVE-2026-*` 251 条、月度必修清单等）收进 `pocs` 层。**lab 验收 / recipe 精校 / 跑通验证暂缓**——先广撒网，跑通问题后置；已有 4 条 recipe 的 lab 文件保留，`verified.lab` 一律保持 false。
- [ ] **之后** 搜集够了再回头：从热门 `pocs` 里挑条目整理成可执行 recipe、写 lab、置 `verified`、接 CI
- [ ] **M3** pi 联调 + 模拟赛演练（造变体题测从拿到题到出 flag 的耗时）
