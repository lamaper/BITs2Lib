# AGENTS.md — 给 pi / 编码智能体的 CTF 作业手册

你在一个 CTF 赛场里，负责用本仓库（BITs2Lib）快速把题目里的 n-day 变体打成 flag。
本仓库自带 CLI `b2l`（已 `uv sync` 安装）。**所有 b2l 命令加 `--json` 输出纯 JSON，优先用它解析。**

## 铁律

1. **先指纹，后检索。** 手里有题目源码目录或可访问 URL，第一件事是 `b2l fp <dir|url> --json`；没有线索才用 `b2l find`。
2. **先读前置条件再动手。** `b2l show <id> --json` 里的 `precondition`（auth / oob / need）与 `affects` 必须逐条对照目标，不满足就换候选或找链上补洞。记录里有两类 exp：`recipes`（已整理为可执行 recipe，可 `b2l run`）与 `pocs`（上游收藏的原始变体，钉了 commit、带 `verdict`/`entry`/`local`，**只读不直接跑**；`verdict=blocked` 的禁止在宿主机执行；需要时把源码读出来写成新的 recipe 变体）。**`pocs[].local`（`pocs/<owner>__<repo>/`）就是随仓库入仓的真实 PoC 代码，离线可直接 Read / grep，不依赖 GitHub 或 `upstream/`；源码太大被过滤时再从本机 `upstream/pocs/`（若存在）看完整克隆。**
3. **第一次打一律 `--dry`。** 看 `argv` 与 `env` 确认参数无误，再去掉 `--dry`。
4. **先用 probe，再谈 exploit。** `recipe.verified.lab=false` 的 recipe 视为"未验证草稿"，不要把它当唯一依据；可以自己读靶场/上游仓库现场改写。
5. **不原地改已验证 recipe。** 赛中适配：在 `runs/` 外新建变体（`b2l new <CVE> --class ... --recipe <变体名>` 或复制 recipe 目录改名），把新参数、新 payload 写进新 recipe 或 `notes.md`。
6. **每个方向 10 分钟时间盒。** 无进展就 `b2l find` 换关键词 / 换 `goal` / 换 `cls`，并记录卡点。
7. **失败必须回查。** 每次 `b2l run` 都会写 `runs/<ts>-<cve>-<recipe>.json`；把它的路径喂给 `b2l find --response runs/xxx.json --json`，用真实响应/报错去检索相似漏洞。

## 标准解题流程

```bash
b2l fp ./src --json                     # 1. 源码指纹：看 candidates[].matched，confidence 越高越优先
b2l fp http://TARGET --json             #    或在线指纹（header / body 标记）
b2l find "关键词 症状" --no-auth --no-oob --json   # 2. 症状检索（可加 --cls --goal --tag --auth --oob）
b2l show CVE-XXXX-XXXXX --json          # 3. 核对 precondition / affects / recipes / notes
b2l run CVE-XXXX-XXXXX -r <recipe> -t http://TARGET --dry --json   # 4. 看计划
b2l run CVE-XXXX-XXXXX -r <recipe> -t http://TARGET --json         # 5. 执行；结果含 success / stdout / log_file
b2l find --response runs/xxx.json --json                           # 6. 失败回查
```

## recipe 运行时契约

- 入口脚本通过环境变量拿参数：`B2L_TARGET`，以及每个 var 对应的 `B2L_<NAME>`（大写，如 `B2L_CMD`、`B2L_PATH`）。
- 证据写到 stdout；`recipe.yaml` 的 `expected_regex` 会匹配 stdout+stderr 判定 `success`；未定义时以退出码 0 为准。
- 运行日志固定写入 `runs/`（不入库）。`--dry` 不发任何请求。
- `b2l lab up/down/ps/logs <CVE> [-r recipe]` 驱动 recipe 目录下的 `lab/docker-compose.yml`（本机无 docker 时不要调用）。

## 检索语义

- 词法：SQLite FTS5 BM25 + 中文 bigram；对 CVE 号、别名、报错 token、扩展名、中文症状都有效。
- 向量：仅当 `index` 里有向量且本地 embedding 服务可达（`B2L_EMBED_BASE_URL`）时启用，与词法做 RRF 融合；服务不可达会自动降级为词法，不要因此卡住。
- 过滤：`--cls` 前缀匹配（`rce` 命中 `rce/deserialization`）；`--no-auth` / `--no-oob` 优先用，赛场上免认证免外带的洞最值钱。
- 索引：`index/` 是生成物，catalog 变化后首次检索自动重建，无需手动 `index build`。
- `b2l web` / `b2l tui` 是给人类队友的入口（同一套 `views.py` 逻辑），你不需要启动或调用它们；人类可能同时在 Web UI 里查同一个库。

## 赛中新发现怎么沉淀

```bash
b2l new CVE-2026-12345 --cls rce/deserialization --goal rce --title "…" --recipe my-variant
# 填 catalog/vulns/<year>/<CVE>.yml 与 catalog/recipes/<year>/<CVE>/<name>/{recipe.yaml,exploit.py,notes.md}
b2l validate
```

- 新写 recipe 必须：`--dry` 通过、至少一次真实 `b2l run` 成功、`notes.md` 写清"指纹依据 / 前置条件核对 / 踩坑"。
- 只有 CI 在 lab 里取到 flag 才能把 `verified.lab` 改成 `true` 并记录 `commit`/`date`。
- 不确定的细节宁可写进 `notes.md` 标 TODO，也不要编造版本号或链接。

## 禁区

- 不提交 `index/`、`runs/`、`.venv/`（已在 `.gitignore`）。
- 不在宿主机直接 `pip install` / 运行来源不明的 PoC；一律先在 recipe 的 `lab/` 或容器里跑。
- 不把真实 flag 写进 catalog（写进 `runs/` 的日志即可）。
