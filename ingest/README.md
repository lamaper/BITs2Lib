# ingest — 采集流水线（M2）

目标：把公开 PoC 语料自动化地变成 **可检索、可判定、可执行、可验证** 的 catalog 记录。

## 已实现（`b2l ingest`）

```bash
b2l ingest harvest --file list.txt --clone 2 --top 8 --meta-file meta.json   # 批量：搜索→克隆→扫描→写入/合并 pocs（主命令）
b2l ingest discover CVE-2025-55182 --top 12 --clone 4   # GitHub 仓库搜索 → upstream/candidates/<CVE>.json + 浅克隆前 N 个
b2l ingest clone owner/repo                             # 克隆/更新单个仓库（钉 commit 进 ingest/lock.json）
b2l ingest fetch [source-id ...]                        # 拉取 sources.yaml 里 kind=git 的源到 upstream/sources/<id>
b2l ingest scan [--json]                                # 静态安全扫描（任何 upsteam 仓库）
b2l ingest report [CVE] [--json]                        # 候选汇总：star / 许可 / commit / 扫描 verdict
b2l ingest sources                                      # 源清单 + 锁定 commit
b2l ingest vendor [--cve CVE ...] [--repo owner/repo ...] [--dry-run]  # 过滤后复制进仓库 pocs/（真实代码离线可用），写 pocs[].local
```

**真实代码入仓（vendor）**：`upstream/` 不入库，`pocs[]` 原本只有链接与 commit；`b2l ingest vendor` 把已克隆仓库过滤后复制到 `pocs/<owner>__<repo>/`（跳过 .git / 依赖 / 二进制 / 图片 / lock / 单文件 >200KB；每仓库 1MB 预算，根文件 → 关键词 → 代码/文档 优先级），并更新 `ingest/lock.json` 的 `pocs.<repo>.vendored` 与每条记录 `pocs[].local`。全量运行会清掉不再被引用的旧目录；`--dry-run` 只统计。详见 `pocs/README.md`。

**当前阶段（广泛搜集期）的节奏**：先用 `harvest` 把 2026 大洞（CISA KEV 251 条 CVE-2026-*、月度必修清单等）批量入库成 `pocs` 收藏层；**不做 lab 验收、不赶着整理 recipe**——能否跑通、如何精校留到搜集完成后再做。`verified.lab` 字段保持 false 即可，`validate` 的未验证告警是预期噪音。
- 选源口径示例：CISA KEV JSON（`known_exploited_vulnerabilities.json`，2026 年 `dateAdded` 的 `CVE-2026-*` 条目）→ 自动生成 `--meta-file`（title 取 `vulnerabilityName`，notes 记 `dateAdded`/勒索标记/`requiredAction`）→ 按 CVE 列表 harvest。
- `harvest` 写入规则：新 CVE → 自动记录（`class`/`goal` 由仓库描述关键词启发式推断，`tags` 含 `auto-collected`，notes 标注待人工精校）；已存在 → 只按 repo 合并/更新 `pocs`（保留人工 note），不动标题/notes/recipes。
- 限流：无 token 时 GitHub 搜索 10 次/分钟 → `--sleep 6.5`；403/429 时自动等 65s 重试一次。有 `GITHUB_TOKEN` 可把 `--sleep` 降到 2.2s（30 次/分钟）。

- 代码：`src/bits2lib/ingest/{manifest,fetch,scan,harvest,vendor,cli}.py`；锁定文件 `ingest/lock.json`（入库），`upstream/` 不入库，过滤后的真实 PoC 代码入仓 `pocs/`。
- 安全扫描规则（`scan.py`）：`eval/exec + 解码`（eval.decode，high）、反连（/dev/tcp、bash -i、nc -e、pty.spawn）、挖矿（stratum/xmrig）、持久化（authorized_keys、crontab、rc.local、注册表 Run）、破坏性命令、恶意 install hook（package.json postinstall / setup.py 里 os.system、urlopen）、超长编码 blob（medium/low）、硬编码端点（info）、二进制/压缩文件（high，禁止宿主机执行）；`.md/.rst/.txt` 里描述的利用手法自动降级为 low，避免文档误报。Verdict：有 high → `blocked`，有 medium → `review`，否则 `clean`。
- 已实测本轮结果见 README「采集流水线」一节。`upstream/adhoc/` 放单文件拉取（如 nuclei 模板原文），同样不入库。

## 设计目标（尚未编码的部分：归一化 / 聚类 / 沙箱验收）

## 流水线

```
抓取 → 归一化 → 按 CVE 聚类去重 → 打分 → 静态安全扫描 → 沙箱（断网容器）验收 → 人工过 S 级 → catalog/
```

1. **抓取**：git 源 shallow clone 并按 commit 钉版本（`upstream/`，不入索引）；API 源按配额缓存到 `ingest/cache/`（gitignore）。
2. **归一化**：每个源一个 adapter，输出统一的 `RawPoC {source, url, commit, cve, files, text, lang, stars, fetched_at}`。
3. **聚类去重**：按 CVE 聚合多份 PoC；同一 CVE 保留多个"变体"（不同框架/路由/依赖），并标记推荐变体（有 README、有 runnable 脚本、有靶场、近期更新）。
4. **打分**：
   - CTF 价值：免认证 → 单/少量请求 → 无需 OOB → 直接 RCE/任意文件读（S 级）；
   - 质量：有可运行代码、有复现说明、有 lab、star/更新时间；
   - 可适配性：参数化程度高、硬编码少。
5. **安全扫描（强制）**：混淆/加密块、`eval/exec` 动态执行、异常外连地址、挖矿/后门依赖、可疑二进制。命中即隔离，仅保留元数据。
6. **沙箱验收**：在**断网容器**里对其对应 lab 跑 recipe，自动断言 flag 正则；通过后写 `verified.lab: true` + `commit`/`date`。
7. **人工复核**：只有 S 级与准备改 `verified` 的条目需要人过一遍；B 级只留元数据。

## 分档标准（写入记录 `tags` 与检索默认权重）

| 档 | 条件 | 处理 |
|----|------|------|
| S | auth=none, oob=none, ≤3 请求, goal ∈ {rce, file_read} | 必须精校 + lab + CI 验收 |
| A | 需登录 / 需一个 gadget 条件 / 需 OOB / 只是链上一步 | 可执行 recipe 或明确链上定位 |
| B | 仅描述或不可复现 | 只进元数据，不进默认检索结果（可加 tag: b-tier） |

## 上游安全须知

- 公开 PoC 仓库是真实供应链风险：硬编码回连、混淆代码、恶意 `setup.py`/npm postinstall 都出现过。
- 不在宿主机执行任何上游代码或安装其依赖；只在 `lab/` 的隔离容器里跑。
- 每个上游记录来源 URL、commit、LICENSE；再分发前复核许可。
