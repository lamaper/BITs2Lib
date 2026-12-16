# ingest — 采集流水线（M2）

目标：把公开 PoC 语料自动化地变成 **可检索、可判定、可执行、可验证** 的 catalog 记录。
当前仓库只有源清单（`sources.yaml`）与这份设计；fetcher 实现在 M2 补齐（`src/bits2lib/ingest/` 或独立脚本）。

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
