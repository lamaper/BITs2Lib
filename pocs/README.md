# pocs/ — 入仓的真实 PoC 代码（vendored）

这个目录是 `catalog/` 里 `pocs[]` 指向的**真实上游代码**，由 `b2l ingest vendor` 从本机的
`upstream/pocs/` 浅克隆过滤复制而来，随 git 仓库走，断网/换机器也能直接读、grep、改。

## 目录与对应关系

- 目录名：`<owner>__<repo>`（与 `poc_dir_name` 一致，例如 `assetnote__react2shell-scanner`）。
- 对应记录：`catalog/vulns/<year>/<CVE>.yml` 的 `pocs[].local = "pocs/<owner>__<repo>"`。
- 出处：`ingest/lock.json` 的 `pocs.<owner>/<repo>`：
  - `url` / `commit`：钉死的上游地址与完整 commit；
  - `vendored = {path, files, bytes, skipped}`：入仓统计；
  - 记录里还有 `stars` / `license` / `verdict` / `entry`。

## 过滤规则（`src/bits2lib/ingest/vendor.py`）

- 跳过：`.git`、`.github`、`node_modules`、`vendor`、`target`、`build`、`dist`、`out`、`__pycache__`、
  `.venv`、`site-packages`、`images` / `img` / `screenshots` 等依赖、构建、缓存与图片目录；
- 跳过：二进制与压缩包（jar/war/class/exe/dll/so/zip/tar/gz/7z/png/jpg/pdf/pyc…）、lock 文件、
  符号链接、单文件 > 200KB；文件名含 `secretkey` / `private_key` / `id_rsa` / `.pem` 等片段的
  密钥字典与私钥也跳过（避免把真实凭据带进仓库，也避开 GitHub push protection 误报）；
- 每仓库预算 1MB，按优先级选：根目录文件（README/LICENSE/入口脚本）> 路径含
  `exploit/poc/payload/rce/attack/gadget/shell/vuln/cve/exp/scan/detect/bypass/run` 等关键词 >
  代码/文档扩展名 > 其余；预算满后跳过剩余文件（计入 `skipped`）。

> 完整克隆（约 2.0GB 工作树 / 3.5GB 含 .git）仍在本地 `upstream/pocs/`，**不入库**（`.gitignore`）。
> 想给某条记录补全更多文件：`b2l ingest vendor --cve CVE-2025-55182`（或 `--repo owner/repo`），
> 或调大 `--budget-bytes` / `--max-file-bytes` 后重跑 `b2l ingest vendor`。

## 许可与安全

- 上游自带 `LICENSE` / `NOTICE` 会随根目录优先级一起保留；上游未声明许可的代码仅作团队内部参考，
  不要二次分发。
- 这里是**研究用 PoC**，不是可执行 recipe：部分被静态扫描标为 `verdict=blocked`（带持久化、反连、
  二进制等特征），**禁止在宿主机直接运行**，只在授权的比赛靶机 / 隔离环境里阅读与改写。
- 更新的 commit / 新仓库请走 `b2l ingest harvest` / `clone`（写 `ingest/lock.json`），再
  `b2l ingest vendor` 重新入仓，不要手改这里的文件。
