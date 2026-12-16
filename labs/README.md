# labs

靶场分两级：

1. **recipe 自带（首选）**：`catalog/recipes/<year>/<CVE>/<recipe>/lab/docker-compose.yml`
   —— 与 recipe 同生命周期，`b2l lab up <CVE> -r <recipe>` 直接驱动，CI 用它在断网容器里验收 `verified.lab`。
2. **跨 recipe 共享**：`labs/<CVE>/docker-compose.yml`
   —— 一个 CVE 有多条链共用同一靶机时放这里。

约定：

- 镜像必须钉版本（digest 或精确 tag），lab 内注入本地 flag（如 `FLAG_LOCAL=flag{test_...}`），CI 断言该值。
- 断网运行：需要出网的利用链在 recipe 的 `needs` 里声明（如 `network-egress`），CI 默认关闭外网。
- 来自 Vulhub 等上游的 compose 请注明来源与许可。
