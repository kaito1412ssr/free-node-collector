# 公共免费节点采集器

这个独立目录从获准公开转载的 HTTPS 订阅收集节点。它清洗、去重后，用 sing-box 逐条尝试通过该节点访问你指定的 HTTPS 健康检查地址。通过者进入 `output/alive.txt` 和 `output/alive_b64.txt`。两份文件包含相同的节点，第二份用 Base64 编码。

支持使用 TLS 或 REALITY 的 VLESS（TCP、WebSocket、gRPC）和 `hy2://`、`hysteria2://`。采集器按协议、主机和端口去重，保留首条记录的原始认证字段和连接参数。IPv4 主机每个 `/24` 网段最多保留两条候选。VLESS 的额外加密、Hysteria2 证书固定和端口跳跃暂未纳入测活范围。

节点备注里的空格和制表符会规范化并编码。检查返回 `204` 后，采集器再经同一节点请求 Cloudflare Trace，最多等待 4 秒。查到出口国家时，备注会显示 `[JP] |JP| 原备注` 这样的前缀，便于 P2 优先识别实测出口。查询失败时仍保留测活结果和规范化后的原备注。

## 本地验证

需要 Node.js 24。合成测试无需网络、真实订阅或 sing-box。

```powershell
node --test collector.test.mjs
```

实际采集还需在运行机安装 sing-box 和 curl。在当前目录配置下表中的来源、检查地址和可选的 `SING_BOX_BIN`，运行 `node collector.mjs`。健康检查地址应由你控制或明确允许这种流量，并稳定返回 `204`。每条候选生成仅含一个出站的临时配置，先用 `sing-box check` 检查，再经本机 SOCKS 端口发起 HTTPS 请求。每条探测结束后退出进程并清理配置。单条验证可运行 `node probe.mjs`，通过标准输入提供一条已获准测试的节点，结果只显示 `PROBE_OK` 或 `PROBE_FAILED`。

## 建独立仓库和回填 P2

1. 新建独立 GitHub 仓库，将本目录的**内容**放在仓库根目录，包含 `.github/` 和 `.gitignore`。提交前逐项检查版本控制里只有采集代码、测试与文档，再按 GitHub 新仓库页面给出的指引提交并推送。
2. 打开独立仓库的 **Settings → Secrets and variables → Actions → Variables**，填写下表。公开来源及检查地址请使用可公开访问的配置。
3. 打开 **Actions → Collect and check public nodes → Run workflow**。工作流每 6 小时也会运行一次。先在运行记录下载 `public-node-subscriptions`，核对文件只包含获准转载的公开节点。
4. 需要稳定订阅地址时，在独立仓库的 **Settings → Pages** 将来源设为 **GitHub Actions**，再设置 `PUBLISH_PUBLIC_OUTPUTS=true`。默认分支的成功工作流会更新 Pages。站点根目录下的 `alive.txt` 或 `alive_b64.txt` 可作为稳定 HTTPS 来源。也可以将下载的文件发布在自己控制的 HTTPS 静态站。
5. 在 P2 后台加载来源配置，在 **P2 订阅来源 → 公共免费节点源** 填入其中一个文件地址并开启公共源。P2 每次最多使用 4 个来源，已有可下发的受管节点时优先下发受管节点。用户的来源、地区和质量规则继续生效。

| 变量 | 内容 |
| --- | --- |
| `PUBLIC_SOURCE_URLS` | 1 至 8 个获准公开转载的 HTTPS 地址，每行一个 |
| `PUBLIC_PROBE_URL` | 获准用于探测且稳定返回 `204` 的 HTTPS 地址 |
| `SING_BOX_VERSION` | 从 sing-box 官方发行页选择的 Linux amd64 稳定版本号，不带 `v` |
| `SING_BOX_SHA256` | 对应 Linux amd64 压缩包的可信 SHA-256，校验成功后才解包 |
| `PUBLISH_PUBLIC_OUTPUTS` | 可选，显式设为 `true` 才启用独立仓库的 Pages 发布 |
| `SING_BOX_BIN` | 本地可指定 sing-box 可执行文件，工作流会自动设置 |

来源支持纯文本和 Base64，单源读取上限 5 秒及 1 MiB。最多检查 200 条，每批最多同时检查 4 条。所有源均读取失败时，本轮结束并保留上次成功发布的文件。若来源读取成功、当轮没有节点通过，工作流产出两个空文件。

公开文件包含供连接使用的公开节点认证参数。只使用明确允许转载的上游，生产密钥、私人订阅、后台备份和本地配置均应留在各自的存储位置。使用来源前须确认其使用条件与流量许可。

## 上游订阅许可

本部署使用 `0xRadikal/Free-v2ray-Configs` 和 `Au1rxx/free-vpn-subscriptions` 的公开订阅。两项来源使用相同的 MIT 条款，以下许可随订阅文件发布。

```text
MIT License

Copyright (c) 2026 0xRadikal
Copyright (c) 2026 Au1rxx

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
