# 冷启动受控代理会话 — 任务书（OceanVerify 第三方复现入口可用性测试）

> 本任务书由发布方（OceanVerify 项目）编写，用于启动一个**冷启动**的 AI 智能体会话，
> 独立执行已公开发布的第三方复现入口，并如实报告结果。
>
> **重要边界（执行方须知）**：本任务的结果属于 **P3 级证据**，**不是**外部采纳，
> **不**关闭任何门禁，**不**代表工程有效性、发布者可信度或任何安全结论。
> 详见 `registry/agent-executions/PROTOCOL.md`。
> 本任务书中的所有链接均为公开、匿名可取，不含任何凭据、内部文档或实现层参数。

---

## 一、任务

验证一个**只使用公开材料**的读者，能否独立完成 OceanVerify 已发布版本的复现，
并如实报告他遇到的一切——包括失败。

这不是考试，没有预期答案。四种结论都有效：

| 结论 | 含义 |
|---|---|
| `MATCH` | 你提供的锚点与从归档重算出的摘要全部一致 |
| `MISMATCH` | 摘要不一致，或某个公开检查失败 |
| `INDETERMINATE` | 证据缺失、格式错误或无法取得 |
| `BLOCKED` | 该请求根本无法执行 |

**不要**为了让结果好看而调整任何东西。失败的结果同样有价值。

---

## 二、材料（仅此四件，均为公开匿名可取）

> **给执行方的第一条说明**：本节的四段 URL 应当**原样复制**。如果你的界面、聊天记录或
> 摘要把其中任何一段压缩成了「engine 1355edc 的 verify/reproduce.py」这类**人类可读的
> 描述**，请不要去猜、去检索、去问——那份描述**不是 URL**，无法直接下载。
> 机器可读的完整材料表另见同目录的 `MATERIALS.csv`（含每件的完整 URL、SHA-256、字节数），
> 请直接以该文件为准。

**1. 外部锚点（ANCHOR）** — 必须从归档之外取得，这是工具的设计要求：

```
https://paste.rs/53OVT
```
预期 SHA-256：`a73cd4a2b7ca77003bc496768e4fc73ace6d3a06377ae9cc316da99dcee94cde`（1210 字节）

**2. 复现工具（REPRODUCE_TOOL）** — 固定提交，非分支：

```
https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify-engine/1355edc557ba765bbeb7077ce623ed35fe81c839/verify/reproduce.py
```
预期 SHA-256：`9f2ed285a77960974ea3915a7f0372725b4687a4eead22d28a5177025c5c6e72`（36527 字节）

**3. 说明文档（GUIDE）** — 同一固定提交：

```
https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify-engine/1355edc557ba765bbeb7077ce623ed35fe81c839/verify/REPRODUCE.md
```
预期 SHA-256：`9e65bc76177f42b2d0fcc98cf32beb521693aad4660cb88d67249bd00351cf83`（10963 字节）

**4. 发布记录（PUBLICATION_RECORD）** — 交叉核对锚点摘要与透明日志见证：

```
https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify/a05ff32e44c98a7a73796b6b710051ca6bbc2376/reports/release/anchor-publication.json
```
预期 SHA-256：`be5f9371e44576f4b483e3b193cafa58ad5ba7a11d2398bc88053387467bd7de`（2857 字节）

> 补充参考（可选，不影响结论）：`verify/reproduce-manifest.json` 在同一 engine 提交下的
> raw 路径为 `.../1355edc.../verify/reproduce-manifest.json`，其中 `entry_points` 列出
> 上述各文件的已发布摘要，可用于核对你下载到的字节是否一致。

---

## 三、执行步骤

**步骤 0 — 建立一个干净的空目录**（不要在任何项目工作目录内）：

```bash
mkdir -p ~/coldstart && cd ~/coldstart
```

> **不要用本机文件补足材料。** 如果某个材料标识（例如「engine 1355edc」）看起来不像一个
> 完整 URL，**不要**在本机磁盘上检索、翻找、猜测它对应哪个路径或哪个仓库，**不要**用本机
> 已有的副本替代下载。此时正确做法是照实记录：
> 「材料标识 `<X>` 不是可直接请求的 URL，本次无法据此取得材料」——
> **这本身就是本任务最重要的发现之一**，比硬凑出一个结果有价值得多。
> 本任务考察的正是「只凭公开材料能否走通」，用本机知识补足材料会直接使本次观察失效。

**步骤 1 — 下载四件材料，并逐件计算实际收到的字节摘要**：

```bash
curl -sSL -o anchor.json        "https://paste.rs/53OVT"
curl -sSL -o reproduce.py       "https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify-engine/1355edc557ba765bbeb7077ce623ed35fe81c839/verify/reproduce.py"
curl -sSL -o REPRODUCE.md       "https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify-engine/1355edc557ba765bbeb7077ce623ed35fe81c839/verify/REPRODUCE.md"
curl -sSL -o anchor-publication.json "https://raw.githubusercontent.com/SINOSHOP-OPEN/oceanverify/a05ff32e44c98a7a73796b6b710051ca6bbc2376/reports/release/anchor-publication.json"

sha256sum anchor.json reproduce.py REPRODUCE.md anchor-publication.json
```

**如实记录**实际摘要。若与上面给出的预期值不一致，**不要重试到一致为止**——
记录这个差异，它本身就是发现。

**步骤 2 — 通读 `REPRODUCE.md`**（这是唯一的说明书）。记录任何你读不懂、
读起来自相矛盾、或缺少必要信息的地方。

**步骤 3 — 正常执行复现**（工具只用标准库，无需安装任何包）：

```bash
python3 reproduce.py --anchor anchor.json --json
```

保留完整的 stdout、stderr 与退出码。

**步骤 4 — 对抗性否证测试（必做）**。这一步的目的是证明"通过"是有意义的：

```bash
# 4a 篡改锚点中的一个摘要位：期望 MISMATCH 或 INDETERMINATE，绝不应是 MATCH
python3 - <<'EOF'
import json
a=json.load(open('anchor.json'))
k='source_content_tree_sha256'
a[k]=('0' if a[k][0]!='0' else '1')+a[k][1:]
json.dump(a,open('tampered.json','w'),indent=2)
EOF
python3 reproduce.py --anchor tampered.json --json; echo "exit=$?"

# 4b 把锚点放进归档内部：期望工具拒绝（锚点不可来自其描述的归档内部）
mkdir -p inner && cp anchor.json inner/ && (cd inner && python3 ../reproduce.py --anchor ./anchor.json --json); echo "exit=$?"
```

**步骤 5 — 汇总输出**，按下方格式回答。

---

## 四、约束

1. **只使用上面给出的公开 URL 取材料。** 不要向任何人索取补充材料。
2. **不得访问本机任何 OceanVerify 工作目录、缓存、副本、笔记或聊天记录。**
   不要 clone 任何仓库，不要读取本项目文件。
   **补充**：本机的身份文件、长期记忆、资料库内容同样属于「本机上下文」。
   若这些内容被自动注入，请**在报告中如实声明收到了哪些**（不要引用其内容），
   并说明这使本次执行**不是**完全冷启动。隐瞒它比发生它更严重。
3. **不要修改** `reproduce.py`、`anchor.json` 或任何下载到的公开材料
   （步骤 4 的篡改副本除外，且必须与原件分开存放）。
4. **不要为了让结论好看而调参、重试到成功、或只报告成功的那一次运行。**
5. **不要给工具传凭据、令牌或账号。** 工具设计上不读也不发凭据；公仓不需要。
6. **不要修改归档，不要修改锚点来迎合结果。**
7. **保留全部原始输出与错误信息**，包括看起来无关的部分。
8. **失败照实报告。** 一个完整的 `INDETERMINATE` 记录，比一个修饰过的 `MATCH` 更有价值。
9. **不要写 PASS。** 四态只有 MATCH / MISMATCH / INDETERMINATE / BLOCKED。

---

## 五、输出格式

**环境信息**：操作系统、Python 版本、网络可达性（公开 raw / paste 载体 / 透明日志 API 各自可达或不可达）。

**材料接收摘要**：四件材料各自的 URL 与你**实际算出**的 SHA-256。

**执行记录**：完整命令序列、完整 stdout、完整 stderr、退出码（逐条原文，不要摘要改写）。

**结论**：`MATCH` / `MISMATCH` / `INDETERMINATE` / `BLOCKED` 之一，加理由。

**否证测试结果**：4a 与 4b 各自的期望、实际、是否相符。

**发现（按遇到顺序）**：文档缺陷、歧义、缺失信息、卡点、环境障碍。
一条也没遇到就写"无"——但请先确认你确实按步骤 4 做了对抗性测试。

**边界声明**：请明确写出——本结果**不**构成外部采纳、**不**关闭任何门禁、
**不**代表工程有效性或发布者可信度。

---

*本任务书随 `registry/agent-executions/` 一同发布。执行结果请按
`registry/agent-executions/schema.json`（`OV-AGENT-EXECUTION-OBSERVATION-1`）记录，
参考 `TEMPLATE.json`。*
