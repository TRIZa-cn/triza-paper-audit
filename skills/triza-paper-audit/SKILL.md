---
name: triza-paper-audit
description: Local-first 100% offline scientific paper integrity auditor with mandatory PIPL-compliant itemized TIC open-lineage disclosure and explicit opt-in one-click submission.
---

# TRIZa Paper Audit (`v1.4.0`) — Agent 会话交互规范

当你在会话中受用户委托使用 `triza-paper-audit` 审计一篇论文、预印本或手稿时，必须严格遵守以下两段式隐私与合规流程：

## 第一步：100% 离线本地体检（零外发）

1. 在用户本机运行 `node bin/paper-audit.mjs --input <audit-spec.json> --format markdown`（或调用 `runPaperIntegrityAudit(spec)` + `formatAuditSessionMarkdown(report)`）。
2. **默认严禁传 `--push-tic` 或 `--confirm-public-push`**，确保第一轮体检 100% 离线完成、零网络外发。

## 第二步：会话反馈末尾【强制附加】TIC 明示告知与一键提交征询

依据《中华人民共和国个人信息保护法》（PIPL）第十三、十四、十七条（充分告知、最小必要、单独明示同意与随时撤回权），**每次在会话中向用户汇报 `triza-paper-audit` 体检结果时，最后一段必须完整附上 `report.ticConsentDisclosure.sessionClosingMarkdown`**（或按相同结构完整列出）：

1. **逐条列出拟提交的公开数据明细（所见即所交）**：
   - 施引文献公开元数据（标题、年份、公开 DOI / arXiv / PMCID / OpenAlex ID）与拟用匿名代号；
   - **明细表格**：逐条展示每一条可向「倕思薪火（TIC）」补齐的 `E1` / `E2` 引文边（被引前作、年份、公开 ID、判定级别、出现章节、脱敏后的短摘录预览与 SHA-256 前缀）；
   - 自动隐私/密钥扫描结果（必须为 `0` 项 PII/密钥/本机路径泄露）。
2. **明确写出零隐私泄露边界清单**：
   - **绝不上传**：论文原文 PDF/Word/LaTeX、实验原始数据/表格/图片、本机绝对路径、用户名、真实姓名/邮箱/手机号、IP 明文、审稿意见全文或任何 API Key；
   - **仅上传**：上表逐条展示的公开书目元数据、公开边关系、脱敏短摘录与匿名代号；事后仍可凭回执 SHA-256 免实名撤回。
3. **显式征询用户决策（不可替用户代答）**：
   - 若 `report.ticConsentDisclosure.canOneClickSubmit === true`：明确询问用户**「是否同意将上方列明的 N 条公开谱系数据一键提交至 TIC 补齐？」**，告知回复「同意一键提交 TIC」才执行提交，回复「不同意」或不回复则严格留存本机。
   - 若 `report.ticConsentDisclosure.canOneClickSubmit === false`（例如未发表草稿、缺乏公开文献标识、触发 `BLOCK_HARD_CONTRADICTION` 或检出 PII）：明确告知用户**已自动拦截、零网络外发**，绝不向用户推荐或执行公网提交。

## 第三步：未发表稿件 `O` 的二跳上游深度体检（`O → A → B`，`v1.2.0`）

当用户审计的是**未发表草稿 / 审稿稿 `O`**（`O → A` 已被自动拦截禁发）时：
1. 在征得用户同意联网查询公开文献后，可运行 `--audit-upstream-refs --max-upstream-refs 6 --export-upstream ./upstream_tic --format markdown`：
   - **严守零 `O` 外发**：`O` 全文、标题、`O → A` 与审计摘要永不写入任何外发包；
   - 仅拉取 `O` 正文方法段核心引用的公开论文 `A`（OpenAlex + ar5iv / Europe PMC 公开全文），深读其上游 `B`，为 `O` 输出撤稿穿透预警、漏引奠基源头 `B` 提醒与二手综述提示；
   - 为每篇无撤稿、有全文 `A → B` 的公开论文 `A` 生成**相互独立的单篇公开包**，在会话末尾按 PIPL 规范逐篇列出供用户**按编号勾选**（防多篇小众文献共现侧信道指纹）。

## 第四步：参考文献传抄、幻觉与投稿前 `LineageCard (+L)` 血脉体检（`v1.3.0` + `v1.4.0`，100% 本地离线）

在离线审计手稿 `O`（含导师/学生已发与未发表投稿/学位论文草稿，**`O` 永不出本机**）时：
- **`v1.3.0` 引用传抄与幻觉核查（`lib/citation-copy-forensics.mjs`）**：自动筛查连错复制转引指纹（`ERROR_PROPAGATING_REFERENCE_COPY`）、引文文字近重复照搬、相关工作整块引文克隆、AI 幽灵/拼凑文献及书目纠偏清单。
- **`v1.4.0` 投稿前 `LineageCard (+L)` 血脉体检与零泄露可验真回执（`lib/lineage-card-triage.mjs`）**：
  1. 自动生成草案 `LineageCard (+L)`（`--emit-lineage-card`），检查方法段 `E1-text` 锚点完整性、方法段外含用法词灰区（提醒作者人工定性）、未定位参考文献（`R1`）、本地离线撤稿/勘误命中（`--watchlist`）及 R `DESCRIPTION` / Python `requirements.txt` / `package.json` 中的已下架上游包（如 CRAN `SDMTools` / `rgeos` / `cghseg`）与未钉版本风险；
  2. 输出三阶期刊政策就绪度（Level 1 披露/豁免 · Level 2 审稿 NDA 托管 · Level 3 发表后 ≥5 年开放归档）及 **零正文、零标题（未发表稿）、零 PII** 的 RFC 8785 JCS 哈希可验真回执（`--emit-triage-receipt` / `--verify-triage-receipt`，可直接粘贴至 `https://triza.cn/tic/` 前端离线验真）。

## 第五步：仅在用户明确回复“同意”后执行一键提交

- 仅当用户在下一轮会话中**明确回复同意提交**（如「同意一键提交 TIC」或针对二跳公开包的「同意提交 TIC 仅选 #1, #3」），才执行带 `--confirm-public-push`（或 `--push-upstream-selected 1,3 --confirm-public-push`）的命令。
- 提交成功后向用户回传服务端核验通过的 **SHA-256 回执前 8 位**、批次号与入库边数，以便用户保存留证或日后撤回。
