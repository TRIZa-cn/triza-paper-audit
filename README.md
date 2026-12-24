# triza-paper-audit (`v1.0.0`, Apache-2.0)

> **100% 本地离线运行的未发表论文与实验数据诚信审计插件（Zero Cloud Upload · Zero Trade-Secret Leakage）**

针对高校导师、科研团队及企业研发人员在**投稿前 / 保密期内审核本地未发表论文**的痛点——不愿把涉密论文、专利底稿或商业实验数据上传到第三方云端 AI——`triza-paper-audit` 将 `triza-byline v1.0.2` 的全部确定性法医级核查算法抽离为**零外网依赖、零 LLM API 调用的本地 CLI 与 Agent 插件**。

## 核心核查能力（7 大确定性引擎）

1. **硬件物理极限核查（Hardware & Bandwidth Roofline）**：拦截违背芯片理论算力峰值（如 Jetson Orin NX / RTX / A100 / H100 TOPS 上限）、显存带宽延迟下限及不存在的显卡型号（如 `RTX 5080 Ti`）。
2. **数值算术与合成表核查**：校验 `F1 = 2PR/(P+R)`、行均值、单位方差投影下界 `MSE ≥ 1 − cos²`，检测 Rank-1 准加性合成矩阵（`R² ≥ 0.99` + 100% 零逆转）、多行精确常数差、粗离散格点与克隆重复行。
3. **PubPeer 与 ETH-SRI (ICLR 2027) 曲线法医核查**：内置 **GRIM 整数均值可行性检验**、**训练曲线均值-种子算术错配与 i.i.d. 白噪声 PRNG 残差检测**、尾数卡方偏态检验、以及 Cabanac 论文工厂“扭曲短语（Tortured Phrases）”扫描。
4. **文档来源与溯源一致性核查**：**不盲信用户自报来源**；核对内容 SHA-256 摘要、要求规范外部锚点（DOI / arXiv / RFC / URL）、检查元数据作者不匹配与 1 秒内批量编译集群异常。
5. **未删占位符与本地路径泄露扫描**：拦截 `0.9xxx`、`x.xxx`、`placeholder CSV`、未改会议模板标题、`????` 畸形 BibTeX 及本机文件路径泄露。
6. **引用 1-to-1 对账与规范想法重叠探针**：检查未引参考文献、悬空引用、重复文献，并基于 **TRIZ 受控签名 + 上游前驱 Jaccard 重合度**提示潜在未归因想法重叠。
7. **非定罪式隔离门禁**：发现硬矛盾时输出 `BLOCK_HARD_CONTRADICTION` 与明确的 `E1-t` 原始证据核查清单（训练日志 / `tegrastats` / 混淆矩阵），坚持用可复验事实说话，不武断定罪。

## 快速使用（完全离线）

```bash
# 1. 运行内置自测
node --test

# 2. 对本地待审论文的 JSON 审计清单执行离线核查
node bin/paper-audit.mjs --input ./audit-spec.json --out ./audit-report.json

# 3. 直接扫描本地纯文本/Markdown草稿中的占位符、扭曲短语与路径泄露
node bin/paper-audit.mjs --text-file ./draft.md
```

## 开源协议
Apache License 2.0（详见 `LICENSE`）。
