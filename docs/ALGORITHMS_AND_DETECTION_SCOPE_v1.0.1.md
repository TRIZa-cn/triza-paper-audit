# `triza-paper-audit` (`v1.0.1`) 已实现算法与造假检测范围清单

> **源码核验范围**：本文档 100% 对照 `bin/paper-audit.mjs` 与 `lib/forensics-v101.mjs` 实际代码导出函数与规则码（Rule Codes）编写，不虚构未实现能力。  
> **运行特性**：100% 纯本地离线、零云端上传、零第三方运行依赖（仅使用 Node.js `>=20` 内置模块），适合对未发表手稿、原始数据表与实验图像进行严格隐私保护下的确定性取证审计。

---

## 一、统计与数值造假检测（6 类经典学术取证算法）

源码主要位于 `lib/forensics-v101.mjs`（含高精度数学分布函数 `logGamma`、`betaInc`、`gammaQ`、`erf`、`normCdf`、`normInv` 及 `pValueFromT/F/Chi2/R/Z`）。

| 编号 | 算法 / 导出函数 | 底层原理与实现要点 | 触发规则码 (`code`) | 可检测的造假 / 失真行为 |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Statcheck**<br>`auditStatcheck(text, alpha)` | 正则提取 APA 规范的 `t(df)`、`F(df1,df2)`、`r(df)`、`χ²(df)`、`Z` 及其报告的 *p* 值，精确重算双尾 *p* 值并与报告值、显著性阈值 $\alpha=0.05$ 比对 | `STATCHECK_DECISION_ERROR`<br>`STATCHECK_P_INCONSISTENCY` | 篡改统计显著性结论（将不显著改成 $p < 0.05$ 的 Decision Error）、手算/抄录错误、刻意舍入偏差 |
| **2** | **GRIM & GRIMMER**<br>`auditPubPeerAndCurveForensics` / `auditGrimmer(checks)` | 检验整数尺度样本（$N \le 100$）汇报均值（GRIM）与标准差（GRIMMER，含整数平方和奇偶性与方差上下界）的数学可行性 | `GRIM_INCONSISTENT_MEAN`<br>`GRIMMER_FAILED_MEAN_PRECHECK`<br>`GRIMMER_INCONSISTENT_SD` | 凭空编造汇总均值或标准差（数学上不存在任何一组整数样本可算出所报 Mean / SD） |
| **3** | **SPRITE 分布重构**<br>`auditSprite(checks)` | 迭代重构满足 `(N, mean, SD, min, max)` 约束的合法整数样本分布，并检验极端值占比 | `SPRITE_IMPOSSIBLE_MEAN_OR_RANGE`<br>`SPRITE_IMPOSSIBLE_DISTRIBUTION`<br>`SPRITE_EXTREME_BIMODAL_ALERT` | 数学上无法构造合法样本的伪造汇总表；类似“伊维菌素案”的**空心双峰极端化伪造**（$\ge 85\%$ 样本被人为钉死在极值两端） |
| **4** | **Carlisle RCT 基线均匀性**<br>`auditCarlisleBaseline(trials)` | 对随机对照试验各组基线指标计算 Welch *t* 检验 *p* 值，通过 Stouffer *Z* 与双侧 Fisher 检验合并评估整体均匀性 | `CARLISLE_FABRICATED_SIMILARITY_EXTREME`<br>`CARLISLE_RANDOMIZATION_FAILURE_EXTREME`<br>`CARLISLE_BASELINE_UNIFORMITY_ALERT` | Fujii / Saitoh 式“过于完美均衡”的编造临床基线（$p_{\text{sim}} < 10^{-4}$）；随机分组失败或人为挑样（$p_{\text{diff}} < 10^{-4}$） |
| **5** | **MT19937 默认随机种子匹配**<br>`auditRngSequenceMatch(seriesList)` | 精确实现 32 位梅森旋转算法（兼容 NumPy / Python / MATLAB `rng('default')`），在常见种子（`0, 1, 42, 123, 1234, 2020–2026`）及偏移 `0..64` 内逐一比对 | `DEFAULT_RNG_SEED_MATCH` | 用脚本跑默认伪随机数生成器充当真实实验测量数据 |
| **6** | **FDRS 数字随机性多特征筛查**<br>`auditFdrsDigitScreening(datasets)` | 计算末位数字香农熵、KL 散度、$\chi^2$、首位 Benford 定律 KL、相邻两位小数 Cramér's *V*、0/5 数字偏好指数，并输出校准逻辑回归风险分 | `FDRS_HIGH_FABRICATION_RISK` | 人工“拍脑袋编数”（人类编造数字普遍呈现 0/5 偏好、刻意避开重复位、违背 Benford 分布等统计指纹） |

---

## 二、AI / 计算机 / 工程论文专项取证（3 类）

源码主要位于 `bin/paper-audit.mjs`。

| 编号 | 算法 / 导出函数 | 底层原理与实现要点 | 触发规则码 (`code`) | 可检测的造假 / 失真行为 |
| :---: | :--- | :--- | :--- | :--- |
| **7** | **指标表代数与矩阵结构取证**<br>`auditMetricsTable(tables)` | 校验 `F1` 调和平均、行/列均值、Cauchy-Schwarz 不等式（$\text{MSE} \ge 1-\cos^2$）、Rank-1 合成矩阵秩、常数偏移、离散格点与整行克隆 | `F1_ARITHMETIC_MISMATCH`<br>`ROW_AVERAGE_MISMATCH`<br>`CAUCHY_SCHWARZ_MSE_VIOLATION`<br>`CLONED_TABLE_ROWS`<br>`SYNTHETIC_RANK1_MATRIX_ALERT`<br>`CONSTANT_OFFSET_ALERT`<br>`DISCRETE_LATTICE_ALERT` | 手改 SOTA 指标导致代数矛盾、复制粘贴消融实验行、整列/整行统一加减固定常数“拉高自己或压低基线” |
| **8** | **训练曲线与多 Seed 取证**<br>`auditPubPeerAndCurveForensics(forensics)` | ETH-SRI 均值-种子曲线一致性检验、PRNG 白噪声残差自相关检测、尾数分布异常检测 | `MEAN_SEED_CURVE_MISMATCH`<br>`PRNG_WHITE_NOISE_RESIDUAL_ALERT`<br>`TRAILING_DIGIT_ANOMALY` | 先手画平滑均值曲线再叠加高斯白噪声伪造“多随机种子均值 ± 方差阴影图” |
| **9** | **硬件算力与带宽屋顶线约束**<br>`auditHardwareRoofline(claims)` | 对照已知 GPU 物理峰值算力（Dense / Sparse TOPS）与 HBM 内存带宽 Roofline 上界 | `UNVERIFIED_HARDWARE_MODEL`<br>`HARDWARE_ROOFLINE_VIOLATION`<br>`HARDWARE_DENSE_CEILING_EXCEEDED`<br>`BANDWIDTH_ROOFLINE_VIOLATION` | 夸大或编造违背芯片物理极限的加速比、吞吐量与带宽利用率 |

---

## 三、图像取证（3 类，PaperGuard 风格纯 JS 离线实现）

源码位于 `lib/forensics-v101.mjs`（`computePHash64`、`hammingDistance`、`auditImageForensics`）。

| 编号 | 算法 / 导出函数 | 底层原理与实现要点 | 触发规则码 (`code`) | 可检测的造假 / 失真行为 |
| :---: | :--- | :--- | :--- | :--- |
| **10** | **跨图感知哈希 pHash**<br>`computePHash64` + `hammingDistance` | 纯 JS PNG 解码 + 64 位 2D-DCT 感知哈希比对（汉明距离 $\le 8$ 触发告警） | `CROSS_IMAGE_PHASH_DUPLICATION` | 一图多用 / 跨图复用（不同实验条件、不同样本或不同论文偷用同一张显微/电泳/实验图） |
| **11** | **图内 Copy-Move 纹理块位移聚类**<br>`auditImageForensics(images)` | 提取高纹理图像块特征并进行位移向量聚类 | `IMAGE_COPY_MOVE_DUPLICATION` | 单图内局部复制粘贴（如 PS 克隆细胞、局部涂抹擦除杂点、拼接伪造 Western Blot 条带） |
| **12** | **图像元数据编辑痕迹审计**<br>`auditImageForensics(images)` | 解析 PNG / JPEG EXIF 及软件标识字段 | `IMAGE_EDITING_SOFTWARE_METADATA` | 图像文件中残留 `Photoshop` / `GIMP` 等修图软件导出元数据 |

---

## 四、文本洗稿、引文对账与“论文工厂”取证（3 类）

源码位于 `bin/paper-audit.mjs`。

| 编号 | 算法 / 导出函数 | 底层原理与实现要点 | 触发规则码 (`code`) | 可检测的造假 / 失真行为 |
| :---: | :--- | :--- | :--- | :--- |
| **13** | **扭曲短语与占位符扫描**<br>`auditTextAndPlaceholders(text)` | 匹配 Cabanac Tortured Phrases 词典、未填充占位符、未修改会议模板、野爬乱码 BibTeX 及本机路径 | `TORTURED_PHRASE_DETECTED`<br>`UNFILLED_NUMERIC_PLACEHOLDER`<br>`PLACEHOLDER_FIGURE_WARNING`<br>`UNEDITED_TEMPLATE_TITLE`<br>`MALFORMED_BIBTEX_SCRAPE`<br>`LOCAL_PATH_LEAK` | 机翻/同义词替换洗稿（论文工厂高频特征）、交稿忘删占位符（`0.9xxx` / `xx%` / `placeholder CSV`）、粗制滥造参考文献与隐私路径泄露 |
| **14** | **引文 1-to-1 对账与创意重叠**<br>`auditCitationsAndIdeaOverlap(payload)` | 核验正文引用编号与参考文献表一一对应关系，并执行规范创意指纹重叠筛查 | `UNDEFINED_CITATION`<br>`UNCITED_BIBLIOGRAPHY_ENTRY`<br>`DUPLICATE_BIBLIOGRAPHY_ENTRY`<br>`POTENTIAL_UNATTRIBUTED_IDEA_OVERLAP` | 虚构不存在的引用编号、参考文献凑数（正文从未引用）、重复列举参考文献、未署名核心思想重叠 |
| **15** | **文档溯源与批量编译聚类**<br>`auditDocumentProvenance(prov)` | 校验内容 SHA-256、可验证 DOI/arXiv/RFC/URL 锚点、作者/时间戳元数据一致性与 1 秒内批量编译聚类 | `PROVENANCE_HASH_MISMATCH`<br>`UNVERIFIED_SELF_DECLARED_SOURCE`<br>`METADATA_AUTHOR_MISMATCH`<br>`BATCH_COMPILATION_CLUSTER` | 论文工厂流水线批量产稿、篡改内容与元数据、虚报或自封不可核查的来源声明 |

---

## 五、分层筛查建议与诚实边界

1. **推荐三层工作流**：
   - **初筛**：对稿件文本与表格运行 `statcheck` + `GRIM/GRIMMER` + `auditMetricsTable` + `auditTextAndPlaceholders`；
   - **深查**：对告警稿件追加 `SPRITE` 分布重构与 `Carlisle` RCT 基线校验；
   - **原始数据与图像取证**：获取原始数据表或图件后叠加 `FDRS`、`MT19937 RNG` 匹配与 `auditImageForensics`（pHash + Copy-Move + EXIF）。
2. **中立处置原则（不自动定罪）**：每条 `HARD` 告警仅触发 `quarantined_pending_e1t_proof`（隔离待证），要求作者补充原始实验日志、代码或未裁切仪器原图（`E1-t`）即可核销，避免算法误伤。
3. **当前能力边界**：
   - `GRIM` / `GRIMMER` / `SPRITE` 仅严格适用于**整数尺度**观测数据；
   - `statcheck` 依赖标准 APA 统计报告格式；
   - `Carlisle` 在极严格阈值（$p < 10^{-4}$）下单篇研究灵敏度有限，更适合多篇/同作者群组联合筛查；
   - 图像取证当前聚焦**像素级复用、Copy-Move 与 EXIF 痕迹**，尚未覆盖无像素克隆特征的**生成式扩散模型重绘（AI Inpainting）**检测。
