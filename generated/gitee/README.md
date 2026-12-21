<!-- locale: zh -->
> 简体中文为 Gitee 优先版本。English reference: https://github.com/SINOSHOP-OPEN/oceanverify-engine#readme


<!-- section:hero -->
# OceanVerify - 工程验证框架

面向可追溯工程验证、可部署且可执行的参考实现。它提供版本化标准、机器可读记录、Python 验证引擎、追溯检查、SHA-256 证据清单、测试与持续集成。本仓库是 SINOSHOP OceanVerify 体系的实现层；制度层位于 SINOSHOP-OPEN/oceanverify。两者共享同一套方法公理、各司其职：本仓库运行并发布可执行证据，制度层声明标准。

<!-- section:boundary -->
## 重要边界

软件测试通过不等于物理有效性、结构安全性、法规符合性或适用性的证明。E 轴与 P 轴是两个独立维度，永不相加、取平均或合并为单一分数。本仓库不附带物理模型。实现层参数、材料配方、控制律与标定值不属于本公开仓库范围，绝不在此发布。此处产生的 PASS 仅覆盖代码、配置、声明输入与证据摘要，不是工程验收证书。

<!-- section:documentation -->
## 文档

| 主题 | 资源 |
|---|---|
| 验证制度 | https://sinoshop.org/oceanverify/ |
| 公开方法案例 | https://open.sinoshop.org/beidou7-opensource/ |
| 验证标准 | standards/ |
| 机器可读 Schema | schemas/ |
| Python 引擎与命令行 | oceanverify/ |
| 适配器契约 | standards/adapter-contract.md |
| 独立复算契约 | standards/replay-contract.md |
| 公开审计与证据保障 | standards/public-audit.md |
| 跨仓风险规则契约 | standards/public-risk-rule-contract.json |
| 共享一致性语料 | tests/contract-fixtures/ |
| 双语唯一内容源 | docs/i18n/content.yaml |
| 发布历史 | standards/CHANGELOG.md |

<!-- section:ovc11_evidence -->
## 第三方独立复现与透明日志长期保存

发布记录只是一个指针。离线证明包保存了一次发布的全部证据，使读者无需网络、也无需信任发布者即可核验：透明日志条目、该条目的 Merkle 路径、签名检查点、日志公钥、发布者证书与签名、发布时刻的日志状态、两个状态之间的一致性证明，以及第三方对锚点与发布者密钥的时间证明。
- 锚点字节留在包外：它们位于锚点所描述的归档中，由读者提供。
- 一致性证明由读者重算，而不是读取包内的字段。读者不认识其格式时返回 BLOCKED；一致性无法验证时返回 INDETERMINATE。
- 监测记录区分四种状态：正常追加、暂时不可获取、一致性无法验证、检测到分叉。取不到日志不等于日志遭到攻击。
- 见证状态标注每个通道的运营方：同一运营方的两个通道不是两个见证；在该运营方之外的观测者留下自己的观测之前，状态保持 NO_INDEPENDENT_WITNESS_AVAILABLE。
- 发布者密钥登记表记录指纹的发布渠道、轮换的交接声明与撤销情况。发布者可信度保持 NOT_JUDGED。
- 第三方复现登记目前仍无外部记录。本项目提供工具与指南，不代填该登记。
- - 包内的信任根与「包到达之前就固定的摘要」比对。随包携带的文件不是信任根：日志公钥与时间戳权威证书须与读者事先固定的摘要一致。提供日志公钥的地址属于日志运营方，记录如实写明这一点，不把它算作独立来源。

- 一致性证明与 RFC 6962 的参考向量比对。参考向量由依标准文本独立写成的实现产生，与校验器不共用任何 Merkle 代码，并公开发布，使校验器可与标准比对，而非仅与自身比对。

- 各状态彼此分开。总判定只说明随包材料是否自洽；并列的分层状态说明总判定未回答的问题。实施范围为软件与证据层；日志核验只覆盖两个具名检查点，不覆盖日志其余部分；在日志运营域之外的观测者留下自己的观测之前，见证状态保持 NO_INDEPENDENT_WITNESS_AVAILABLE；长期保存状态为 ONE_MIRROR_ONLY，因为尚未建立第二个持有相同字节的运营域；外部采纳状态为 AWAITING_EXTERNAL_INPUT，本项目提供工具与指南，不代填第三方登记。
指南：verify/ANCHOR_PUBLICATION.md。入口：python verify/anchor_bundle.py --bundle reports/release/anchor-publication --anchor /path/to/external-anchor.json
- 第二十五轮：读者在包到达之前，按 verify/TRUST_ROOT_BOOTSTRAP.md 列出的地址固定信任根。四个问题分开：摘要一致、来源可达、运营域、独立性；同一运营方的多个地址不是多个信任根；发布者不代读者填写观测。
- RFC 6962 的参考向量现在还与本仓之外维护的实现所产生的向量比对（verify/external-reference/）。该比对发现并纠正了一处真实缺陷：此前发布的根哈希来自被重复哈希的叶子。代码独立不等于审计，没有任何第三方审查过这些向量。
- 第二个保存运营域在 Zenodo（由 CERN 运营）准备中；它不是日志见证者。在带有 DOI 的记录真正建立之前，PRESERVATION_COMPLETENESS 保持 INDETERMINATE。每个镜像保留最近一次成功取回与核验的时间；MIRROR_A=MATCH 不构成未来仍可取回的保证。
- 六项保证状态与四态总判定并列展示：发布实现、已观测检查点一致性、全局日志一致性、长期保存完整性、外部采纳、整体保证。整体 INDETERMINATE 不表示已完成的软件实现失败。

<!-- section:version_compatibility -->
## 版本与兼容性

OceanVerify 为四种用途分别使用独立的版本标识：引擎发布版、规范性标准、机器可读 Schema 与源码提交。兼容性由公开规则判定，而非版本号是否相同。每一条验证记录都必须标明引擎版本、适用标准、Schema 版本与源码修订。

<!-- section:core_concepts -->
## 核心概念

执行状态：NOT_RUN、QUEUED、RUNNING、COMPLETED。判定结果：PASS、FAIL、BLOCKED、REVIEW_REQUIRED、NOT_APPLICABLE。E 轴为工程验证成熟度 E1 至 E5，P 轴为证据成熟度 P1 至 P5。PASS 是在必需检查全部通过后由脚本生成的结果。BLOCKED 表示所声明的验证无法被有效评估。独立审查是独立记录，绝不从作者自测推断得出。

<!-- section:registered_projects -->
## 登记项目（仅公开可核验事实）

| 编号 | 证据性质 | 物理验证 |
|---|---|---|
| BEIDOU7 | 方法层布尔重放，基于判定矩阵行，非物理场仿真 | 本案例未确立 |
| SINOSFT | 程序验证，断言与脚本重放 | 这些断言未确立 |
| SINOTIDE | 程序验证，水力和能量断言 | 这些断言未确立 |
| SINOPORT | 仅清单声明，未实测且不计入实测总数 | 未确立 |

名称与入口地址逐字引用自公开制度层登记表。清单声明若与实测计数不一致，标注为未核验并排除在实测总数之外。

<!-- section:publication_integrity -->
## 发布完整性与双语内容源

两个平台的 README 均由唯一双语内容源 docs/i18n/content.yaml 生成。GitHub 根 README 为英文，Gitee 根 README 为简体中文，二者互相链接对方语言版本。五层发布门禁分别检查语言声明、自然语言、章节结构、受保护技术事实与实际发布的远端内容。受保护事实、状态枚举、版本与工程边界均由结构化源生成，绝不因翻译而改变。

<!-- section:public_verification -->
## 面向工程师的公开验证

方法与证据边界：docs/public-verification.md。一键命令：python tools/verify_public.py；增加 --with-release 可执行仓外复算。一致性证据分为两层：差分载荷在两仓必须完全一致，执行证明记录各仓执行身份、不应逐字节相同。缺失或不可达的证据一律判为 INDETERMINATE 或 BLOCKED，绝不降级为通过。发布完整性状态为 MATCH、MISMATCH、INDETERMINATE 与 BLOCKED，它们只描述软件与证据层，绝不代表物理有效性、结构安全性或法规符合性。

<!-- section:third_party_reproduction -->
## 第三方独立复现

不持有内部凭证、不依赖内部环境、不接触内部报告的验证方，可独立取得已发布归档、核对来源于归档之外的锚点，并复现公开判定结果。入口：verify/reproduce.py，仅用标准库，无需安装，不读取也不发送任何凭据。指南：verify/REPRODUCE.md。锚点结构：verify/anchor.schema.json，共十四项绑定，分属两个互相独立的来源：被复现的内容（源仓库、提交、归档摘要与内容树摘要）与固定的证据基线（基线仓库、提交、内容树摘要与逐文件树清单），另加四项已发布记录摘要与发布者标识。内容树摘要按固定规则（OV-CONTENT-TREE-1）计算：路径规范化、剥离端点相关的归档根目录、拒绝链接与路径穿越，因此该值与下载端点及压缩变体无关。已发布的逐文件树清单（OV-TREE-MANIFEST-1）可逐文件定位差异。复现器包完整性由 tools/verify_reproduce_integrity.py 依据 verify/reproduce-manifest.json 校验，跨仓同一性由 tools/verify_reproduce_mirror.py 校验。判定口径为 MATCH、MISMATCH、INDETERMINATE 与 BLOCKED。MATCH 仅表示重新计算的摘要与验证方提供的锚点一致，不是审查意见，不代表工程有效性，也不构成安全声明，更不构成对发布者的可信度背书。

<!-- section:anchor_publication -->
## 外部锚点的公开发布

存放于其所描述归档内部的外部锚点属于自证：单一编辑者可以同时改写锚点与已发布记录，而这些文件彼此仍然自洽。因此发布版本的锚点发布在该归档之外，并分为权重不同的两半。载体是保存锚点字节的公开 HTTPS 对象存储，它只是一条取回路径，发布的信任并不落在它身上。透明日志是由发布者之外独立运营的公开只追加日志：其中一条目承诺锚点的摘要、携带发布者签名并携带日志给出的时间，日志同时发布带签名的检查点，因此发布时间可核验，且条目无法在不被察觉的情况下被改写。入口：verify/anchor_publication.py，仅用标准库，无需安装，不读取也不发送任何凭据。指南：verify/ANCHOR_PUBLICATION.md。发布记录结构：verify/anchor-publication.schema.json。本仓的发布记录：reports/release/anchor-publication.json。已发布的发布者公钥：reports/release/anchor-publisher-public.pem。校验包完整性由 tools/verify_anchor_publication_integrity.py 依据 verify/anchor-publication-manifest.json 校验，跨仓同一性由 tools/verify_anchor_publication_mirror.py 校验。日志树头随条目增加而移动，因此它只描述发布时刻，绝不构成绑定；真正的绑定是条目索引、集成时间、日志标识与锚点摘要。判定口径为 MATCH、MISMATCH、INDETERMINATE 与 BLOCKED。MATCH 仅表示锚点字节、日志条目、发布者签名与日志签名彼此一致；它不是审查意见，不代表工程有效性，也不构成安全声明，更不构成对发布者的可信度背书。

<!-- section:provenance -->
## 来源

框架基线：宽松开源许可下的 OceanVerify 参考实现。公开事实来源：SINOSHOP-OPEN/oceanverify 公开登记表。所有权与贡献者署名遵循 SINOSHOP 开放协作约定，原作者保留其权利。

## Version

Engine release V1.2.9 - policy release V2.8 - contract 3.0.0.

## Protected facts

<!-- BEGIN PROTECTED FACTS - generated, do not edit -->
E levels: E1, E2, E3, E4, E5
P levels: P1, P2, P3, P4, P5
Execution states: NOT_RUN, QUEUED, RUNNING, COMPLETED
Outcomes: PASS, FAIL, BLOCKED, REVIEW_REQUIRED, NOT_APPLICABLE
Replay statuses: MATCH, MISMATCH, INDETERMINATE, BLOCKED
Boundary: No physical model is attached.
Boundary: A PASS is scoped to code, configuration, declared inputs and evidence hashes; it is not an engineering acceptance certificate.
Boundary: A passing software test is not proof of physical validity, structural safety or regulatory compliance.
<!-- END PROTECTED FACTS -->
