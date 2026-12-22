# 状态、E/P 组合与发布门禁补充规则

## 状态迁移

- NOT_RUN -> QUEUED -> RUNNING -> COMPLETED
- RUNNING 可因基础设施故障转为 COMPLETED + BLOCKED（需记录原因）。
- COMPLETED 后 outcome 可为 PASS/FAIL/BLOCKED/REVIEW_REQUIRED/NOT_APPLICABLE。
- 已发布记录不得原位覆盖；修订必须创建新 run_id。

## 证据判定与测试/CI 状态的区分（R29-02）

证据判定只使用四态：MATCH / MISMATCH / INDETERMINATE / BLOCKED，不使用 PASS。
以下三种结果属于不同域，不得互相改写：

| 域 | 规范形式 | 示例 | 是否项目证据判定 |
| --- | --- | --- | --- |
| 测试数量 | `<n> passed` | 281 passed | 否 |
| CI 平台执行结果 | `<name>=success` | gate=success | 否 |
| 工具内部结果 | `<field>=OK` | protected_facts=OK | 否 |
| 证据判定 | `<field>=<state>` | anchor_binding_status=INDETERMINATE | 是 |

机器报告禁止输出 `ALL_CHECKS=PASS`；改用 `CHECKS_COMPLETED=<n>/<n>` 与
`CHECK_RESULT=<state>`。完整机器可读规则见 `standards/verdict-vocabulary.json`。

## 关键禁止事项

0. `ALL_CHECKS=PASS`：非法（混淆测试计数与证据判定）。
1. NOT_RUN + PASS：非法。
2. execution_status != COMPLETED + PASS：非法。
3. failed > 0 + PASS：非法。
4. evidence_status = TAMPERED + PASS：非法。
5. review_status = ACCEPTED 不能单独使 outcome 成为 PASS。
6. P5 不能单独使 E5 成立。
7. 作者自审不能登记为独立审查。
8. 哈希通过不代表物理正确。

## 最低 E/P 组合门槛

E1: P2；如声称测试已执行则需 P3。
E2: P3 + 数值收敛/误差证据。
E3: P3 + 物理校核证据。
E4: P3 + 完整追溯；若独立审查已完成需 P4。
E5: P5 + E4 全部要求 + 独立审查。

## 版本失效规则

源代码、模型、材料参数、几何、边界、输入数据、判据或求解器版本变化，
必须生成 impact assessment。无法证明未受影响的旧证据按 STALE 处理。
