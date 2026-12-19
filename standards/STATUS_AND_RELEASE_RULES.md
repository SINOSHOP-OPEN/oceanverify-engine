# 状态、E/P 组合与发布门禁补充规则

## 状态迁移

- NOT_RUN -> QUEUED -> RUNNING -> COMPLETED
- RUNNING 可因基础设施故障转为 COMPLETED + BLOCKED（需记录原因）。
- COMPLETED 后 outcome 可为 PASS/FAIL/BLOCKED/REVIEW_REQUIRED/NOT_APPLICABLE。
- 已发布记录不得原位覆盖；修订必须创建新 run_id。

## 关键禁止事项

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
