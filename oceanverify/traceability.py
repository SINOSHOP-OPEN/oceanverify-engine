"""Directed acyclic traceability graph validation (OVE-03, V1.2.3).

Pure graph-structure checks. No physical parameter is inspected.
Seven-stage chain: CLAIM -> REQUIREMENT -> MODEL -> TEST -> EVIDENCE -> RUN -> REVIEW.
RUN/REVIEW stages are optional for backward compatibility (records at E1-E4 may
stop at EVIDENCE); when present they must be fully connected and version-consistent.
"""
STAGES = ("claim_ids", "requirement_ids", "model_ids", "test_ids",
          "evidence_ids", "run_ids", "review_ids")
CORE_STAGES = STAGES[:5]
OPTIONAL_STAGES = STAGES[5:]


def validate_traceability(graph: dict) -> list[str]:
    errors = []
    # --- node completeness (unique IDs, no duplicates) ---
    node_stage: dict[str, int] = {}
    for idx, key in enumerate(STAGES):
        ids = graph.get(key, [])
        if key in CORE_STAGES and not ids:
            errors.append(f"missing {key}")
        for nid in ids:
            if nid in node_stage:
                errors.append(f"duplicate node id: {nid}")
            else:
                node_stage[nid] = idx

    # --- directed edges: adjacent stages only, no backward/self/skip ---
    edges = graph.get("edges", [])
    adjacency: dict[str, set] = {n: set() for n in node_stage}
    indeg: dict[str, int] = {n: 0 for n in node_stage}
    for edge in edges:
        src, dst = edge.get("from"), edge.get("to")
        if src not in node_stage or dst not in node_stage:
            errors.append(f"edge references unknown node: {src}->{dst}")
            continue
        si, di = node_stage[src], node_stage[dst]
        if di == si:
            errors.append(f"self/loop edge: {src}")
            continue
        if di < si:
            errors.append(f"backward edge: {src}->{dst}")
            continue
        if di != si + 1:
            errors.append(f"level skip: {src}->{dst} (stage {si}->{di})")
            continue
        adjacency[src].add(dst)
        indeg[dst] += 1

    # --- cycle detection (accepted edges are strictly stage-increasing, so a
    # cycle can only come from malformed input; keep explicit Kahn check) ---
    queue = [n for n in node_stage if indeg[n] == 0]
    seen = 0
    work = dict(indeg)
    while queue:
        n = queue.pop()
        seen += 1
        for m in adjacency[n]:
            work[m] -= 1
            if work[m] == 0:
                queue.append(m)
    if seen != len(node_stage):
        errors.append("traceability graph contains a cycle")

    # --- required adjacent path: every source-stage node reaches the next stage ---
    for i in range(len(STAGES) - 1):
        cur_key, next_key = STAGES[i], STAGES[i + 1]
        cur_ids, next_ids = graph.get(cur_key, []), set(graph.get(next_key, []))
        if not cur_ids or not next_ids:
            continue  # optional downstream stage absent -> no requirement
        for node in cur_ids:
            if not (adjacency.get(node, set()) & next_ids):
                errors.append(f"no directed edge from {cur_key[:-1]} {node} to {next_key[:-1]}")

    # --- orphan nodes: every node must participate in at least one edge ---
    for nid in node_stage:
        if indeg[nid] == 0 and not adjacency[nid]:
            errors.append(f"orphan node: {nid}")

    # --- Evidence must be actually produced by a TEST, not merely exist ---
    test_ids = set(graph.get("test_ids", []))
    for ev in graph.get("evidence_ids", []):
        producers = {s for s in adjacency if ev in adjacency[s]}
        if not (producers & test_ids):
            errors.append(f"evidence not produced by a test: {ev}")

    # --- Review must be produced by a RUN and share the same source version ---
    run_ids = set(graph.get("run_ids", []))
    if graph.get("review_ids"):
        if not run_ids:
            errors.append("review declared without any run")
        run_version = graph.get("run_version")
        review_version = graph.get("review_version")
        for rev in graph.get("review_ids", []):
            producers = {s for s in adjacency if rev in adjacency[s]}
            if not (producers & run_ids):
                errors.append(f"review not produced by a run: {rev}")
        if run_version is not None and review_version is not None and run_version != review_version:
            errors.append("review-run version mismatch")

    # --- claim reachability to evidence (legacy requirement, preserved) ---
    evidence = set(graph.get("evidence_ids", []))
    for claim in graph.get("claim_ids", []):
        visited, stack = set(), [claim]
        while stack:
            node = stack.pop()
            if node in visited:
                continue
            visited.add(node)
            stack.extend(adjacency.get(node, ()))
        if not (visited & evidence):
            errors.append(f"claim has no evidence path: {claim}")
    return errors
