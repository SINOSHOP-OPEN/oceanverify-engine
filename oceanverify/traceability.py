"""Minimal bidirectional traceability validation."""
REQUIRED = ("claim_ids", "requirement_ids", "model_ids", "test_ids", "evidence_ids")

def validate_traceability(graph: dict) -> list[str]:
    errors = []
    for key in REQUIRED:
        if not graph.get(key):
            errors.append(f"missing {key}")
    edges = graph.get("edges", [])
    nodes = set()
    for key in REQUIRED:
        nodes.update(graph.get(key, []))
    adjacency = {}
    for edge in edges:
        src, dst = edge.get("from"), edge.get("to")
        if src not in nodes or dst not in nodes:
            errors.append(f"edge references unknown node: {src}->{dst}")
        adjacency.setdefault(src, set()).add(dst)
    # Required path: every claim reaches at least one evidence node.
    evidence = set(graph.get("evidence_ids", []))
    for claim in graph.get("claim_ids", []):
        seen, stack = set(), [claim]
        while stack:
            node = stack.pop()
            if node in seen: continue
            seen.add(node)
            stack.extend(adjacency.get(node, ()))
        if not (seen & evidence):
            errors.append(f"claim has no evidence path: {claim}")
        # OVE-03: directed chain must follow the declared maturity order.
        # CLAIM -> REQUIREMENT -> MODEL -> TEST -> EVIDENCE (-> RUN -> REVIEW)
        stages = ["claim_ids", "requirement_ids", "model_ids", "test_ids", "evidence_ids"]
        for i, start_key in enumerate(stages[:-1]):
            next_key = stages[i + 1]
            for node in graph.get(start_key, []):
                reached_next = set(adjacency.get(node, ())) & set(graph.get(next_key, []))
                if not reached_next:
                    errors.append(f"no directed edge from {start_key[:-1]} {node} to {next_key[:-1]}")
    return errors
