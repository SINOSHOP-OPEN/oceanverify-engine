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
    return errors
