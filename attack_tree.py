"""CYBR3000 Assignment Task 1 - Attack-Tree Analysis.

Implement the rules given in the Assignment Specification, section "Task 1".
The specification is authoritative; this file only summarises the interface.
"""


import math


def analyse_attack_tree(tree: dict) -> dict:
    """Analyse a flat AND/OR attack tree and return its metrics.

    tree -- dictionary with a non-empty "root_id" and a non-empty "nodes" list
            (see "Input" and "Required metrics" in the specification)

    Returns a dictionary with exactly these keys:

        {"root_id": ..., "root_label": ...,
         "node_count": ..., "leaf_count": ...,
         "and_node_count": ..., "or_node_count": ...,
         "depth": ..., "attack_path_count": ...,
         "minimum_steps": ..., "minimum_cost": ...,
         "minimum_cost_leaf_set": [...]}

    Raises ValueError for the input errors listed in the specification.
    Do not modify `tree`, and do not read any file.
    """
    # check if tree is a dictionary 
    if not isinstance(tree, dict):
        raise ValueError("Input tree must be a dictionary.")
    # check if the root_id is a non-empty string 
    root_id = tree.get("root_id")
    if not isinstance(root_id, str) or root_id == "":
        raise ValueError("Input tree must have a non-empty 'root_id' string.")
    # check if nodes is a non-empty list
    nodes = tree.get("nodes")
    if not isinstance(nodes, list) or len(nodes) == 0:
        raise ValueError("Input tree must have a non-empty 'nodes' list.")
    
    # check if each node is a dictionary with a non-empty string node_id and no duplicates
    nodes_by_id = {}
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError("Each node must be a dictionary.")
        
        node_id = node.get("node_id")
        if not isinstance(node_id, str) or node_id == "":
            raise ValueError("node_id must be a non-empty string.")
        
        if node_id in nodes_by_id:
            raise ValueError("duplicate node_id")
        
        nodes_by_id[node_id] = node
    
    # check if each node has a valid label, type, and cost (if LEAF)
    for node in nodes:
        node_label = node.get("label")
        if not isinstance(node_label, str) or node_label == "":
            raise ValueError("label must be a non-empty string.")
        
        node_type = node.get("type")
        if node_type not in ("AND", "OR", "LEAF"):
            raise ValueError("type must be 'AND', 'OR', or 'LEAF'.")
        
        if node_type == "LEAF":
            cost = node.get("cost")
            # True can be interpreted as 1, so need to check for bool explicitly
            if isinstance(cost, bool) or not isinstance(cost, (int, float)):
                    raise ValueError("cost must be number.")
                
            if not math.isfinite(cost) or cost < 0:
                raise ValueError("cost must be non-negative.")
            
            if node.get("children"):
                raise ValueError("LEAF nodes must not have children.")
        # AND and OR nodes must have a non-empty list of children
        else:
            children = node.get("children")
            if not isinstance(children, list) or len(children) < 2:
                raise ValueError("AND/OR node needs at least two children")
            
            for child_id in children:
                if not isinstance(child_id, str) or child_id == "":
                    raise ValueError("child_id must be a non-empty string.")
                if child_id not in nodes_by_id:
                    raise ValueError("child id does not exist")
            # check that children are distinct
            if len(set(children)) != len(children):
                raise ValueError("children must be distinct")
    if root_id not in nodes_by_id:
        raise ValueError("root_id does not exist")
    
    # count nodes, leaves, ANDs, ORs
    node_count = len(nodes)
    leaf_count = 0
    and_node_count = 0
    or_node_count = 0
    for node in nodes:
        if node["type"] == "LEAF":
            leaf_count += 1
        elif node["type"] == "AND":
            and_node_count += 1
        elif node["type"] == "OR":
            or_node_count += 1
    # compute depth, attack_path_count, minimum_cost, and minimum_cost_leaf_set
    def analyse_node(node_id):
        node = nodes_by_id[node_id]
        
        # if the node is a LEAF, return its metrics
        if node["type"] == "LEAF":
            return {"paths": 1, "steps": 1, "cost": node["cost"], "depth": 1, "leaf_set": [node_id]}
        
        # if the node is an AND or OR, recursively analyse its children
        child_results = [analyse_node(child_id) for child_id in node["children"]]
        
        # compute the depth of the node as 1 + max depth of its children
        depth = 1 + max(child["depth"] for child in child_results)
        
        # compute the metrics based on the node type
        if node["type"] == "AND":
            # for AND nodes, the number of paths is the product of the number of paths of its children
            paths = math.prod(child["paths"] for child in child_results)
            steps = sum(child["steps"] for child in child_results)
            cost = sum(child["cost"] for child in child_results)
            leaf_set = []
            for child in child_results:
                leaf_set.extend(child["leaf_set"]) # combine leaf sets from children
            leaf_set = sorted(leaf_set)  # remove duplicates
        else:  # OR node
            paths = sum(child["paths"] for child in child_results)
            steps = min(child["steps"] for child in child_results)
            cost = min(child["cost"] for child in child_results)
            # find the child with the minimum cost and get its leaf set
            candidates = []
            for child_id, child in zip(node["children"], child_results):
                candidates.append(
                    (child["cost"], child["steps"], tuple(child["leaf_set"]), child_id)
                )
            best = min(candidates)
            leaf_set = list(best[2])  # get the leaf set of the best child

        return {"paths": paths, "steps": steps, "cost": cost, "depth": depth, "leaf_set": leaf_set}
    # return the metrics in a dictionary
    
    root_result = analyse_node(root_id)
    return {
        "root_id": root_id,
        "root_label": nodes_by_id[root_id]["label"],
        "node_count": node_count,
        "leaf_count": leaf_count,
        "and_node_count": and_node_count,
        "or_node_count": or_node_count,
        "depth": root_result["depth"],
        "attack_path_count": root_result["paths"],
        "minimum_steps": root_result["steps"],
        "minimum_cost": root_result["cost"],
        "minimum_cost_leaf_set": root_result["leaf_set"]
    }
