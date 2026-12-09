"""CYBR3000 Assignment Task 2 - Qualitative Security Risk Assessment.

Implement the rules given in the Assignment Specification, section "Task 2".
The specification is authoritative; this file only summarises the interface.
"""


def assess_risks(records: list[dict], matrix: dict) -> dict:
    """Score, rate and rank several qualitative risks.

    records -- list of risk records (see "Risk record")
    matrix  -- supplied likelihoods, consequences and risk levels (see "Matrix").
               The levels may arrive unsorted, and their names are not fixed.

    Returns a dictionary shaped like this, where each ranking entry keeps every
    input field of its record and adds the three calculated fields:

        {"rankings": [{"risk_id": ..., "asset": ..., "threat": ...,
                       "vulnerability": ..., "likelihood": ...,
                       "consequence": ..., "existing_controls": [...],
                       "risk_score": ..., "level_of_risk": ...,
                       "risk_priority": ...}, ...]}

    Raises ValueError for the input errors listed in the specification.
    Do not modify `records` or `matrix`, and do not read any file.
    """
    # check the matrix is a dictionary
    if not isinstance(matrix, dict):
        raise ValueError("matrix must be a dictionary")
    
    # check likelihoods
    likelihoods = matrix.get("likelihoods")
    if not isinstance(likelihoods, dict) or len(likelihoods) == 0:
        raise ValueError("likelihoods must be a non-empty dictionary")
    
    # value must be a non-negative integer, and names must be non-empty strings. 
    # All values must be unique.
    seen_values = set()
    for key, value in likelihoods.items():
        if not isinstance(key, str) or key == "":
            raise ValueError("likelihoods names must be non-empty strings")
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("likelihoods values must be non-negative integers")
        if value in seen_values:
            raise ValueError("likelihoods must have unique values")
        seen_values.add(value)
    
    # check consequences (same rules as likelihoods)
    consequences = matrix.get("consequences")
    if not isinstance(consequences, dict) or len(consequences) == 0:
        raise ValueError("consequences must be a non-empty dictionary")
    # value must be a non-negative integer, and names must be non-empty strings. 
    # All values must be unique.
    seen_values = set()
    for key, value in consequences.items():
        if not isinstance(key, str) or key == "":
            raise ValueError("consequences names must be non-empty strings")
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("consequences values must be non-negative integers")
        if value in seen_values:
            raise ValueError("consequences must have unique values")
        seen_values.add(value)
        
    # check risk_levels; non-empty list. 
    # Each level has a non-empty name and a unique positive integer minimum
    # at least one level minimum is 1
    risk_levels = matrix.get("levels")
    if not isinstance(risk_levels, list) or len(risk_levels) == 0:
        raise ValueError("risk_levels must be a non-empty list")
    
    seen_minimums = set()
    for level in risk_levels:
        if not isinstance(level, dict):
            raise ValueError("risk_levels must be a list of dictionaries")
        
        name = level.get("name")
        if not isinstance(name, str) or name == "":
                    raise ValueError("risk_levels names must be non-empty strings")
                
        minimum = level.get("minimum")
        if isinstance(minimum, bool) or not isinstance(minimum, int) or minimum <= 0:
            raise ValueError("risk_levels minimums must be positive integers")
        if minimum in seen_minimums:
            raise ValueError("risk_levels must have unique minimums")
        seen_minimums.add(minimum)
    if 1 not in seen_minimums:
        raise ValueError("at least one risk_level minimum must be 1")
    
    # Check records is a list of dictionaries, each with the required fields
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    
    seen_risk_ids = set()
    for record in records:
        # check each record is a dictionary
        if not isinstance(record, dict):
            raise ValueError("each record must be a dictionary")
        
        # risk_id must be a non-empty string and unique
        risk_id = record.get("risk_id")
        if not isinstance(risk_id, str) or risk_id == "":
            raise ValueError("risk_id must be a non-empty string")
        if risk_id in seen_risk_ids:
            raise ValueError("risk_id must be unique")
        seen_risk_ids.add(risk_id)
        
        # asset, threat, vulnerability must be non-empty strings
        for field in ["asset", "threat", "vulnerability"]:
            value = record.get(field)
            if not isinstance(value, str) or value == "":
                raise ValueError(f"{field} must be a non-empty string")
        
        #likelihood must be non-empty strings and must be one of the likelihoods in the matrix
        likelihood = record.get("likelihood")
        if not isinstance(likelihood, str) or likelihood not in likelihoods:
            raise ValueError("unknown likelihood")
        
        # consequence must be non-empty strings and must be one of the consequences in the matrix
        consequence = record.get("consequence")
        if not isinstance(consequence, str) or consequence not in consequences:
            raise ValueError("unknown consequence")
        
        #existing_controls must be a list of non-empty strings
        existing_controls = record.get("existing_controls")
        if not isinstance(existing_controls, list):
            raise ValueError("existing_controls must be a list")
        for control in existing_controls:
            if not isinstance(control, str) or control == "":
                raise ValueError("existing_controls must be a list of non-empty strings")
        
    result = []
    # Calculate risk score likelihoods * consequences
    for record in records:
        score = likelihoods[record["likelihood"]] * consequences[record["consequence"]]
            
        # find the highest level where minimum <= score
        level_name = None
        best_minimum = 0
        for level in risk_levels:
            if level["minimum"] <= score and level["minimum"] > best_minimum:
                best_minimum = level["minimum"]
                level_name = level["name"]
                    
        # Add the calculated fields to the record
        # cannot modify the original record, so create a new dictionary
        entry = dict(record)  
        entry["existing_controls"] = list(record["existing_controls"])  # make a copy of the list
        entry["risk_score"] = score
        entry["level_of_risk"] = level_name
        result.append(entry)
        
    def sort_key(entry):
        # sort by risk_score descending, then by risk_id ascending
        return (-entry["risk_score"], entry["risk_id"]) # since the risk score is from big to small
                                                        # the risk_id is from small to big, 
                                                        # so use the negative sign to sort the risk_score in descending order
    result = sorted(result, key=sort_key)   
 
    for position, entry in enumerate(result):
        entry["risk_priority"] = position + 1  # rank starts from 1
    return {"rankings": result}