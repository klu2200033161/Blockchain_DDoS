def policy_decision(trust):
    if trust <= 0:
        return "BLOCK"
    elif trust < 50:
        return "RESTRICT"
    return "ALLOW"
