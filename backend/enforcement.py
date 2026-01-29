blocked_ips = set()

def enforce(ip, decision):
    if ip in blocked_ips:
        return "Blocked"

    if decision == "BLOCK":
        blocked_ips.add(ip)
        return "Blocked"

    elif decision == "RESTRICT":
        return "Rate Limited"

    return "Allowed"

def blocked_count():
    return len(blocked_ips)
