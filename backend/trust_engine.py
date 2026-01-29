from collections import defaultdict

trust_scores = defaultdict(lambda: 100)

def update_trust(ip, behavior):
    if behavior == "suspicious":
        trust_scores[ip] -= 20
    elif behavior == "malicious":
        trust_scores[ip] -= 50

    return trust_scores[ip]
