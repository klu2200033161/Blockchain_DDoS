from scapy.all import sniff, IP, TCP, UDP, ICMP
from detector import detect_behavior, get_packets_per_second
from trust_engine import update_trust
from policy_engine import policy_decision
from enforcement import enforce, blocked_count
from socketio_instance import socketio
import time

last_emit = 0

def handle_packet(packet):
    global last_emit

    if IP not in packet:
        return

    now = time.time()
    if now - last_emit < 0.2:
        return

    last_emit = now

    ip = packet[IP].src

    protocol = "OTHER"
    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"

    behavior = detect_behavior(ip)
    trust = update_trust(ip, behavior)
    decision = policy_decision(trust)
    action = enforce(ip, decision)

    socketio.emit("traffic", {
        "ip": ip,
        "protocol": protocol,
        "behavior": behavior,
        "trust": trust,
        "decision": decision,
        "action": action,
        "pps": get_packets_per_second(),
        "blocked": blocked_count()
    })
