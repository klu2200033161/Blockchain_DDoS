from collections import defaultdict
import time

packet_count = defaultdict(int)
last_reset = time.time()

GLOBAL_PACKET_COUNT = 0
PACKETS_PER_SECOND = 0

def detect_behavior(ip):
    global last_reset, GLOBAL_PACKET_COUNT, PACKETS_PER_SECOND

    now = time.time()
    packet_count[ip] += 1
    GLOBAL_PACKET_COUNT += 1

    # reset every 1 second
    if now - last_reset >= 1:
        PACKETS_PER_SECOND = GLOBAL_PACKET_COUNT
        GLOBAL_PACKET_COUNT = 0
        packet_count.clear()
        last_reset = now

    if packet_count[ip] > 100:
        return "malicious"
    elif packet_count[ip] > 50:
        return "suspicious"
    return "normal"

def get_packets_per_second():
    return PACKETS_PER_SECOND
