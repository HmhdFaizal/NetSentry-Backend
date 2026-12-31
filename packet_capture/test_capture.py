import time
from scapy.all import TCP, UDP, ICMP, IP, IPv6, sniff
from feature_extraction.traffic_features import (
    process_packet,
    calculate_flow_features,
    expire_old_flows,
)

# Stores all currently active network flows
all_flows = {}

# Periodic cleanup settings
CLEANUP_INTERVAL = 5  # Check for expired flows every 5 seconds
FLOW_TIMEOUT = 60     # Expire a flow if inactive for 60 seconds
last_cleanup_time = time.time()


def packet_callback(packet):
    """Extract packet details, update the flow tracker, and periodically expire old flows."""
    global last_cleanup_time

    # Step 1: Extract source and destination IP addresses
    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst
    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst
    else:
        return

    # Step 2: Identify the protocol and extract ports
    if TCP in packet:
        protocol = "TCP"
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
    elif UDP in packet:
        protocol = "UDP"
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)
    elif ICMP in packet:
        protocol = "ICMP"
        source_port = 0
        destination_port = 0
    else:
        protocol = "OTHER"
        source_port = 0
        destination_port = 0

    # Step 3: Build the 7-field record matching our module contract
    packet_record = {
        "src_ip": source,
        "src_port": source_port,
        "dst_ip": destination,
        "dst_port": destination_port,
        "protocol": protocol,
        "packet_length": len(packet),
        "timestamp": float(packet.time),
    }

    # Step 4: Hand the record to the flow tracker
    process_packet(packet_record, all_flows)

    # Step 5: Display the captured packet
    print(
        f"{source}:{source_port} -> "
        f"{destination}:{destination_port} | "
        f"{protocol} | {len(packet)} bytes"
    )

    # Step 6: Periodically expire inactive flows
    current_time = time.time()
    if current_time - last_cleanup_time >= CLEANUP_INTERVAL:
        expired = expire_old_flows(all_flows, timeout_seconds=FLOW_TIMEOUT)
        if expired:
            print(f"[Cleanup] Expired {len(expired)} inactive flow(s).")
        last_cleanup_time = current_time


if __name__ == "__main__":
    print("NetSentry packet monitor starting...")
    print("Waiting to capture 10 IP packets...")

    sniff(
        prn=packet_callback,
        count=10,
        store=False,
        lfilter=lambda packet: IP in packet or IPv6 in packet,
    )

    print("\nCapture finished.")

    # Flush any flows that expired during the capture
    completed_flows = expire_old_flows(all_flows, timeout_seconds=FLOW_TIMEOUT)
    for flow in completed_flows:
        print("\nExpired flow:")
        print("Flow key:", flow["flow_key"])
        print("Features:", flow["features"])

    # Display flows that are still active
    print("\nActive flows:")
    for flow_key, stats in all_flows.items():
        print("Flow key:", flow_key)
        print("Features:", calculate_flow_features(stats))