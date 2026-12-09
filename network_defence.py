"""CYBR3000 Assignment Task 4 - Network Attack Detection and Simple Defence.

Implement the rules given in the Assignment Specification, section "Task 4".
The specification is authoritative; this file only summarises the interface.

The two functions below are marked separately: analyse_network_attacks is
always tested with event dictionaries supplied directly, so a fault in
parse_traffic cannot remove the detection marks.

Simulation only: this code does not open sockets, send packets, scan a real
host, spoof a source address or modify any firewall.
"""

import ipaddress

FLAG_MAP = {"SYN":  "S", "ACK": "A","RST": "R"}
DISCARDED_FLAGS = ("FIN-ACK", "PSH-ACK", "FIN", "SYN-ACK")

SETTING_MINIMUMS = {
    "scan_window": 1, # positive integer, in milliseconds
    "scan_threshold": 2, # integer at least 2
    "half_open_window": 1,
    "half_open_threshold": 2,
    "rate_limit_per_second": 1, # positive integer
}

def parse_traffic(lines: list[str]) -> dict:
    
    """Turn raw capture-log lines into the event dictionaries used below.

    lines -- the capture log, already in memory, one string per line
             (see "Capture log format" for the eleven fields, the flag mapping
             table, and the ordered steps that classify each line)

    Returns a dictionary shaped like this, with the events in input order;
    sorting is the job of analyse_network_attacks:

        {"events": [{"event_id": ..., "timestamp": ..., "src_ip": ...,
                     "dst_ip": ..., "src_port": ..., "dst_port": ...,
                     "flags": ...}, ...],
         "ignored_count": ...,
         "malformed_count": ...}

    A malformed line is counted, not raised; only a `lines` argument that is not
    a list of strings raises ValueError. Do not open the log file yourself.
    """
    # check that lines is a list of strings
    if not isinstance(lines, list):
        raise ValueError("lines must be a list")
    for line in lines:
        if not isinstance(line, str):
            raise ValueError("lines must be a list of strings")
    
    events = []
    ignored_count = 0
    malformed_count = 0
    for line in lines:
        stripped = line.strip()
        # rule 1: ignore empty lines or lines starting with '#'
        if stripped == "" or stripped.startswith("#"):
            continue
        # rule 2: if the field vount is not 11, count as malformed
        fields = stripped.split()
        if len(fields) != 11:
            malformed_count += 1
            continue
        
        ts, event_id, src_mac, dst_mac, proto, src_ip, src_port, dst_ip, dst_port, flags, length = fields
        
        # rule 3: check the proto is it TCP
        if proto != "TCP":
            ignored_count += 1
            continue
        # rule 4:  flag token appears in neither column
        if flags not in FLAG_MAP and flags not in DISCARDED_FLAGS:
            malformed_count += 1
            continue
        # rule 5: if the flag in DISCARDED_FLAGS, count as ignored
        if flags in DISCARDED_FLAGS:
            ignored_count += 1
            continue
        event_flag = FLAG_MAP[flags]
        
        # rule 6: transfer string to integer and verify IP address
        try:
            #non-negative integer, in milliseconds
            timestamp = int(ts) 
            # integer from 1 to 65535
            src_port_num = int(src_port) 
            dst_port_num = int(dst_port)
            # non-empty string containing a valid IPv4 address
            ipaddress.IPv4Address(src_ip)
            ipaddress.IPv4Address(dst_ip)
        except (ValueError, ipaddress.AddressValueError):
            malformed_count += 1
            continue
        
        # rule 6b: verify the integer ranges for ports
        if timestamp < 0 or not (1 <= src_port_num <= 65535) or not (1 <= dst_port_num <= 65535):
            malformed_count += 1
            continue
        
        # rule 7: if all checks pass, add the event to the list
        events.append({
            "timestamp": timestamp,
            "event_id": event_id,
            "src_ip": src_ip,
            "src_port": src_port_num,
            "dst_ip": dst_ip,
            "dst_port": dst_port_num,
            "flags": event_flag,
        })
            
    return {"events": events, "ignored_count": ignored_count, "malformed_count": malformed_count}
          
    
    


def analyse_network_attacks(events: list[dict], settings: dict) -> dict:
    """Detect a vertical port scan and a SYN-flood pattern, then build rules.

    events   -- list of event dictionaries (see "Event model"). Timestamps are
                integer milliseconds and may arrive out of order.
    settings -- windows, thresholds and the rate limit (see "Settings,
                validation and return value")

    Returns a dictionary with exactly these four keys. All four are always
    present, even when a list is empty:

        {"scan_alerts": [...],
         "syn_flood_alerts": [...],
         "scan_rules": [...],
         "syn_flood_rules": [...]}

    Raises ValueError for the input errors listed in the specification.
    Do not modify `events` or `settings`, and do not read any file.
    """
    # verify settings against minimums
    if not isinstance(settings, dict):
        raise ValueError("Settings must be a dictionary")
    for key, minimum in SETTING_MINIMUMS.items():
        value = settings.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ValueError(f"{key} must be an integer of at least {minimum}")
    
    # verify events 
    if not isinstance(events, list):
        raise ValueError("Events must be a list")
    
    seen_ids = set()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Each event must be a dictionary")
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or event_id == "":
            raise ValueError("Event_id must be a non-empty string")
        if event_id in seen_ids:
            raise ValueError("duplicate event_id")
        seen_ids.add(event_id)
        
        # verify that the timestamp is a non-negative integer
        timestamp = event.get("timestamp")
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
            raise ValueError("Timestamp must be a non-negative integer")
        
        for field in ("src_ip", "dst_ip"):
            value = event.get(field)
            if not isinstance(value, str):
                raise ValueError(f"{field} must be a string")
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                raise ValueError(f"{field} must be a valid IP address")
        for field in ("src_port", "dst_port"):
            port = event.get(field)
            if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
                raise ValueError(f"{field} must be an integer between 0 and 65535")
        
        if event.get("flags") not in ("S", "A", "R"):
            raise ValueError("Flags must be one of 'S', 'A', or 'R'")
    
    # sort events by timestamp
    def event_sort(event):
        return (event["timestamp"], event["event_id"])
    sorted_events = sorted(events, key=event_sort)
    
    # vertical scan 
    scan_window = settings["scan_window"]
    scan_threshold = settings["scan_threshold"]
    
    attempts = {}
    alerted_pairs = set() 
    scan_alerts = []
    
    for event in sorted_events:
        # only track SYN attempts for vertical scan detection
        if event["flags"] != "S":
            continue
        
        pair = (event["src_ip"], event["dst_ip"])
        now = event["timestamp"]
        if pair not in attempts:
            attempts[pair] = []
        attempts[pair].append((now, event["dst_port"]))
        
        # remove outdated attempts outside the scan window
        new_list = []
        for (t, p) in attempts[pair]:
            if now - t <= scan_window:
                new_list.append((t, p))
        attempts[pair] = new_list
        
        # To count distinct destination ports for the current source-destination pair
        distinct_ports = set()
        for (t, p) in attempts[pair]:
            distinct_ports.add(p)
            
        # if the number of distinct destination ports exceeds the scan threshold, raise an alert
        if pair not in alerted_pairs and len(distinct_ports) >= scan_threshold:
            alerted_pairs.add(pair)
            scan_alerts.append({
                "alert_type": "VERTICAL_SCAN", 
                "src_ip": pair[0],
                "dst_ip": pair[1],
                "first_timestamp": attempts[pair][0][0],
                "detected_timestamp": now,
                "distinct_port_count": len(distinct_ports),
            })
    
    # SYN flood detection
    half_open_window = settings["half_open_window"]
    half_open_threshold = settings["half_open_threshold"]
    
    pending = {}
    alerted_taget = set()
    syn_flood_alerts = []
    
    for event in sorted_events:
        now = event["timestamp"]
        
        # remove outdated pending connections outside the half-open window
        new_pending = {}
        for key, value in pending.items():
            if value >= now - half_open_window:
                new_pending[key] = value
        pending = new_pending
        
        # S = add, A or R remove
        connection = (event["src_ip"], event["src_port"], event["dst_ip"], event["dst_port"])
        if event["flags"] == "S":
            pending[connection] = now
        else: # A or R
            if connection in pending:
                del pending[connection]
            continue
        
        # stop counting if it alerted
        target = (event["dst_ip"], event["dst_port"]) 
        if target in alerted_taget:
            continue
        
        # count the number of pending half-open connections for the current target
        timestamps = []
        sources = set()
        for (src_ip, src_port, dst_ip, dst_port), start in pending.items():
            if (dst_ip, dst_port) == target:
                timestamps.append(start)
                sources.add(src_ip)
        
        # if the number of pending half-open connections exceeds the threshold, raise an alert
        if len(timestamps) >= half_open_threshold:
            alerted_taget.add(target)
            syn_flood_alerts.append({
                "alert_type": "SYN_FLOOD",
                "dst_ip": target[0],
                "dst_port": target[1],
                "first_timestamp": min(timestamps),
                "detected_timestamp": now,
                "half_open_count": len(timestamps),
                "distinct_source_count": len(sources),
            })
        
    # create the defence rule
    scan_rules = []
    for alert in scan_alerts:
        scan_rules.append({
            "action": "DENY",
            "protocol": "TCP",
            "src_ip": alert["src_ip"],
            "dst_ip": alert["dst_ip"],
            "reason": "VERTICAL_SCAN",
        })
    
    syn_flood_rules = []
    for alert in syn_flood_alerts:
        syn_flood_rules.append({
            "action": "RATE_LIMIT",
            "protocol": "TCP",
            "dst_ip": alert["dst_ip"],
            "dst_port": alert["dst_port"],
            "tcp_flags": "S",
            "limit_per_second": settings["rate_limit_per_second"],
            "reason": "SYN_FLOOD",
        })
    
    # sort the output by using lambda functions
    # scan_alerts：detected_timestamp → src_ip → dst_ip
    def scan_alert_key(a):
        return (a["detected_timestamp"], a["src_ip"], a["dst_ip"])
    scan_alerts = sorted(scan_alerts, key=scan_alert_key)
    # syn_flood_alerts：detected_timestamp → dst_ip → dst_port
    def syn_alert_key(a):
        return (a["detected_timestamp"], a["dst_ip"], a["dst_port"])
    syn_flood_alerts = sorted(syn_flood_alerts, key=syn_alert_key)
     # scan_rules：src_ip → dst_ip
    def scan_rule_key(r):
        return (r["src_ip"], r["dst_ip"])
    scan_rules = sorted(scan_rules, key=scan_rule_key)
    # syn_flood_rules：dst_ip → dst_port
    def syn_rule_key(r):
        return (r["dst_ip"], r["dst_port"])
    syn_flood_rules = sorted(syn_flood_rules, key=syn_rule_key)
    
    return {
        "scan_alerts": scan_alerts,
        "syn_flood_alerts": syn_flood_alerts,
        "scan_rules": scan_rules,
        "syn_flood_rules": syn_flood_rules,
    }