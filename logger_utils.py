import json
from datetime import datetime

LOG_FILE = "honeynet_logs.json"


def make_session_id(service, ip):
    clean_time = datetime.now().strftime("%Y%m%d-%H%M%S")
    clean_ip = ip.replace(".", "_")
    return f"{service}-{clean_ip}-{clean_time}"


def log_event(service, event_type, ip, session_id=None, username=None,
              password=None, command=None, data=None, risk="low",
              country=None, city=None, error=None):
    event = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "service": service,
        "type": event_type,
        "ip": ip,
        "session_id": session_id,
        "username": username,
        "password": password,
        "command": command,
        "data": data,
        "risk": risk,
        "country": country,
        "city": city,
        "error": error
    }

    with open(LOG_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")