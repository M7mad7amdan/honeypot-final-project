from flask import Flask, render_template_string
import json
from collections import Counter, defaultdict

app = Flask(__name__)

SSH_LOG_FILE = "ssh_logs.json"
HONEYNET_LOG_FILE = "honeynet_logs.json"


def read_json_lines(filename, default_service=None):
    logs = []
    try:
        with open(filename, "r", encoding="utf-8") as file:
            for line in file:
                if line.strip():
                    try:
                        log = json.loads(line)
                        if default_service and "service" not in log:
                            log["service"] = default_service
                        logs.append(log)
                    except json.JSONDecodeError:
                        pass
    except FileNotFoundError:
        pass
    return logs


def get_action(log):
    if log.get("command"):
        return log.get("command")
    if log.get("data") is not None:
        return str(log.get("data"))
    if log.get("reason"):
        return log.get("reason")
    if log.get("error"):
        return log.get("error")
    return ""


def get_risk(log):
    if log.get("type") == "alert":
        return "critical"
    if log.get("ai_score") and int(log.get("ai_score")) >= 70:
        return "high"
    if log.get("type") in ["admin_login", "database_query", "file_download", "probe_or_auth", "auth_or_probe"]:
        return "medium"
    if log.get("type") in ["error"]:
        return "medium"
    return "low"


@app.route("/")
def dashboard():
    ssh_logs = read_json_lines(SSH_LOG_FILE, "SSH")
    honeynet_logs = read_json_lines(HONEYNET_LOG_FILE)
    logs = ssh_logs + honeynet_logs

    logs = sorted(logs, key=lambda x: x.get("time", ""), reverse=True)

    total_events = len(logs)
    services = Counter(log.get("service", "UNKNOWN") for log in logs)
    ips = Counter(log.get("ip") for log in logs if log.get("ip"))
    event_types = Counter(log.get("type") for log in logs if log.get("type"))

    total_alerts = len([x for x in logs if x.get("type") == "alert"])
    total_logins = len([x for x in logs if x.get("type") in ["login", "admin_login"]])
    total_commands = len([x for x in logs if x.get("type") == "command"])
    total_downloads = len([x for x in logs if x.get("type") in ["file_download", "file_download_attempt"]])
    total_db_queries = len([x for x in logs if x.get("type") == "database_query"])

    top_actions = Counter(get_action(log) for log in logs if get_action(log))

    recent_logs = logs[:80]

    map_points = []
    for log in logs:
        country = log.get("country")
        city = log.get("city")
        ip = log.get("ip")

        if country and country != "Local Network" and country != "Unknown":
            map_points.append({
                "ip": ip,
                "country": country,
                "city": city or "",
                "service": log.get("service", "UNKNOWN"),
                "type": log.get("type", ""),
                "time": log.get("time", "")
            })

    html = """
<!DOCTYPE html>
<html>
<head>
    <title>Honeynet SOC Dashboard</title>
    <meta http-equiv="refresh" content="4">

    <link rel="stylesheet" href="https://unpkg.com/leaflet/dist/leaflet.css"/>

    <style>
        * { box-sizing: border-box; }

        body {
            font-family: Arial, sans-serif;
            background: radial-gradient(circle at top, #1e293b, #020617);
            color: white;
            padding: 24px;
            margin: 0;
        }

        .header h1 {
            margin: 0;
            font-size: 34px;
            letter-spacing: 1px;
        }

        .header p {
            color: #94a3b8;
            margin-top: 8px;
        }

        .status {
            display: inline-block;
            margin-top: 12px;
            padding: 8px 14px;
            background: rgba(34,197,94,0.15);
            color: #4ade80;
            border: 1px solid rgba(74,222,128,0.4);
            border-radius: 999px;
            font-weight: bold;
            font-size: 13px;
        }

        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
            gap: 16px;
            margin-top: 25px;
        }

        .card {
            background: linear-gradient(145deg, #1e293b, #0f172a);
            padding: 20px;
            border-radius: 16px;
            text-align: center;
            border: 1px solid rgba(148,163,184,0.15);
            box-shadow: 0 0 18px rgba(56,189,248,0.12);
        }

        .card h2 {
            margin: 0;
            font-size: 32px;
            color: #38bdf8;
        }

        .card p {
            margin: 8px 0 0;
            color: #cbd5e1;
            font-size: 14px;
        }

        .danger h2 { color: #f87171; }
        .warning h2 { color: #fbbf24; }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
            gap: 18px;
            margin-top: 24px;
        }

        .section {
            background: rgba(15,23,42,0.72);
            border: 1px solid rgba(148,163,184,0.12);
            border-radius: 16px;
            padding: 18px;
            box-shadow: 0 0 20px rgba(0,0,0,0.25);
        }

        .section h2 {
            margin-top: 0;
            font-size: 20px;
            color: #e2e8f0;
        }

        #map {
            height: 420px;
            border-radius: 14px;
            overflow: hidden;
            border: 1px solid #334155;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            background: #0f172a;
            border-radius: 12px;
            overflow: hidden;
        }

        th, td {
            padding: 10px;
            border-bottom: 1px solid #334155;
            text-align: left;
            font-size: 13px;
            vertical-align: top;
        }

        th {
            background: #334155;
            color: #f8fafc;
        }

        tr:hover { background: rgba(56,189,248,0.08); }

        .logs-table {
            display: block;
            overflow-x: auto;
            white-space: nowrap;
        }

        .badge {
            padding: 5px 9px;
            border-radius: 999px;
            font-size: 11px;
            font-weight: bold;
            display: inline-block;
            text-transform: uppercase;
        }

        .SSH { background: #2563eb; color: white; }
        .FTP { background: #16a34a; color: white; }
        .HTTP { background: #9333ea; color: white; }
        .MYSQL { background: #ea580c; color: white; }
        .SMB { background: #dc2626; color: white; }
        .UNKNOWN { background: #64748b; color: white; }

        .low { color: #4ade80; font-weight: bold; }
        .medium { color: #fbbf24; font-weight: bold; }
        .high { color: #fb923c; font-weight: bold; }
        .critical { color: #f87171; font-weight: bold; animation: pulse 1.2s infinite; }

        @keyframes pulse {
            0% { opacity: 1; }
            50% { opacity: 0.55; }
            100% { opacity: 1; }
        }

        .footer {
            text-align: center;
            color: #64748b;
            margin-top: 28px;
            font-size: 13px;
        }

        .empty {
            color: #94a3b8;
            font-style: italic;
        }
    </style>
</head>

<body>

<div class="header">
    <h1>Honeynet Security Operations Center</h1>
    <p>Multi-Service Honeynet Monitoring: SSH, FTP, HTTP, MySQL, SMB, AI Threat Detection, and World Attack Map</p>
    <div class="status">● LIVE HONEYNET MONITORING ENABLED</div>
</div>

<div class="cards">
    <div class="card"><h2>{{ total_events }}</h2><p>Total Events</p></div>
    <div class="card danger"><h2>{{ total_alerts }}</h2><p>Security Alerts</p></div>
    <div class="card"><h2>{{ total_logins }}</h2><p>Login Attempts</p></div>
    <div class="card"><h2>{{ total_commands }}</h2><p>SSH Commands</p></div>
    <div class="card warning"><h2>{{ total_downloads }}</h2><p>Download Attempts</p></div>
    <div class="card warning"><h2>{{ total_db_queries }}</h2><p>Database Queries</p></div>
</div>

<div class="section" style="margin-top:24px;">
    <h2>World Attack Map</h2>
    <div id="map"></div>
    {% if not map_points %}
        <p class="empty">No public GeoIP points yet. Local network attacks are logged but not plotted on the world map.</p>
    {% endif %}
</div>

<div class="grid">
    <div class="section">
        <h2>Service Activity</h2>
        <table>
            <tr><th>Service</th><th>Events</th></tr>
            {% for service, count in services.most_common() %}
            <tr>
                <td><span class="badge {{ service }}">{{ service }}</span></td>
                <td>{{ count }}</td>
            </tr>
            {% endfor %}
        </table>
    </div>

    <div class="section">
        <h2>Top Attackers</h2>
        <table>
            <tr><th>IP</th><th>Events</th></tr>
            {% for ip, count in ips.most_common(10) %}
            <tr><td>{{ ip }}</td><td>{{ count }}</td></tr>
            {% endfor %}
        </table>
    </div>

    <div class="section">
        <h2>Event Types</h2>
        <table>
            <tr><th>Type</th><th>Count</th></tr>
            {% for event_type, count in event_types.most_common(10) %}
            <tr><td>{{ event_type }}</td><td>{{ count }}</td></tr>
            {% endfor %}
        </table>
    </div>

    <div class="section">
        <h2>Top Actions / Commands / Queries</h2>
        <table>
            <tr><th>Action</th><th>Count</th></tr>
            {% for action, count in top_actions.most_common(10) %}
            <tr><td>{{ action }}</td><td>{{ count }}</td></tr>
            {% endfor %}
        </table>
    </div>
</div>

<div class="section" style="margin-top:24px;">
    <h2>Live Attack Feed</h2>
    <table class="logs-table">
        <tr>
            <th>Time</th>
            <th>Service</th>
            <th>Risk</th>
            <th>Type</th>
            <th>IP</th>
            <th>Country</th>
            <th>City</th>
            <th>Username</th>
            <th>Password</th>
            <th>Action / Data</th>
            <th>AI Score</th>
            <th>AI Type</th>
            <th>Error</th>
        </tr>

        {% for log in recent_logs %}
        {% set risk = get_risk(log) %}
        <tr>
            <td>{{ log.get("time", "") }}</td>
            <td><span class="badge {{ log.get('service', 'UNKNOWN') }}">{{ log.get("service", "UNKNOWN") }}</span></td>
            <td class="{{ risk }}">{{ risk }}</td>
            <td>{{ log.get("type", "") }}</td>
            <td>{{ log.get("ip", "") }}</td>
            <td>{{ log.get("country", "") }}</td>
            <td>{{ log.get("city", "") }}</td>
            <td>{{ log.get("username", "") }}</td>
            <td>{{ log.get("password", "") }}</td>
            <td>{{ get_action(log) }}</td>
            <td>{{ log.get("ai_score", "") }}</td>
            <td>{{ log.get("ai_attack_type", "") }}</td>
            <td>{{ log.get("error", "") }}</td>
        </tr>
        {% endfor %}
    </table>
</div>

<div class="footer">
    Multi-Service AI Honeynet SOC | Python Flask + Paramiko + FTP + HTTP + MySQL + SMB
</div>

<script src="https://unpkg.com/leaflet/dist/leaflet.js"></script>
<script>
    const map = L.map('map').setView([31.9522, 35.2332], 3);

    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        maxZoom: 18
    }).addTo(map);

    const points = {{ map_points | tojson }};

    const cityCoords = {
        "United States": [37.0902, -95.7129],
        "Germany": [51.1657, 10.4515],
        "France": [46.2276, 2.2137],
        "United Kingdom": [55.3781, -3.4360],
        "Russia": [61.5240, 105.3188],
        "China": [35.8617, 104.1954],
        "India": [20.5937, 78.9629],
        "Turkey": [38.9637, 35.2433],
        "Palestine": [31.9522, 35.2332],
        "Israel": [31.0461, 34.8516],
        "Brazil": [-14.2350, -51.9253],
        "Canada": [56.1304, -106.3468],
        "Netherlands": [52.1326, 5.2913]
    };

    points.forEach(p => {
        const coords = cityCoords[p.country];
        if (coords) {
            L.circleMarker(coords, {
                radius: 8,
                fillOpacity: 0.8
            }).addTo(map).bindPopup(
                `<b>${p.service}</b><br>
                 IP: ${p.ip}<br>
                 Country: ${p.country}<br>
                 City: ${p.city}<br>
                 Type: ${p.type}<br>
                 Time: ${p.time}`
            );
        }
    });
</script>

</body>
</html>
    """

    return render_template_string(
        html,
        logs=logs,
        recent_logs=recent_logs,
        total_events=total_events,
        total_alerts=total_alerts,
        total_logins=total_logins,
        total_commands=total_commands,
        total_downloads=total_downloads,
        total_db_queries=total_db_queries,
        services=services,
        ips=ips,
        event_types=event_types,
        top_actions=top_actions,
        map_points=map_points,
        get_action=get_action,
        get_risk=get_risk
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)