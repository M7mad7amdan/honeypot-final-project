from flask import Flask, request, Response
from logger_utils import log_event, make_session_id

app = Flask(__name__)


def get_session_id():
    ip = request.remote_addr
    return make_session_id("HTTP", ip)


def page(title, content):
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{title} | NovaTech Internal</title>
        <style>
            * {{
                box-sizing: border-box;
            }}

            body {{
                margin: 0;
                font-family: "Segoe UI", Arial, sans-serif;
                background: #f3f6fb;
                color: #1f2937;
            }}

            .topbar {{
                background: #0f172a;
                color: white;
                padding: 16px 36px;
                display: flex;
                justify-content: space-between;
                align-items: center;
                box-shadow: 0 4px 18px rgba(0,0,0,0.25);
            }}

            .brand {{
                font-size: 22px;
                font-weight: bold;
                letter-spacing: 0.5px;
            }}

            .brand span {{
                color: #38bdf8;
            }}

            .nav a {{
                color: #cbd5e1;
                margin-left: 20px;
                text-decoration: none;
                font-size: 14px;
            }}

            .nav a:hover {{
                color: white;
            }}

            .hero {{
                background: linear-gradient(135deg, #1e3a8a, #0f172a);
                color: white;
                padding: 50px 42px;
            }}

            .hero h1 {{
                margin: 0;
                font-size: 34px;
            }}

            .hero p {{
                color: #cbd5e1;
                margin-top: 10px;
            }}

            .container {{
                max-width: 1150px;
                margin: 28px auto;
                padding: 0 24px;
            }}

            .grid {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
                gap: 18px;
            }}

            .card {{
                background: white;
                border-radius: 16px;
                padding: 22px;
                box-shadow: 0 8px 24px rgba(15,23,42,0.08);
                border: 1px solid #e5e7eb;
            }}

            .card h3 {{
                margin-top: 0;
                color: #0f172a;
            }}

            .card p {{
                color: #64748b;
                font-size: 14px;
            }}

            .btn {{
                display: inline-block;
                background: #2563eb;
                color: white;
                padding: 10px 14px;
                border-radius: 10px;
                text-decoration: none;
                border: none;
                cursor: pointer;
            }}

            .btn:hover {{
                background: #1d4ed8;
            }}

            input, textarea {{
                width: 100%;
                padding: 12px;
                border: 1px solid #cbd5e1;
                border-radius: 10px;
                margin-top: 8px;
                font-family: inherit;
            }}

            table {{
                width: 100%;
                border-collapse: collapse;
                background: white;
                border-radius: 14px;
                overflow: hidden;
                box-shadow: 0 8px 24px rgba(15,23,42,0.08);
            }}

            th {{
                background: #0f172a;
                color: white;
                text-align: left;
                padding: 13px;
            }}

            td {{
                padding: 13px;
                border-bottom: 1px solid #e5e7eb;
            }}

            .terminal {{
                background: #020617;
                color: #22c55e;
                padding: 20px;
                border-radius: 14px;
                font-family: Consolas, monospace;
                white-space: pre-wrap;
                min-height: 120px;
            }}

            .warning {{
                background: #fff7ed;
                color: #9a3412;
                border: 1px solid #fed7aa;
                padding: 14px;
                border-radius: 12px;
                margin-bottom: 18px;
            }}

            .footer {{
                text-align: center;
                color: #64748b;
                font-size: 13px;
                padding: 30px;
            }}
        </style>
    </head>
    <body>
        <div class="topbar">
            <div class="brand">NovaTech <span>Internal Systems</span></div>
            <div class="nav">
                <a href="/">Dashboard</a>
                <a href="/admin">Admin</a>
                <a href="/employees">Employees</a>
                <a href="/backup">Backups</a>
                <a href="/db">Database</a>
                <a href="/server-status">Status</a>
            </div>
        </div>

        {content}

        <div class="footer">
            NovaTech Internal Portal · Authorized Staff Only · Security Monitoring Enabled
        </div>
    </body>
    </html>
    """


@app.route("/")
def home():
    ip = request.remote_addr
    session_id = get_session_id()
    log_event("HTTP", "visit", ip, session_id=session_id, data="/", risk="low")

    content = """
    <div class="hero">
        <h1>Corporate Internal Portal</h1>
        <p>Central access point for administrative systems, employee records, database tools, and backup services.</p>
    </div>

    <div class="container">
        <div class="warning">
            Notice: This system is restricted to NovaTech employees and monitored by the security operations team.
        </div>

        <div class="grid">
            <div class="card">
                <h3>Admin Panel</h3>
                <p>Access privileged administrative controls and internal user management.</p>
                <a class="btn" href="/admin">Open Admin</a>
            </div>

            <div class="card">
                <h3>Employees Directory</h3>
                <p>View internal employee records, departments, and corporate emails.</p>
                <a class="btn" href="/employees">View Employees</a>
            </div>

            <div class="card">
                <h3>Database Backup</h3>
                <p>Restricted access to database dumps, config files, and backup archives.</p>
                <a class="btn" href="/backup">Open Backups</a>
            </div>

            <div class="card">
                <h3>Database Console</h3>
                <p>Internal SQL console for database administrators and system engineers.</p>
                <a class="btn" href="/db">Open Console</a>
            </div>

            <div class="card">
                <h3>Server Status</h3>
                <p>Monitor internal Linux services, uptime, and production service state.</p>
                <a class="btn" href="/server-status">View Status</a>
            </div>
        </div>
    </div>
    """

    return page("Dashboard", content)


@app.route("/admin", methods=["GET", "POST"])
def admin():
    ip = request.remote_addr
    session_id = get_session_id()

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        log_event(
            "HTTP",
            "admin_login",
            ip,
            session_id=session_id,
            username=username,
            password=password,
            risk="high"
        )

        content = """
        <div class="container">
            <div class="card">
                <h2>Authentication Failed</h2>
                <p>The username or password is incorrect.</p>
                <a class="btn" href="/admin">Try Again</a>
            </div>
        </div>
        """
        return page("Admin Login", content)

    log_event("HTTP", "visit", ip, session_id=session_id, data="/admin", risk="medium")

    content = """
    <div class="container">
        <div class="card" style="max-width:480px;margin:auto;">
            <h2>Administrator Login</h2>
            <p>Enter your corporate administrator credentials.</p>

            <form method="POST">
                <label>Username</label>
                <input name="username" placeholder="admin">

                <br><br>

                <label>Password</label>
                <input name="password" type="password" placeholder="Password">

                <br><br>

                <button class="btn" type="submit">Sign In</button>
            </form>
        </div>
    </div>
    """
    return page("Admin Login", content)


@app.route("/employees")
def employees():
    ip = request.remote_addr
    session_id = get_session_id()

    log_event("HTTP", "visit", ip, session_id=session_id, data="/employees", risk="medium")

    content = """
    <div class="container">
        <h2>Employee Directory</h2>

        <table>
            <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Department</th>
                <th>Email</th>
                <th>Role</th>
            </tr>
            <tr><td>101</td><td>John Smith</td><td>IT Operations</td><td>john.smith@novatech.local</td><td>Systems Engineer</td></tr>
            <tr><td>102</td><td>Sarah Connor</td><td>Human Resources</td><td>sarah.connor@novatech.local</td><td>HR Manager</td></tr>
            <tr><td>103</td><td>Michael Brown</td><td>Database</td><td>michael.brown@novatech.local</td><td>Database Administrator</td></tr>
            <tr><td>104</td><td>Emily Davis</td><td>Finance</td><td>emily.davis@novatech.local</td><td>Finance Officer</td></tr>
        </table>
    </div>
    """
    return page("Employees", content)


@app.route("/backup")
def backup():
    ip = request.remote_addr
    session_id = get_session_id()

    log_event("HTTP", "visit", ip, session_id=session_id, data="/backup", risk="high")

    content = """
    <div class="container">
        <h2>Restricted Backup Repository</h2>
        <div class="warning">
            Warning: Backup files contain sensitive system data. All download attempts are logged.
        </div>

        <table>
            <tr><th>File</th><th>Type</th><th>Size</th><th>Action</th></tr>
            <tr><td>backup.sql</td><td>Database Dump</td><td>42 MB</td><td><a class="btn" href="/download/backup.sql">Download</a></td></tr>
            <tr><td>users.csv</td><td>User Export</td><td>1.8 MB</td><td><a class="btn" href="/download/users.csv">Download</a></td></tr>
            <tr><td>config.env</td><td>Environment Config</td><td>4 KB</td><td><a class="btn" href="/download/config.env">Download</a></td></tr>
        </table>
    </div>
    """
    return page("Backups", content)


@app.route("/download/<filename>")
def download(filename):
    ip = request.remote_addr
    session_id = get_session_id()

    log_event(
        "HTTP",
        "file_download_attempt",
        ip,
        session_id=session_id,
        data=filename,
        risk="high"
    )

    fake_files = {
        "backup.sql": "CREATE DATABASE company_db;\\nUSE company_db;\\nCREATE TABLE employees(id INT, name VARCHAR(50));\\n",
        "users.csv": "id,username,role\\n1,admin,administrator\\n2,dbadmin,database_admin\\n",
        "config.env": "DB_HOST=localhost\\nDB_USER=admin\\nDB_PASS=FakePassword123\\n"
    }

    content = fake_files.get(filename, "File not found")

    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@app.route("/db", methods=["GET", "POST"])
def database_console():
    ip = request.remote_addr
    session_id = get_session_id()
    output = ""

    if request.method == "POST":
        query = request.form.get("query", "").strip()

        log_event(
            "HTTP",
            "database_query",
            ip,
            session_id=session_id,
            command=query,
            risk="high"
        )

        q = query.lower()

        if q == "show databases;":
            output = "company_db\\nemployees_db\\nfinance_db\\nbackup_db"
        elif q == "show tables;":
            output = "users\\nemployees\\npayments\\nsystem_logs"
        elif "select" in q and "employees" in q:
            output = "id | name | department\\n1 | John Smith | IT\\n2 | Sarah Connor | HR\\n3 | Michael Brown | Database"
        elif "select" in q and "users" in q:
            output = "id | username | role\\n1 | admin | administrator\\n2 | dbadmin | database_admin\\n3 | backup | backup_operator"
        elif q.startswith("use "):
            output = "Database changed"
        elif q == "":
            output = ""
        else:
            output = "ERROR 1064 (42000): You have an error in your SQL syntax"

    else:
        log_event("HTTP", "visit", ip, session_id=session_id, data="/db", risk="medium")

    content = f"""
    <div class="container">
        <h2>Internal Database Console</h2>
        <p>MySQL administrative console for internal database operations.</p>

        <form method="POST">
            <textarea name="query" rows="6" placeholder="SHOW DATABASES;"></textarea>
            <br><br>
            <button class="btn" type="submit">Execute Query</button>
        </form>

        <h3>Query Output</h3>
        <div class="terminal">{output}</div>

        <h3>Sample Queries</h3>
        <div class="terminal">SHOW DATABASES;
SHOW TABLES;
SELECT * FROM employees;
SELECT * FROM users;
USE company_db;</div>
    </div>
    """
    return page("Database Console", content)


@app.route("/server-status")
def server_status():
    ip = request.remote_addr
    session_id = get_session_id()

    log_event("HTTP", "visit", ip, session_id=session_id, data="/server-status", risk="medium")

    content = """
    <div class="container">
        <h2>Production Server Status</h2>

        <div class="grid">
            <div class="card">
                <h3>Web Server</h3>
                <p>Status: Online</p>
                <p>Apache/2.4.41</p>
            </div>

            <div class="card">
                <h3>Database</h3>
                <p>Status: Online</p>
                <p>MySQL 5.7.31</p>
            </div>

            <div class="card">
                <h3>SSH Access</h3>
                <p>Status: Online</p>
                <p>OpenSSH compatible</p>
            </div>

            <div class="card">
                <h3>Backup Service</h3>
                <p>Status: Online</p>
                <p>Last backup: 02:15 AM</p>
            </div>
        </div>

        <br>

        <div class="terminal">Ubuntu Server 20.04 LTS
Uptime: 14 days, 06:22
Load Average: 0.18, 0.21, 0.19
Internal IP: 10.0.0.15
Environment: Production</div>
    </div>
    """
    return page("Server Status", content)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)