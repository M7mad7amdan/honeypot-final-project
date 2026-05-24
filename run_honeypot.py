import threading
import time

from ssh_honeypot_paramiko import start_server
from fake_ftp import start_ftp
from fake_mysql import start_mysql
from fake_smb import start_smb
from fake_http import app


def start_http():
    app.run(
        host="0.0.0.0",
        port=8080,
        debug=False,
        use_reloader=False
    )


services = [
    ("SSH", start_server),
    ("FTP", start_ftp),
    ("HTTP", start_http),
    ("MYSQL", start_mysql),
    ("SMB", start_smb),
]


def run_service(name, target):

    try:

        print(f"[+] Starting {name} service...")

        target()

    except Exception as e:

        print(f"[!] {name} crashed: {e}")


if __name__ == "__main__":

    print("=" * 60)
    print("        HONEYNET CONTROLLER STARTED")
    print("=" * 60)

    for name, target in services:

        thread = threading.Thread(
            target=run_service,
            args=(name, target),
            daemon=True
        )

        thread.start()

        time.sleep(0.5)

    print("\n[+] All honeynet services are running:\n")

    print("    SSH   -> 2223")
    print("    FTP   -> 2121")
    print("    HTTP  -> 8080")
    print("    MYSQL -> 3306")
    print("    SMB   -> 1445")

    print("\n[+] Waiting for attackers...\n")

    while True:
        time.sleep(1)