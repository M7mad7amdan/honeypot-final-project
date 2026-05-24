import socket
import threading

from logger_utils import log_event, make_session_id

HOST = "0.0.0.0"
PORT = 3306


def handle_client(client, addr):
    ip = addr[0]
    session_id = make_session_id("MYSQL", ip)

    print(f"[MYSQL] Connection from {ip}")

    log_event(
        "MYSQL",
        "connection",
        ip,
        session_id=session_id,
        risk="low"
    )

    try:
        banner = (
            b"\x4a\x00\x00\x00"
            b"\x0a"
            b"5.7.31-0ubuntu0.18.04.1\x00"
            b"\x01\x00\x00\x00"
            b"abcdefgh\x00"
            b"\xff\xf7"
            b"\x21"
            b"\x02\x00"
            b"\x0f\x80"
            b"\x15\x00\x00\x00"
            b"ijklmnopqrst\x00"
            b"mysql_native_password\x00"
        )

        client.send(banner)

        data = client.recv(2048)

        if data:
            print(f"[MYSQL] Auth/probe from {ip}")

            log_event(
                "MYSQL",
                "auth_or_probe",
                ip,
                session_id=session_id,
                data=data.hex()[:300],
                risk="medium"
            )

        client.close()

    except Exception as e:
        print(f"[MYSQL ERROR] {e}")

        log_event(
            "MYSQL",
            "error",
            ip,
            session_id=session_id,
            error=str(e),
            risk="medium"
        )

    finally:
        try:
            client.close()
        except Exception:
            pass


def start_mysql():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(50)

    print(f"[+] Fake MySQL Honeypot running on {HOST}:{PORT}")

    while True:
        client, addr = server.accept()
        thread = threading.Thread(
            target=handle_client,
            args=(client, addr),
            daemon=True
        )
        thread.start()


if __name__ == "__main__":
    start_mysql()