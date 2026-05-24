import socket
import threading

from logger_utils import log_event, make_session_id

HOST = "0.0.0.0"
PORT = 1445


def handle_client(client, addr):
    ip = addr[0]
    session_id = make_session_id("SMB", ip)

    print(f"[SMB] Connection from {ip}")

    log_event(
        "SMB",
        "connection",
        ip,
        session_id=session_id,
        risk="low"
    )

    try:
        client.send(b"\x00\x00\x00\x85")

        data = client.recv(2048)

        if data:
            print(f"[SMB] Probe/Auth attempt from {ip}")

            log_event(
                "SMB",
                "probe_or_auth",
                ip,
                session_id=session_id,
                data=data.hex()[:300],
                risk="medium"
            )

        client.close()

    except Exception as e:
        print(f"[SMB ERROR] {e}")

        log_event(
            "SMB",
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


def start_smb():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(50)

    print(f"[+] Fake SMB Honeypot running on {HOST}:{PORT}")

    while True:
        client, addr = server.accept()
        thread = threading.Thread(
            target=handle_client,
            args=(client, addr),
            daemon=True
        )
        thread.start()


if __name__ == "__main__":
    start_smb()