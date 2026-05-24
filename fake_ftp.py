import socket
import threading

from logger_utils import log_event, make_session_id

HOST = "0.0.0.0"
PORT = 2121


fake_fs = {
    "/": ["backups", "employees", "configs"],
    "/backups": ["backup.sql", "users.csv"],
    "/employees": ["employees.txt"],
    "/configs": ["server.conf", "db.env"]
}

fake_files = {
    "/backups/backup.sql":
        "CREATE DATABASE company_db;\nCREATE TABLE users(id INT,name VARCHAR(50));",

    "/backups/users.csv":
        "id,username,role\n1,admin,administrator\n2,dbadmin,dba",

    "/employees/employees.txt":
        "John Smith\nSarah Connor\nMichael Brown",

    "/configs/server.conf":
        "SERVER=production\nPORT=21",

    "/configs/db.env":
        "DB_USER=root\nDB_PASS=FakePassword123"
}


def normalize_path(current_dir, target):
    if target.startswith("/"):
        return target

    if current_dir.endswith("/"):
        return current_dir + target

    return current_dir + "/" + target


def handle_client(client, addr):
    ip = addr[0]
    session_id = make_session_id("FTP", ip)

    print(f"[FTP] Connection from {ip}")

    log_event(
        service="FTP",
        event_type="connection",
        ip=ip,
        session_id=session_id,
        risk="low"
    )

    current_dir = "/"
    username = None

    try:
        client.send(b"220 Company FTP Server ready\r\n")

        while True:
            data = client.recv(1024)

            if not data:
                break

            command = data.decode(errors="ignore").strip()

            print(f"[FTP] {ip} -> {command}")

            log_event(
                service="FTP",
                event_type="command",
                ip=ip,
                session_id=session_id,
                command=command,
                risk="low"
            )

            parts = command.split()

            if len(parts) == 0:
                continue

            cmd = parts[0].upper()
            arg = ""

            if len(parts) > 1:
                arg = " ".join(parts[1:])

            if cmd == "USER":
                username = arg
                client.send(b"331 Password required\r\n")

            elif cmd == "PASS":
                log_event(
                    service="FTP",
                    event_type="login",
                    ip=ip,
                    session_id=session_id,
                    username=username,
                    password=arg,
                    risk="medium"
                )

                client.send(b"230 Login successful\r\n")

            elif cmd == "SYST":
                client.send(b"215 UNIX Type: L8\r\n")

            elif cmd == "PWD":
                client.send(
                    f'257 "{current_dir}" is current directory\r\n'.encode()
                )

            elif cmd == "TYPE":
                client.send(b"200 Type set OK\r\n")

            elif cmd == "PASV":
                client.send(
                    b"227 Entering Passive Mode (127,0,0,1,195,80)\r\n"
                )

            elif cmd in ["LIST", "LS"]:
                if current_dir in fake_fs:
                    files = "\r\n".join(fake_fs[current_dir])

                    response = (
                        "150 Opening ASCII mode data connection\r\n"
                        + files +
                        "\r\n226 Transfer complete\r\n"
                    )

                    client.send(response.encode())
                else:
                    client.send(b"550 Failed to list directory\r\n")

            elif cmd == "CWD":
                new_dir = normalize_path(current_dir, arg)

                if new_dir in fake_fs:
                    current_dir = new_dir
                    client.send(b"250 Directory successfully changed\r\n")
                else:
                    client.send(b"550 Failed to change directory\r\n")

            elif cmd in ["RETR", "GET"]:
                file_path = normalize_path(current_dir, arg)

                if file_path in fake_files:
                    content = fake_files[file_path]

                    response = (
                        "150 Opening data connection\r\n"
                        + content +
                        "\r\n226 Transfer complete\r\n"
                    )

                    client.send(response.encode())

                    log_event(
                        service="FTP",
                        event_type="file_download",
                        ip=ip,
                        session_id=session_id,
                        data=file_path,
                        risk="high"
                    )
                else:
                    client.send(b"550 File not found\r\n")

            elif cmd == "QUIT":
                client.send(b"221 Goodbye\r\n")
                break

            else:
                client.send(b"502 Command not implemented\r\n")

    except Exception as e:
        print(f"[FTP ERROR] {e}")

        log_event(
            service="FTP",
            event_type="error",
            ip=ip,
            session_id=session_id,
            error=str(e),
            risk="medium"
        )

    finally:
        try:
            client.close()
        except Exception:
            pass


def start_ftp():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server.bind((HOST, PORT))

    server.listen(50)

    print(f"[+] Fake FTP Honeypot running on {HOST}:{PORT}")

    while True:
        client, addr = server.accept()

        thread = threading.Thread(
            target=handle_client,
            args=(client, addr),
            daemon=True
        )

        thread.start()


if __name__ == "__main__":
    start_ftp()