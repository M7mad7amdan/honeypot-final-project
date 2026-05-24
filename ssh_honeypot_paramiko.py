import socket
import paramiko
import threading
import requests

from ai_detection import analyze_behavior
from logger_utils import log_event, make_session_id
from llm_response import generate_ai_response

HOST = "0.0.0.0"
PORT = 2223
HOST_KEY = paramiko.RSAKey(filename="host_key")

MAX_COMMANDS = 10


def get_geoip(ip):
    try:
        if ip.startswith("127.") or ip.startswith("192.168.") or ip.startswith("10."):
            return {"country": "Local Network", "city": "Local"}

        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        data = response.json()

        return {
            "country": data.get("country", "Unknown"),
            "city": data.get("city", "Unknown")
        }

    except Exception:
        return {"country": "Unknown", "city": "Unknown"}


def is_dangerous_command(cmd):
    dangerous_keywords = [
        "rm -rf",
        "wget",
        "curl",
        "nc",
        "netcat",
        "chmod +x",
        "bash -i",
        "python -c",
        "scp",
        "ssh ",
        "sudo",
        "/bin/sh",
        "/bin/bash"
    ]

    cmd_lower = cmd.lower()

    for keyword in dangerous_keywords:
        if keyword in cmd_lower:
            return True

    return False


class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip, country, city, session_id):
        self.client_ip = client_ip
        self.country = country
        self.city = city
        self.session_id = session_id
        self.username = None

    def check_auth_password(self, username, password):
        self.username = username

        print(f"[LOGIN] IP={self.client_ip} USER={username} PASS={password}")

        log_event(
            service="SSH",
            event_type="login",
            ip=self.client_ip,
            session_id=self.session_id,
            username=username,
            password=password,
            country=self.country,
            city=self.city,
            risk="medium"
        )

        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED

        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel):
        return True

    def check_channel_pty_request(
        self,
        channel,
        term,
        width,
        height,
        pixelwidth,
        pixelheight,
        modes
    ):
        return True


def execute_fake_command(cmd, current_dir, history):
    history.append(cmd)

    if cmd == "":
        return "", current_dir

    if cmd == "exit":
        return "logout\r\n", current_dir

    if cmd == "clear":
        return "\033c", current_dir

    if cmd.startswith("cd"):
        parts = cmd.split()

        if len(parts) == 1 or parts[1] == "~":
            return "", "/home/admin"

        target = parts[1]

        if target == "..":
            if current_dir == "/":
                return "", "/"

            new_dir = "/".join(current_dir.rstrip("/").split("/")[:-1])

            if new_dir == "":
                new_dir = "/"

            return "", new_dir

        if target.startswith("/"):
            new_dir = target
        else:
            new_dir = current_dir.rstrip("/") + "/" + target

        return "", new_dir

    output = generate_ai_response(
        command=cmd,
        current_dir=current_dir,
        history=history
    )

    return output, current_dir


def handle_client(client, addr):
    client_ip = addr[0]
    session_id = make_session_id("SSH", client_ip)

    geo = get_geoip(client_ip)
    country = geo["country"]
    city = geo["city"]

    history = []
    session_commands = []
    current_dir = "/home/admin"
    command_count = 0

    print(f"[+] SSH Connection from {client_ip} ({country}, {city})")

    log_event(
        service="SSH",
        event_type="connection",
        ip=client_ip,
        session_id=session_id,
        country=country,
        city=city,
        risk="low"
    )

    transport = None

    try:
        transport = paramiko.Transport(client)
        transport.add_server_key(HOST_KEY)

        server = HoneypotServer(client_ip, country, city, session_id)
        transport.start_server(server=server)

        channel = transport.accept(60)

        if channel is None:
            print("[-] No channel opened")

            log_event(
                service="SSH",
                event_type="error",
                ip=client_ip,
                session_id=session_id,
                country=country,
                city=city,
                error="No channel opened",
                risk="medium"
            )

            return

        channel.send(b"Welcome to Ubuntu Server 20.04 LTS\r\n")
        channel.send(b"Last login: Mon May 4 13:20:10 2026 from 192.168.1.20\r\n")
        channel.send(f"admin@ubuntu-server:{current_dir}$ ".encode())

        command = b""

        while True:
            try:
                data = channel.recv(1024)
            except Exception:
                break

            if not data:
                break

            if data in [b"\r", b"\n", b"\r\n"]:
                cmd = command.decode(errors="ignore").strip()
                command = b""
                command_count += 1

                session_commands.append(cmd)
                ai_result = analyze_behavior(session_commands)

                risk = "low"

                if ai_result["score"] >= 70:
                    risk = "high"
                elif ai_result["score"] >= 30:
                    risk = "medium"

                print(f"[COMMAND] {client_ip} -> {cmd}")
                print(f"[AI DETECTION] Score: {ai_result['score']} | Type: {ai_result['attack_type']}")

                log_event(
                    service="SSH",
                    event_type="command",
                    ip=client_ip,
                    session_id=session_id,
                    username=server.username,
                    command=cmd,
                    data={
                        "ai_score": ai_result["score"],
                        "ai_attack_type": ai_result["attack_type"]
                    },
                    country=country,
                    city=city,
                    risk=risk
                )

                if cmd == "exit":
                    channel.send(b"\r\nlogout\r\n")
                    break

                if is_dangerous_command(cmd):
                    print(f"[ALERT] Dangerous command from {client_ip}: {cmd}")

                    log_event(
                        service="SSH",
                        event_type="alert",
                        ip=client_ip,
                        session_id=session_id,
                        username=server.username,
                        command=cmd,
                        data={
                            "reason": "Dangerous command detected",
                            "ai_score": ai_result["score"],
                            "ai_attack_type": ai_result["attack_type"]
                        },
                        country=country,
                        city=city,
                        risk="critical"
                    )

                    channel.send(b"\r\nSecurity policy violation detected.\r\n")
                    channel.send(b"Connection closed.\r\n")
                    break

                if command_count >= MAX_COMMANDS:
                    print(f"[ALERT] Command limit reached by {client_ip}")

                    log_event(
                        service="SSH",
                        event_type="alert",
                        ip=client_ip,
                        session_id=session_id,
                        username=server.username,
                        command=cmd,
                        data={
                            "reason": "Command limit reached",
                            "ai_score": ai_result["score"],
                            "ai_attack_type": ai_result["attack_type"]
                        },
                        country=country,
                        city=city,
                        risk="high"
                    )

                    channel.send(b"\r\nSession command limit reached.\r\n")
                    channel.send(b"Connection closed.\r\n")
                    break

                result, current_dir = execute_fake_command(cmd, current_dir, history)

                channel.send(b"\r\n")
                channel.send(result.encode())
                channel.send(f"admin@ubuntu-server:{current_dir}$ ".encode())

            elif data == b"\x7f":
                command = command[:-1]
                channel.send(b"\b \b")

            else:
                command += data
                channel.send(data)

    except Exception as e:
        print(f"[ERROR] {e}")

        log_event(
            service="SSH",
            event_type="error",
            ip=client_ip,
            session_id=session_id,
            country=country,
            city=city,
            error=str(e),
            risk="medium"
        )

    finally:
        try:
            if transport:
                transport.close()
        except Exception:
            pass

        try:
            client.close()
        except Exception:
            pass


def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server_socket.bind((HOST, PORT))

    server_socket.listen(100)

    print(f"[+] SSH Honeypot running on {HOST}:{PORT}")

    while True:
        try:
            client, addr = server_socket.accept()

            thread = threading.Thread(
                target=handle_client,
                args=(client, addr),
                daemon=True
            )

            thread.start()

        except KeyboardInterrupt:
            print("\n[!] Server stopped by user")
            break

        except Exception as e:
            print(f"[ERROR] Accept failed: {e}")


if __name__ == "__main__":
    start_server()