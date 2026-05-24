def analyze_behavior(commands):
    score = 0
    attack_type = "Normal Activity"

    joined = " ".join(commands).lower()

    malware_keywords = [
        "wget",
        "curl",
        "chmod +x",
        "./",
        "bash -i",
        "nc",
        "netcat"
    ]

    recon_keywords = [
        "nmap",
        "ifconfig",
        "ip a",
        "netstat",
        "whoami",
        "uname -a"
    ]

    privilege_keywords = [
        "sudo",
        "passwd",
        "/etc/shadow",
        "su "
    ]

    for keyword in malware_keywords:
        if keyword in joined:
            score += 40
            attack_type = "Malware Deployment"

    for keyword in recon_keywords:
        if keyword in joined:
            score += 20
            attack_type = "Reconnaissance"

    for keyword in privilege_keywords:
        if keyword in joined:
            score += 35
            attack_type = "Privilege Escalation"

    if len(commands) > 7:
        score += 20

    if score > 100:
        score = 100

    return {
        "score": score,
        "attack_type": attack_type
    }