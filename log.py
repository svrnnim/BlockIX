from datetime import datetime


def log_alert(alert_type, attacker_ip, details):

    with open("alerts.log", "a") as file:

        file.write("\n")
        file.write("=" * 50 + "\n")
        file.write("INTRUSION ALERT\n")
        file.write("=" * 50 + "\n")
        file.write(f"Time: {datetime.now()}\n")
        file.write(f"Attack Type: {alert_type}\n")
        file.write(f"Source IP: {attacker_ip}\n")
        file.write(f"Details: {details}\n")
        file.write("=" * 50 + "\n")