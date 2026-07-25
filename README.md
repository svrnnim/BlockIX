# BlockIX
Real-Time Intrusion Detection &amp; Prevention System
Network-IDPS README
====================

1. What this project is
-----------------------
This project is a simple Network Intrusion Detection and Prevention System (IDPS) built with Python.
It has a web dashboard where you can log in, view security alerts, and manage blocked IP addresses.
The system only begins scanning network traffic after a successful login.

2. What the project does
------------------------
- Shows a login page first.
- Lets only authorized users see the dashboard.
- Starts the packet capture system after login.
- Detects simple network attacks like port scans, SYN floods, and ICMP floods.
- Logs detected alerts to `alerts.log`.
- Keeps track of blocked IPs in `blocked_ips.json`.
- Lets you unblock an IP from the dashboard.

3. Files you should know
------------------------
- `dashboard.py`
  - This is the main file you run.
  - It creates the web server and handles login, logout, and dashboard pages.
  - It uses the `users.json` file for login credentials.
  - It starts the IDS system only when someone logs in successfully.

- `templates/login.html`
  - This file defines the login page shown to users before they enter the dashboard.
  - It has fields for username and password.

- `templates/index.html`
  - This file defines the dashboard page.
  - It shows alerts, blocked IPs, and the current system status.
  - It now also shows the logged-in user and a logout button.

- `users.json`
  - Stores the username and password for people who can log in.
  - You can edit this file directly in VS Code.
  - It keeps the same values even after logging out.

- `packet_capture.py`
  - This file listens for network traffic.
  - It sends captured packets to the detector logic.
  - It starts only after someone logs in.

- `detector.py`
  - This file checks network packets for attack patterns.
  - It can detect:
    - port scans,
    - SYN flood attacks,
    - ICMP flood attacks.
  - When an attack is detected, it writes an alert and blocks the attacker IP.

- `log.py`
  - This file saves alert information to `alerts.log`.
  - Each alert has:
    - the time,
    - the attack type,
    - the source IP,
    - details about the event.

- `ips.py`
  - This file stores and manages blocked IP addresses.
  - It saves blocked IPs in `blocked_ips.json`.
  - It can add or remove firewall rules on Windows or Linux.

4. How the app starts and runs
------------------------------
1. Run `dashboard.py` in Python.
2. Open your browser at `http://127.0.0.1:5000`.
3. The site sends you to the login page.
4. Enter your username and password from `users.json`.
5. If the login is correct:
   - the app remembers your login in a session,
   - the packet capture system begins running,
   - the dashboard page appears.
6. If the login fails, the page shows an error message.

5. How login works
------------------
- The code checks `users.json` for the username.
- If the stored password is a hash, it checks the typed password against that hash.
- If the stored password is plain text, it checks it directly.
- Successful login stores the username in the session.
- You stay logged in until you click logout or close the browser.
- Logging out does not change your username or password.

6. What happens after login
---------------------------
Once logged in:
- the dashboard shows saved alerts from `alerts.log`.
- it shows how many alerts have been detected.
- it shows how many IP addresses are currently blocked.
- it shows the system status.
- it allows you to unblock an IP address.

7. What changed from the original version
-----------------------------------------
Before changes:
- Dashboard opened without login.
- No login page existed.
- The IDS system could start without a user logging in.

After changes:
- Added a login page at `/login`.
- Added `users.json` for login credentials.
- Added user authentication with Flask sessions.
- Added `/dashboard` as the protected main page.
- Added `/logout` to end the session.
- Added a welcome message and logout button on the dashboard.
- Made the packet capture system start only after successful login.
- Fixed the password handling so `users.json` keeps the same values.

8. How users are stored
-----------------------
`users.json` keeps credentials like this:
{
    "users": [
        {
            "username": "swornim",
            "password": "swormin123"
        }
    ]
}

- You can change the username and password directly in this file.
- The app will keep them exactly the same after logout.
- If you want more security, you can use hashed passwords instead of plain text.

9. What the detector checks
---------------------------
The detector looks for traffic patterns that often mean an attack:
- Port scan: many ports are contacted by the same source IP in a short time.
- SYN flood: many TCP SYN packets from the same IP quickly.
- ICMP flood: many ICMP packets from the same IP quickly.

When one of these patterns is found:
- an alert is written to `alerts.log`.
- the attack source IP is blocked.
- the dashboard updates to show the new alert.

10. How blocked IPs work
------------------------
- `ips.py` saves blocked IPs in `blocked_ips.json`.
- It also adds a firewall rule to block the IP on Windows or Linux.
- In the dashboard, you can click "Unblock" to remove the block.
- When unblocked, the firewall rule is removed and the IP is deleted from the saved list.

11. Easy steps to use this project
---------------------------------
1. Open `users.json` in VS Code.
2. Set your `username` and `password`.
3. Run `dashboard.py`.
4. Go to `http://127.0.0.1:5000`.
5. Log in with your credentials.
6. View alerts and manage blocked IPs.

12. Tips for better use
-----------------------
- Use a strong password in `users.json`.
- If you want a more secure login system later, replace plain text passwords with hashed values.
- Set `SECRET_KEY` in the environment to keep sessions safer.
- Run the code with admin rights if you want firewall blocking to work.
