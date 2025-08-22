import win32evtlog

server = "localhost"
logtype = "Security"
flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

def QueryEventLog(eventID):
    logs = []
    h = win32evtlog.OpenEventLog(server, logtype)
    while True:
        events = win32evtlog.ReadEventLog(h, flags, 0)
        if not events:
            break
        for event in events:
            if event.EventID == eventID:
                logs.append(event)
    return logs

def DetectBruteForce():
    failures = {}
    events = QueryEventLog(4625)
    for event in events:
        try:
            account = event.StringInserts[5]
        except (IndexError, TypeError):
            continue
        failures[account] = failures.get(account, 0) + 1
    for account, count in failures.items():
        print(f"{account}: {count} failed logins")

def CheckDefaultAccounts():
    try:
        with open("defaults.txt", "r") as f:
            defaults = [line.strip() for line in f.readlines()]
    except FileNotFoundError:
        defaults = []

    try:
        with open("allowlist.txt", "r") as f:
            allowed = [line.strip() for line in f.readlines()]
    except FileNotFoundError:
        allowed = []

    events = QueryEventLog(4624)
    for event in events:
        try:
            user = event.StringInserts[5]
            src_ip = event.StringInserts[18]
        except (IndexError, TypeError):
            continue
        if user in defaults:
            print(f"Login attempt from default account: {user}")
        if src_ip not in allowed:
            print(f"Unauthorized login to {user} from {src_ip}")

DetectBruteForce()
CheckDefaultAccounts()
