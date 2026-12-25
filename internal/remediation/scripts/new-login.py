import json, os, secrets, time, urllib.error, urllib.request
def ask(what, data, token=""):
    request = urllib.request.Request("http://127.0.0.1:" + os.getenv("PORT", "8080") + "/api/v1/auths/" + what, json.dumps(data).encode())
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    return json.load(urllib.request.urlopen(request, timeout=60))
for attempt in range(60):
    try:
        token = ask("signin", {"email": "admin@localhost", "password": "admin"})["token"]
        break
    except OSError as e:
        if getattr(e, "code", 0) in (400, 401, 403):
            raise SystemExit # it has another password already
        time.sleep(5)
new = secrets.token_urlsafe(12) + "-Aa1"
ask("update/password", {"password": "admin", "new_password": new}, token)
print("admin@localhost", new)
