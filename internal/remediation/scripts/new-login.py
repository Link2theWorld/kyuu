import json, os, secrets, time, urllib.error, urllib.request
# A proxy in the settings of the container is for its way out, and does not know this one.
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def ask(what, data, token=""):
    request = urllib.request.Request("http://127.0.0.1:" + (os.getenv("PORT") or "8080") + "/api/v1/auths/" + what, json.dumps(data).encode())
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    return json.load(direct.open(request, timeout=60))
for attempt in range(60):
    try:
        token = ask("signin", {"email": "admin@localhost", "password": "admin"})["token"]
        break
    except OSError as e:
        code = getattr(e, "code", 0)
        if code == 400:
            raise SystemExit # it has another password already
        if code in range(401, 500):
            raise
        time.sleep(5)
else:
    raise SystemExit("Open WebUI does not answer.")
new = secrets.token_urlsafe(12) + "-Aa1"
if ask("update/password", {"password": "admin", "new_password": new}, token) is True:
    print("admin@localhost", new)
else:
    raise SystemExit("Open WebUI keeps the old password.")
