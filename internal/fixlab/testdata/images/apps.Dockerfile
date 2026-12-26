# Stand-ins for images that are large or need hardware. Each takes the settings of the real program
# from the same places and answers the same requests with them. BASE names the program.
FROM alpine:3.20
RUN apk add -q --no-cache python3 '!pyc' wireguard-tools-wg-quick wireguard-tools-wg iptables
COPY <<'EOF' /app.py
import http.server, json, os, re, secrets, sys

app = os.environ["APP"]
env = lambda name, default="": os.environ.get(name, default)


def load(path, default):
    try:
        return json.load(open(path))
    except FileNotFoundError:
        return default


def save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    json.dump(data, open(path, "w"))


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def bearer(self):
        return self.headers.get("Authorization", "").removeprefix("Bearer ").strip()

    def handle_request(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            self.answer(*globals()[app.replace("-", "_")](self, self.path, json.loads(body or "{}")))
        except BrokenPipeError:
            pass

    do_GET = do_POST = handle_request

    def log_message(self, *args):
        pass


# Open WebUI: backend/open_webui/routers/auths.py and config.py. Version 0.14.3 answers the same way.
def open_webui(req, path, body, tokens={}, state={}):
    data = "/app/backend/data/webui.json"
    db = load(data, {"users": {}, "config": {}})
    login = env("WEBUI_AUTH", "True").lower() == "true"
    keeps = env("ENABLE_PERSISTENT_CONFIG", "True").lower() == "true"
    signup = state.get("signup", login and env("ENABLE_SIGNUP", "True").lower() == "true")
    if keeps:
        signup = db["config"].get("signup", signup)
    if path == "/health":
        return 200, {"status": True}
    if path == "/api/config":
        return 200, {"features": {"auth": login, "enable_signup": signup}}
    email, password = body.get("email", "").lower(), body.get("password", "")
    if path == "/api/v1/auths/signup" or path == "/api/v1/auths/signin" and not login and not db["users"]:
        if not login:
            email, password = "admin@localhost", "admin"
        if db["users"] and not (login and signup):
            return 403, {"detail": "You do not have permission to access this resource."}
        role = env("DEFAULT_USER_ROLE", "pending") if db["users"] else "admin"
        if not db["users"]:
            state["signup"] = db["config"]["signup"] = False
        db["users"][email] = {"password": password, "role": role}
        save(data, db)
    elif path == "/api/v1/auths/signin":
        if not login:
            email, password = "admin@localhost", "admin"
        if db["users"].get(email, {}).get("password") != password:
            return 400, {"detail": "The email or password provided is incorrect."}
    else:
        email = tokens.get(req.bearer())
        if email is None:
            return 401, {"detail": "Not authenticated"}
        user = db["users"][email]
        if path == "/api/v1/auths/update/password":
            if body["password"] != user["password"]:
                return 400, {"detail": "The password provided is incorrect."}
            user["password"] = body["new_password"]
            save(data, db)
            return 200, True
        return (200, {"chats": [], "role": user["role"]}) if user["role"] != "pending" else (401, {"detail": "pending"})
    token = secrets.token_hex(16)
    tokens[token] = email
    return 200, {"token": token, "email": email, "role": db["users"][email]["role"]}


# LiteLLM: litellm/proxy/auth and encrypt_decrypt_utils.py. The database of the real one is a server
# of its own; here it is a file next to the settings.
def litellm(req, path, body):
    args = " ".join(sys.argv).replace("=", " ").split()
    text = open(args[args.index("--config") + 1]).read() if "--config" in args else ""
    found = re.search(r"^ +master_key: *(\S+)", text, re.M)
    key = found[1].strip("\"'") if found else env("LITELLM_MASTER_KEY")
    if key.startswith("os.environ/"):
        key = env(key.removeprefix("os.environ/"))
    salt = env("LITELLM_SALT_KEY") or key
    db = load("/db/litellm.json", {"keys": [], "models": {}})
    in_file = re.findall(r"^ +- model_name: *(\S+)", text, re.M)
    if path.startswith("/health/"):
        return 200, "I'm alive!"
    if key and req.bearer() not in [key, *db["keys"]]:
        return 401, {"error": {"message": "Authentication Error, No api key passed in."}}
    if path == "/key/generate":
        db["keys"].append("sk-" + secrets.token_urlsafe(16))
        save("/db/litellm.json", db)
        return 200, {"key": db["keys"][-1]}
    if path == "/model/new":
        db["models"][body["model_name"]] = {"salt": salt, "api_key": body["litellm_params"]["api_key"]}
        save("/db/litellm.json", db)
        return 200, {}
    if path == "/v1/chat/completions":
        model = db["models"].get(body["model"], {"salt": salt, "api_key": "no key"} if body["model"] in in_file else None)
        if not model or model["salt"] != salt:
            return 500, {"error": {"message": "Unable to decrypt value"}}
        return 200, {"choices": [{"message": {"role": "assistant", "content": "answered with " + model["api_key"]}}]}
    return 200, {"data": [{"id": name} for name in [*db["models"], *in_file]]}


# Home Assistant with a stick for sensors: what it reads from the device.
def home_assistant(req, path, body):
    return 200, {"sensor": os.pread(stick, 4, 0).hex()}


# A program that shows a directory of the host.
def files(req, path, body):
    return 200, open(env("ROOT") + path).read()


if app == "wireguard":
    tunnel = "wg-quick up /config/wg0.conf && iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"
    os.execvp("sh", ["sh", "-c", tunnel + " && trap exit TERM && while :; do sleep 1; done"])
if app == "home-assistant":
    stick = os.open(env("STICK", "/dev/ttyUSB0"), os.O_RDONLY)
port = {"open-webui": 8080, "litellm": 4000, "home-assistant": 8123}.get(app, 8000)
http.server.ThreadingHTTPServer(("", port), Handler).serve_forever()
EOF
ARG BASE
ENV APP=$BASE
# Python as the first process of a container ignores SIGTERM.
STOPSIGNAL SIGKILL
ENTRYPOINT ["python3", "/app.py"]
