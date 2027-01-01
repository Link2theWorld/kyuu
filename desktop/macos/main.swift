// KYUU for the Mac: the console in a window of its own, for the servers of its user or with the sample data of kyuu demo.
import Cocoa
import Security
import ServiceManagement
import UserNotifications
import WebKit

let chinese = Bundle.main.preferredLocalizations.first?.hasPrefix("zh") ?? false
func say(_ zh: String, _ en: String) -> String { chinese ? zh : en }

enum Shows: String { case mine, sample }

struct KeychainError: LocalizedError {
    let status: OSStatus
    var errorDescription: String? { SecCopyErrorMessageString(status, nil) as String? }
}

// The team whose certificate signed this app, or nil.
func signingTeam() -> String? {
    var code: SecCode?, file: SecStaticCode?, info: CFDictionary?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code, SecCodeCopyStaticCode(code, [], &file) == errSecSuccess, let file,
          SecCodeCopySigningInformation(file, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
    return (info as? [CFString: Any])?[kSecCodeInfoTeamIdentifier] as? String
}

// The passphrase of the vault with the login key for the servers. The keychain of the Mac holds it, and asks its user at
// every start when a build without a certificate put it there. A signed app keeps a copy of its own, which it and its later
// versions read without a question.
func vaultPassphrase() throws -> String {
    func item(_ account: String) -> [CFString: Any] { [kSecClass: kSecClassGenericPassword, kSecAttrService: "KYUU", kSecAttrAccount: account] }
    func read(_ account: String) throws -> String? {
        var found: CFTypeRef?
        let status = SecItemCopyMatching(item(account).merging([kSecReturnData: true]) { $1 } as CFDictionary, &found)
        if status == errSecSuccess, let raw = found as? Data, let text = String(data: raw, encoding: .utf8) { return text }
        guard status == errSecItemNotFound else { throw KeychainError(status: status) }
        return nil
    }
    func add(_ text: String, _ account: String) -> OSStatus {
        SecItemAdd(item(account).merging([kSecValueData: Data(text.utf8)]) { $1 } as CFDictionary, nil)
    }
    let own = signingTeam().map { "vault " + $0 }
    if let own, let text = try read(own) { return text }
    if let text = try read("vault") {
        if let own { _ = add(text, own) }
        return text
    }
    var bytes = [UInt8](repeating: 0, count: 32)
    let made = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    guard made == errSecSuccess else { throw KeychainError(status: made) }
    let text = bytes.map { String(format: "%02x", $0) }.joined()
    let added = add(text, "vault")
    guard added == errSecSuccess else { throw KeychainError(status: added) }
    return text
}

// Runs the kyuu program of the bundle. It ends with the app, also when the app crashes: the script then reads the end
// of its input.
final class Server {
    static let script = """
    exec 3<&0
    [ -f kyuu.yaml ] || if [ "$SHOWS" = sample ]; then
        "$KYUU" demo --work-dir "$PWD" --simulate-intrusion --no-llm --no-color </dev/null
    else
        "$KYUU" init --config "$PWD/kyuu.yaml" --non-interactive --no-color </dev/null
    fi || exit 1
    "$KYUU" serve --config "$PWD/kyuu.yaml" --listen "$ADDRESS" --dashboard --dashboard-interactive --no-color </dev/null 3<&- &
    server=$!
    { read -r _; kill "$server"; } <&3 &
    watch=$!
    wait "$server"
    status=$?
    kill "$watch" 2>/dev/null
    exit "$status"
    """
    // An app starts with a short PATH. The shell of its user knows where claude and codex are.
    static let path: String = {
        let system = "/usr/bin:/bin:/usr/sbin:/sbin"
        let shell = Process(), out = Pipe(), done = DispatchSemaphore(value: 0)
        shell.executableURL = URL(fileURLWithPath: ProcessInfo.processInfo.environment["SHELL"] ?? "/bin/zsh")
        shell.arguments = ["-ilc", "/usr/bin/env"]
        shell.standardInput = FileHandle.nullDevice
        shell.standardOutput = out
        shell.standardError = FileHandle.nullDevice
        shell.terminationHandler = { _ in done.signal() }
        guard (try? shell.run()) != nil else { return system }
        guard done.wait(timeout: .now() + 5) == .success else {
            shell.terminate()
            return system
        }
        let lines = String(decoding: out.fileHandleForReading.availableData, as: UTF8.self).split(separator: "\n")
        guard let own = lines.last(where: { $0.hasPrefix("PATH=") }) else { return system }
        return system + ":" + own.dropFirst("PATH=".count)
    }()
    let shows: Shows
    var folder: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(shows == .sample ? "KYUU/demo" : "KYUU/servers")
    }
    // The console writes it when somebody connects a server.
    var connect: URL { folder.appendingPathComponent(".kyuu/connect.sh") }
    // The same for a server that somebody has removed.
    var cleanup: URL { folder.appendingPathComponent(".kyuu/remove.sh") }
    // And for decoys, to place them or to take them away.
    var decoys: URL { folder.appendingPathComponent(".kyuu/decoys.sh") }
    // And for several servers at once, see move.js.
    var bring: URL { folder.appendingPathComponent(".kyuu/bring.sh") }
    // The console reads them there, see sites.go.
    var pictures: URL { folder.appendingPathComponent(".kyuu/pictures") }
    var log: URL { folder.appendingPathComponent("kyuu.log") }
    // The log of the run before this one, which may say why it ended.
    var previousLog: URL { folder.appendingPathComponent("kyuu-previous.log") }
    // On a full disk the log stays empty.
    var diskFull: Bool {
        let probe = folder.appendingPathComponent(".kyuu-space")
        defer { try? FileManager.default.removeItem(at: probe) }
        do { try Data(count: 1 << 16).write(to: probe) } catch { return (error as? CocoaError)?.code == .fileWriteOutOfSpace }
        return false
    }
    // The page keeps its language and the finished levels per address, so the port stays the same where it can.
    let port: Int
    // Where the console answers. When decoys call this address from the internet, KYUU gives the console another port and
    // sends the first request there.
    var page: URL
    private let shell = Process()
    private let input = Pipe()

    // A restart keeps its port; isFree allows binding one that is still in TIME_WAIT.
    init(_ shows: Shows, port: Int? = nil) {
        self.shows = shows
        let own = port ?? (47878...47887).first(where: Self.isFree) ?? 47878
        self.port = own
        page = URL(string: "http://127.0.0.1:\(own)/")!
    }

    func start(ended: @escaping () -> Void) throws {
        // That of kyuu demo is public.
        let passphrase = shows == .sample ? "kyuu-demo-ephemeral-passphrase" : try vaultPassphrase()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        if FileManager.default.fileExists(atPath: log.path) {
            try? FileManager.default.removeItem(at: previousLog)
            try? FileManager.default.moveItem(at: log, to: previousLog)
        }
        FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        let output = try FileHandle(forWritingTo: log)
        shell.executableURL = URL(fileURLWithPath: "/bin/sh")
        shell.arguments = ["-c", Self.script]
        shell.currentDirectoryURL = folder
        // claude finds its login by the name of the user.
        var environment = ProcessInfo.processInfo.environment.filter { ["USER", "LOGNAME", "SHELL", "TMPDIR", "LANG"].contains($0.key) }
        environment.merge([
            "HOME": NSHomeDirectory(), "PATH": Self.path, "ADDRESS": "127.0.0.1:\(port)",
            "KYUU": Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/kyuu").path,
            "KYUU_PASSPHRASE": passphrase, "SHOWS": shows.rawValue,
        ]) { $1 }
        shell.environment = environment
        shell.standardInput = input
        shell.standardOutput = output
        shell.standardError = output
        shell.terminationHandler = { _ in DispatchQueue.main.async(execute: ended) }
        try shell.run()
    }

    func stop() {
        shell.terminationHandler = nil
        try? input.fileHandleForWriting.close()
        if shell.isRunning { shell.waitUntilExit() }
    }

    private static func isFree(_ port: Int) -> Bool {
        let probe = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(probe) }
        var on: Int32 = 1
        setsockopt(probe, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(probe, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
        }
    }
}

// Takes pictures of the home pages of the sites, one after the other. Nothing of them stays here but the picture.
final class Camera: NSObject, WKNavigationDelegate {
    private static let size = NSRect(x: 0, y: 0, width: 1280, height: 800)
    private static let patience: TimeInterval = 60 // Cloudflare may check the visitor first
    private static let pause: TimeInterval = 3600 // before a site that gave no picture is asked again
    private var waiting: [(site: String, folder: URL)] = []
    private var tried: [String: Date] = [:]
    private var window: NSWindow? // out of sight. There is one while a picture is taken
    private var answered = false // with the page itself, not with an error or a check of the visitor
    private var turn = 0
    private let taken: () -> Void

    init(taken: @escaping () -> Void) { self.taken = taken }

    func take(_ sites: [String], to folder: URL) {
        for site in sites where site.range(of: "^([a-z0-9-]{1,63}\\.)+[a-z][a-z0-9-]{1,62}$", options: .regularExpression) != nil {
            if let last = tried[site], Date().timeIntervalSince(last) < Self.pause { continue }
            tried[site] = Date()
            waiting.append((site, folder))
        }
        if window == nil { next() }
    }

    private func next() {
        turn += 1
        if let web = window?.contentView as? WKWebView {
            web.navigationDelegate = nil
            web.stopLoading()
        }
        window = nil
        guard let site = waiting.first?.site else { return }
        let settings = WKWebViewConfiguration()
        settings.websiteDataStore = .nonPersistent()
        settings.mediaTypesRequiringUserActionForPlayback = .all
        let web = WKWebView(frame: Self.size, configuration: settings)
        web.navigationDelegate = self
        let hidden = NSWindow(contentRect: Self.size.offsetBy(dx: -20000, dy: -20000), styleMask: .borderless, backing: .buffered, defer: false)
        hidden.isReleasedWhenClosed = false
        hidden.isExcludedFromWindowsMenu = true
        hidden.contentView = web
        hidden.orderBack(nil)
        window = hidden
        answered = false
        web.load(URLRequest(url: URL(string: "https://\(site)/")!))
        after(Self.patience) { $0.done() }
    }

    private func after(_ delay: TimeInterval, _ work: @escaping (Camera) -> Void) {
        let mine = turn
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self, mine == self.turn else { return }
            work(self)
        }
    }

    private func done() {
        waiting.removeFirst()
        next()
    }

    private func shoot() {
        guard answered, let web = window?.contentView as? WKWebView, let (site, folder) = waiting.first else { return }
        let settings = WKSnapshotConfiguration()
        settings.snapshotWidth = 640
        let mine = turn
        web.takeSnapshot(with: settings) { [weak self] image, _ in
            guard let self, mine == self.turn else { return }
            if let raw = image?.tiffRepresentation, let jpeg = NSBitmapImageRep(data: raw)?.representation(using: .jpeg, properties: [.compressionFactor: 0.75]) {
                try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                if (try? jpeg.write(to: folder.appendingPathComponent("\(site).jpg"), options: .atomic)) != nil { self.taken() }
            }
            self.done()
        }
    }

    func webView(_: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        let known = ["https", "http", "about", "blob", "data"].contains(action.request.url?.scheme ?? "")
        decisionHandler(known && !action.shouldPerformDownload ? .allow : .cancel)
    }

    func webView(_: WKWebView, decidePolicyFor response: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        if response.isForMainFrame, let http = response.response as? HTTPURLResponse {
            answered = http.statusCode == 200 && http.value(forHTTPHeaderField: "cf-mitigated") == nil
            if answered { after(8) { $0.shoot() } } // some pages never end loading
        }
        decisionHandler(response.canShowMIMEType ? .allow : .cancel)
    }

    // Pictures and fonts of the page may still arrive.
    func webView(_: WKWebView, didFinish _: WKNavigation!) {
        if answered { after(1.5) { $0.shoot() } }
    }

    func webView(_: WKWebView, didFailProvisionalNavigation _: WKNavigation!, withError error: Error) {
        if (error as NSError).code != NSURLErrorCancelled { done() }
    }
}

// Moves the window. The page reaches under the title bar and would take the mouse there.
final class Handle: NSView {
    override func acceptsFirstMouse(for _: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) {
        if event.clickCount == 2 { window?.performZoom(nil) } else { window?.performDrag(with: event) }
    }
}

// What the app reads of /api/v1/home. It shows none of the text there.
struct Home: Decodable {
    struct Thing: Decodable {
        let id: String
        var u: String? // of an alert: now, soon or later
        var incident: String? // of an intrusion
        var handled: Bool? // of an incident
    }

    let servers, alerts, intrusions, incidents: [Thing]
}

// What there is to tell about the servers, once each.
struct News {
    var seen: [String: Date]? // nil before the first look: what is there then is not new

    // Returns the places in the console that are new: intrusions/<id> and alerts/<id>.
    mutating func take(_ home: Home, at now: Date) -> [String] {
        let handled = Set(home.incidents.filter { $0.handled == true }.map(\.id))
        let open = home.intrusions.filter { !handled.contains($0.incident ?? "") }.map { "intrusions/" + $0.id }
        let places = (open + home.alerts.filter { $0.u == "now" }.map { "alerts/" + $0.id }).filter(News.isPlace)
        let known = seen
        // An alert that is gone for a moment is no news when it comes back.
        var next = (known ?? [:]).filter { now.timeIntervalSince($0.value) < 86400 }
        for place in places where now.timeIntervalSince(next[place] ?? .distantPast) > 3600 { next[place] = now }
        seen = next
        return known == nil ? [] : places.filter { known?[$0] == nil }
    }

    static func isPlace(_ text: String) -> Bool {
        text.range(of: "^(intrusions|alerts)(/[A-Za-z0-9_-]{1,64})?$", options: .regularExpression) != nil
    }
}

final class App: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, WKScriptMessageHandler, NSMenuItemValidation, NSMenuDelegate, UNUserNotificationCenterDelegate {
    private var server = Server(UserDefaults.standard.string(forKey: "shows").flatMap(Shows.init) ?? .mine)
    // Nothing else keeps a download alive.
    private var downloads = Set<WKDownload>()
    private lazy var web: WKWebView = {
        let settings = WKWebViewConfiguration()
        settings.userContentController.add(self, name: "kyuu")
        // The page leaves room for the buttons of the window.
        settings.userContentController.addUserScript(WKUserScript(
            source: shellScript(), injectionTime: .atDocumentStart, forMainFrameOnly: true))
        return WKWebView(frame: .zero, configuration: settings)
    }()
    private lazy var camera = Camera { [weak self] in
        self?.web.evaluateJavaScript("document.dispatchEvent(new Event('kyuupicture'))", completionHandler: nil)
    }
    private let note = NSTextField(labelWithString: say("正在启动…", "Starting…"))
    private var changing = false // from one server to the next
    private var terminating = false
    private var hides = false // once it has left full screen
    // A newer value makes callbacks of an older server or a cancelled restart do nothing.
    private var generation = 0
    private var restartWork: DispatchWorkItem?
    private var failures = 0
    private var helperStartedAt = Date.distantPast
    private var shownPage = false
    private var helperRunning = false
    private var starting = false
    private var notifiedStopped = false
    private var lastFlags: [String: String]?
    private var news = News(seen: UserDefaults.standard.dictionary(forKey: "told") as? [String: Date])
    private var mayNotify = false // asked for since the app started
    private var wanted: String? // a place in the console, for the next page that loads
    private var window: NSWindow!
    private var statusItem: NSStatusItem?
    private var awake: NSObjectProtocol? // without a window the system would slow KYUU down
    private var statusLabel: NSMenuItem?
    private var statusLoginItem: NSMenuItem?
    private var color: NSKeyValueObservation?

    private var backgroundChoice: Bool? { UserDefaults.standard.object(forKey: "background") as? Bool }

    private var loginOn: Bool {
        let status = SMAppService.mainApp.status
        return status == .enabled || status == .requiresApproval
    }

    private var notices: Bool { UserDefaults.standard.object(forKey: "notices") as? Bool ?? true }

    private func flags() -> [String: String] {
        ["background": backgroundChoice == true ? "on" : (backgroundChoice == false ? "off" : "ask"),
         "login": loginOn ? "on" : "off", "notices": notices ? "on" : "off"]
    }

    func applicationDidFinishLaunching(_: Notification) {
        let event = NSAppleEventManager.shared().currentAppleEvent
        let atLogin = event?.eventID == kAEOpenApplication && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        UNUserNotificationCenter.current().delegate = self
        NSApp.mainMenu = menu()
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1240, height: 820),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.delegate = self
        window.minSize = NSSize(width: 420, height: 480)
        window.center()
        window.setFrameAutosaveName("console")
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        // The window follows the page, which has a light and a dark theme of its own.
        color = web.observe(\.underPageBackgroundColor) { [weak self] web, _ in
            guard let self, !web.isHidden, let color = web.underPageBackgroundColor?.usingColorSpace(.deviceRGB) else { return }
            window.backgroundColor = color
            window.appearance = NSAppearance(named: color.brightnessComponent < 0.5 ? .darkAqua : .aqua)
        }
        note.textColor = .secondaryLabelColor
        note.translatesAutoresizingMaskIntoConstraints = false
        web.navigationDelegate = self
        web.uiDelegate = self
        web.isHidden = true
        web.autoresizingMask = [.width, .height]
        let content = window.contentView!
        web.frame = content.bounds
        content.addSubview(web)
        content.addSubview(note)
        let handle = Handle(frame: NSRect(x: 0, y: content.bounds.height - 26, width: content.bounds.width, height: 26))
        handle.autoresizingMask = [.width, .minYMargin]
        content.addSubview(handle)
        note.centerXAnchor.constraint(equalTo: content.centerXAnchor).isActive = true
        note.centerYAnchor.constraint(equalTo: content.centerYAnchor).isActive = true
        lastFlags = flags()
        if atLogin, backgroundChoice == true {
            window.orderOut(nil)
            NSApp.setActivationPolicy(.accessory)
        } else {
            window.makeKeyAndOrderFront(nil)
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
        }
        updateStatusItem()
        start()
        Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in self?.lookForNews() }
    }

    private func start() {
        generation += 1
        let gen = generation
        starting = true
        helperRunning = false
        helperStartedAt = Date()
        window.title = server.shows == .sample ? say("KYUU（示例数据）", "KYUU (sample data)") : "KYUU"
        updateStatusItem()
        DispatchQueue.global().async { [weak self] in
            _ = Server.path // asks the shell, which takes a moment
            DispatchQueue.main.async { [weak self] in
                guard let self, gen == self.generation, !self.terminating else { return }
                do {
                    try self.server.start { [weak self] in
                        guard let self, gen == self.generation, !self.terminating else { return }
                        self.helperFailed()
                    }
                    self.helperRunning = true
                    self.updateStatusItem()
                    self.open(until: Date() + 60, gen: gen)
                } catch {
                    self.helperFailed(error: error)
                }
            }
        }
    }

    private func show(_ shows: Shows) {
        guard shows != server.shows, !changing else { return }
        changing = true
        generation += 1
        restartWork?.cancel()
        restartWork = nil
        helperRunning = false
        starting = true
        failures = 0
        notifiedStopped = false
        web.isHidden = true
        note.stringValue = say("正在启动…", "Starting…")
        note.isHidden = false
        updateStatusItem()
        UserDefaults.standard.set(shows.rawValue, forKey: "shows")
        let old = server
        DispatchQueue.global().async { [weak self] in
            old.stop()
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.changing = false
                guard !self.terminating else { return }
                self.server = Server(shows)
                self.start()
            }
        }
    }

    // What the page asks for, see servers.js and sites.js. The page names no file and no program.
    func userContentController(_: WKUserContentController, didReceive message: WKScriptMessage) {
        let from = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame, from.host == server.page.host, from.port == server.page.port, let text = message.body as? String else { return }
        switch text {
        case "background-on": setBackground(true); return
        case "background-off": setBackground(false); return
        case "login-on": setLogin(true); return
        case "login-off": setLogin(false); return
        case "notices-on": setNotices(true); return
        case "notices-off": setNotices(false); return
        case "folder": if server.shows == .mine { chooseFolder() }; return
        default: break
        }
        if let shows = Shows(rawValue: text) { return show(shows) }
        let words = text.split(separator: " ").map(String.init)
        if words.first == "pictures", server.shows == .mine { return camera.take(Array(words.dropFirst()), to: server.pictures) }
        guard let script = ["terminal": server.connect, "cleanup": server.cleanup, "decoys": server.decoys, "bring": server.bring][text], FileManager.default.fileExists(atPath: script.path),
              let terminal = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") else { return }
        NSWorkspace.shared.open([script], withApplicationAt: terminal, configuration: NSWorkspace.OpenConfiguration())
    }

    // The source code of a site. The page gets the path in its form, and the person still has to send that.
    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.beginSheetModal(for: window) { [weak self] in
            guard $0 == .OK, let path = panel.url?.path, let json = try? JSONEncoder().encode(path), let text = String(data: json, encoding: .utf8) else { return }
            self?.web.evaluateJavaScript("document.dispatchEvent(new CustomEvent('kyuufolder', { detail: \(text) }))", completionHandler: nil)
        }
    }

    // The first start makes the sample data, which takes a few seconds.
    private func open(until end: Date, gen: Int) {
        guard gen == generation, !terminating else { return }
        URLSession.shared.dataTask(with: URLRequest(url: server.page, timeoutInterval: 2)) { [weak self] _, answer, _ in
            DispatchQueue.main.async { [weak self] in
                guard let self, gen == self.generation, !self.terminating else { return }
                // 401 is the page to sign in, once the person has set a token.
                if let answer = answer as? HTTPURLResponse, [200, 401].contains(answer.statusCode) {
                    if let at = answer.url, at.host == "127.0.0.1" { self.server.page = at }
                    self.helperRunning = true
                    self.starting = false
                    self.updateStatusItem()
                    self.updateUserScript()
                    self.web.load(URLRequest(url: self.server.page))
                    if self.notifiedStopped {
                        self.notifiedStopped = false
                        self.postNotice(say("KYUU 又在防护了", "KYUU is protecting again"))
                    }
                } else if Date() < end {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [weak self] in
                        self?.open(until: end, gen: gen)
                    }
                } else {
                    self.helperFailed()
                }
            }
        }.resume()
    }

    private func helperFailed(error: Error? = nil) {
        // Only the very first start with a window still gets the alert and quits.
        guard shownPage || !window.isVisible else { return fail(error) }
        generation += 1
        restartWork?.cancel()
        restartWork = nil
        helperRunning = false
        starting = false
        // A run of ten minutes or more proves the helper was healthy and starts the count over.
        if Date().timeIntervalSince(helperStartedAt) >= 600 { failures = 0 }
        failures += 1
        let old = server
        DispatchQueue.global().async { old.stop() }
        note.stringValue = old.diskFull ? say("磁盘满了。腾出空间后，KYUU 会自己启动。", "The disk is full. KYUU starts again once there is space.")
            : say("KYUU 停了，正在重新启动…", "KYUU stopped. Starting it again…")
        web.isHidden = true
        note.isHidden = false
        updateStatusItem()
        if !notifiedStopped, failures == 3 || (!shownPage && !window.isVisible) {
            notifiedStopped = true
            postNotice(say("KYUU 停了", "KYUU stopped"), say("服务器现在没有人看着。", "Nothing watches your servers now."))
        }
        let delays: [TimeInterval] = [2, 10, 60, 300]
        let delay = delays[min(failures - 1, delays.count - 1)]
        let gen = generation
        let port = server.port
        let shows = server.shows
        let work = DispatchWorkItem { [weak self] in
            guard let self, gen == self.generation, !self.terminating else { return }
            self.restartWork = nil
            self.server = Server(shows, port: port)
            self.start()
        }
        restartWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    // Tells about an intrusion, or an alert to act on at once, that the person cannot see in the window.
    private func lookForNews() {
        guard server.shows == .mine, helperRunning, !starting, !terminating else { return }
        let gen = generation
        URLSession.shared.dataTask(with: URLRequest(url: server.page.appendingPathComponent("api/v1/home"), timeoutInterval: 20)) { [weak self] raw, answer, _ in
            guard (answer as? HTTPURLResponse)?.statusCode == 200, let raw, let home = try? JSONDecoder().decode(Home.self, from: raw) else { return }
            DispatchQueue.main.async { [weak self] in
                guard let self, gen == self.generation, !self.terminating else { return }
                self.tell(home)
            }
        }.resume()
    }

    private func tell(_ home: Home) {
        if notices, !mayNotify, !home.servers.isEmpty {
            mayNotify = true
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { _, _ in }
        }
        let before = news.seen
        let places = news.take(home, at: Date())
        if news.seen != before { UserDefaults.standard.set(news.seen, forKey: "told") }
        let looking = NSApp.isActive && window.isVisible && !window.isMiniaturized
        guard notices, !looking else { return }
        for (part, one, many) in [
            ("intrusions", say("发现入侵", "Intrusion detected"), say("发现 %d 起入侵", "%d intrusions detected")),
            ("alerts", say("有一个告警要立即处理", "An alert to fix now"), say("有 %d 个告警要立即处理", "%d alerts to fix now")),
        ] {
            let new = places.filter { $0.hasPrefix(part + "/") }
            guard let first = new.first else { continue }
            postNotice(new.count == 1 ? one : String(format: many, new.count), say("点开看怎么处理。", "Open KYUU to see what to do."), at: new.count == 1 ? first : part)
        }
    }

    // A click on a notice opens the window at the place that it is about.
    func userNotificationCenter(_: UNUserNotificationCenter, didReceive response: UNNotificationResponse, withCompletionHandler completionHandler: @escaping () -> Void) {
        defer { completionHandler() }
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier else { return }
        openWindow()
        guard let place = response.notification.request.content.userInfo["place"] as? String, News.isPlace(place) else { return }
        wanted = place
        if server.shows != .mine { show(.mine) } else if !web.isHidden { goWhereWanted() }
    }

    private func goWhereWanted() {
        guard server.shows == .mine, let place = wanted, News.isPlace(place) else { return }
        wanted = nil
        web.evaluateJavaScript("location.hash = '\(place)'", completionHandler: nil)
    }

    private func postNotice(_ title: String, _ body: String = "", at place: String? = nil) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if let place { content.userInfo = ["place": place] }
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }

    func userNotificationCenter(_: UNUserNotificationCenter, willPresent _: UNNotification, withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner])
    }

    private func fail(_ error: Error? = nil) {
        generation += 1
        restartWork?.cancel()
        restartWork = nil
        helperRunning = false
        starting = false
        updateStatusItem()
        let alert = NSAlert()
        alert.messageText = say("KYUU 没有启动成功", "KYUU did not start")
        alert.informativeText = server.diskFull ? say("磁盘满了。腾出空间后再打开 KYUU。", "The disk is full. Free some space, then open KYUU again.")
            : error?.localizedDescription ?? String((try? String(contentsOf: server.log, encoding: .utf8))?.suffix(600) ?? "")
        alert.addButton(withTitle: say("退出", "Quit"))
        alert.runModal()
        NSApp.terminate(nil)
    }

    private func setBackground(_ on: Bool) {
        UserDefaults.standard.set(on, forKey: "background")
        if on { UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { _, _ in } }
        updateStatusItem()
        pushSettings()
    }

    private func setLogin(_ on: Bool) {
        if on {
            try? SMAppService.mainApp.register()
            if SMAppService.mainApp.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        } else {
            try? SMAppService.mainApp.unregister()
        }
        updateStatusMenu()
        pushSettings()
    }

    private func setNotices(_ on: Bool) {
        UserDefaults.standard.set(on, forKey: "notices")
        pushSettings()
        guard on else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) { granted, _ in
            guard !granted, let settings = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") else { return }
            DispatchQueue.main.async { NSWorkspace.shared.open(settings) }
        }
    }

    private func flagScript() -> String {
        flags().map { "document.documentElement.dataset.\($0.key) = '\($0.value)'" }.joined(separator: "; ")
    }

    private func shellScript() -> String { "document.documentElement.dataset.shell = 'mac'; " + flagScript() }

    private func updateUserScript() {
        let controller = web.configuration.userContentController
        controller.removeAllUserScripts()
        controller.addUserScript(WKUserScript(source: shellScript(), injectionTime: .atDocumentStart, forMainFrameOnly: true))
    }

    // Values for the page come only from our own settings, never from a script message.
    private func pushSettings() {
        lastFlags = flags()
        updateUserScript()
        web.evaluateJavaScript(flagScript() + "; document.dispatchEvent(new Event('kyuushell'))", completionHandler: nil)
    }

    private func updateStatusItem() {
        guard backgroundChoice == true else {
            if let item = statusItem { NSStatusBar.system.removeStatusItem(item) }
            statusItem = nil
            statusLabel = nil
            statusLoginItem = nil
            if let awake { ProcessInfo.processInfo.endActivity(awake) }
            awake = nil
            return
        }
        if awake == nil { awake = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "KYUU protects servers") }
        if statusItem == nil { makeStatusItem() }
        updateStatusMenu()
    }

    private func makeStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.delegate = self
        let label = NSMenuItem(title: "", action: nil, keyEquivalent: "")
        label.isEnabled = false
        let openItem = NSMenuItem(title: say("打开 KYUU", "Open KYUU"), action: #selector(openWindow), keyEquivalent: "")
        openItem.target = self
        let loginItem = NSMenuItem(title: say("登录时打开", "Open at Login"), action: #selector(toggleLogin), keyEquivalent: "")
        loginItem.target = self
        let quitItem = NSMenuItem(title: say("退出 KYUU", "Quit KYUU"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
        quitItem.target = NSApp
        menu.items = [label, openItem, loginItem, .separator()] + helpItems() + [.separator(), quitItem]
        item.menu = menu
        statusLabel = label
        statusLoginItem = loginItem
        statusItem = item
    }

    private func helpItems() -> [NSMenuItem] {
        let items = [
            NSMenuItem(title: say("打开日志", "Show Logs"), action: #selector(showLogs), keyEquivalent: ""),
            NSMenuItem(title: say("反馈问题", "Report a Problem"), action: #selector(reportProblem), keyEquivalent: ""),
        ]
        for own in items { own.target = self }
        return items
    }

    @objc private func showLogs() {
        let logs = [server.log, server.previousLog].filter { FileManager.default.fileExists(atPath: $0.path) }
        NSWorkspace.shared.activateFileViewerSelecting(logs.isEmpty ? [server.folder] : logs)
    }

    // The page is public. Nothing goes along with it.
    @objc private func reportProblem() {
        NSWorkspace.shared.open(URL(string: "https://github.com/Link2theWorld/kyuu/issues/new/choose")!)
    }

    private func updateStatusMenu() {
        guard let item = statusItem else { return }
        let text: String
        if helperRunning, !starting {
            text = say("正在防护", "Protecting")
        } else if starting {
            text = say("正在启动…", "Starting…")
        } else {
            text = say("没有在防护", "Not protecting")
        }
        if let image = NSImage(systemSymbolName: helperRunning ? "heart" : "heart.slash", accessibilityDescription: text) {
            image.isTemplate = true
            item.button?.image = image
        }
        item.button?.setAccessibilityLabel(text)
        item.button?.toolTip = text
        statusLabel?.title = text
        statusLoginItem?.state = loginOn ? .on : .off
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        if menu == statusItem?.menu { updateStatusMenu() }
    }

    private func keepInBackground() {
        // A window that disappears in full screen leaves an empty space behind.
        if window.styleMask.contains(.fullScreen) {
            hides = true
            return window.toggleFullScreen(nil)
        }
        window.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
        updateStatusItem()
    }

    func windowDidExitFullScreen(_: Notification) {
        guard hides else { return }
        hides = false
        keepInBackground()
    }

    @objc private func openWindow() {
        NSApp.setActivationPolicy(.regular)
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowShouldClose(_: NSWindow) -> Bool {
        let bg = backgroundChoice
        if bg == true {
            keepInBackground()
        } else if bg == nil, server.shows != .sample {
            let alert = NSAlert()
            alert.messageText = say("关掉窗口后，要继续在后台防护吗？", "Keep protecting in the background after the window closes?")
            alert.addButton(withTitle: say("继续防护", "Keep Protecting"))
            alert.addButton(withTitle: say("退出 KYUU", "Quit KYUU"))
            let choice = alert.runModal()
            guard !terminating else { return false }
            if choice == .alertFirstButtonReturn {
                setBackground(true)
                keepInBackground()
            } else {
                UserDefaults.standard.set(false, forKey: "background")
                NSApp.terminate(nil)
            }
        } else {
            NSApp.terminate(nil)
        }
        return false
    }

    func applicationShouldHandleReopen(_: NSApplication, hasVisibleWindows _: Bool) -> Bool {
        openWindow()
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }

    func applicationDidBecomeActive(_: Notification) {
        if lastFlags != flags() { pushSettings() }
        updateStatusMenu()
    }

    func applicationWillTerminate(_: Notification) {
        terminating = true
        generation += 1
        restartWork?.cancel()
        restartWork = nil
        if !changing { server.stop() }
    }

    func webView(_: WKWebView, didFinish _: WKNavigation!) {
        shownPage = true
        helperRunning = true
        starting = false
        updateStatusItem()
        note.isHidden = true
        web.isHidden = false
        web.underPageBackgroundColor = nil // back to that of the page, and tells the window
        window.makeFirstResponder(web)
        goWhereWanted()
    }

    // The window shows the console only. Everything else opens in the browser or the mail program.
    func webView(_: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        let own = url.host == server.page.host && url.port == server.page.port
        if action.shouldPerformDownload, own || url.scheme == "blob" { return decisionHandler(.download) }
        if own, action.targetFrame != nil {
            updateUserScript()
            return decisionHandler(.allow)
        }
        if ["https", "http", "mailto"].contains(url.scheme) { NSWorkspace.shared.open(url) }
        decisionHandler(.cancel)
    }

    func webView(_: WKWebView, navigationAction _: WKNavigationAction, didBecome download: WKDownload) {
        downloads.insert(download)
        download.delegate = self
    }

    func webView(_: WKWebView, navigationResponse _: WKNavigationResponse, didBecome download: WKDownload) {
        downloads.insert(download)
        download.delegate = self
    }

    func download(_: WKDownload, decideDestinationUsing _: URLResponse, suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let file = panel.url else { return completionHandler(nil) }
        try? FileManager.default.removeItem(at: file) // the panel asked before it replaces one
        completionHandler(file)
    }

    func downloadDidFinish(_ download: WKDownload) {
        downloads.remove(download)
        // Only now there is a backup: whoever closes the panel has none.
        guard download.originalRequest?.url?.path.hasPrefix("/api/v1/upkeep/backup/") == true else { return }
        web.evaluateJavaScript("document.dispatchEvent(new Event('kyuusaved'))", completionHandler: nil)
    }

    func webView(_: WKWebView, runOpenPanelWith choice: WKOpenPanelParameters, initiatedByFrame _: WKFrameInfo, completionHandler done: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = choice.allowsMultipleSelection
        panel.beginSheetModal(for: window) { done($0 == .OK ? panel.urls : nil) }
    }

    func download(_ download: WKDownload, didFailWithError _: Error, resumeData _: Data?) { downloads.remove(download) }

    @objc private func reload() {
        updateUserScript()
        web.reload()
    }
    @objc private func showMine() { show(.mine) }
    @objc private func showSample() { show(.sample) }
    @objc private func toggleBackground() { setBackground(backgroundChoice != true) }
    @objc private func toggleLogin() { setLogin(!loginOn) }
    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        guard item.action != nil else { return false }
        switch item.action {
        case #selector(showMine): item.state = server.shows == .mine ? .on : .off
        case #selector(showSample): item.state = server.shows == .sample ? .on : .off
        case #selector(toggleBackground): item.state = backgroundChoice == true ? .on : .off
        case #selector(toggleLogin): item.state = loginOn ? .on : .off
        default: break
        }
        return true
    }

    private func menu() -> NSMenu {
        let bar = NSMenu()
        func add(_ title: String, _ items: [NSMenuItem]) {
            let menu = NSMenu(title: title)
            menu.items = items
            let item = NSMenuItem()
            item.submenu = menu
            bar.addItem(item)
        }
        func item(_ title: String, _ action: Selector, _ key: String, _ keys: NSEvent.ModifierFlags = .command) -> NSMenuItem {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
            item.keyEquivalentModifierMask = keys
            return item
        }
        add("KYUU", [
            item(say("关于 KYUU", "About KYUU"), #selector(NSApplication.orderFrontStandardAboutPanel(_:)), ""),
            .separator(),
            item(say("隐藏 KYUU", "Hide KYUU"), #selector(NSApplication.hide(_:)), "h"),
            .separator(),
            item(say("退出 KYUU", "Quit KYUU"), #selector(NSApplication.terminate(_:)), "q"),
        ])
        add(say("编辑", "Edit"), [
            item(say("撤销", "Undo"), Selector(("undo:")), "z"),
            item(say("重做", "Redo"), Selector(("redo:")), "z", [.command, .shift]),
            .separator(),
            item(say("剪切", "Cut"), #selector(NSText.cut(_:)), "x"),
            item(say("拷贝", "Copy"), #selector(NSText.copy(_:)), "c"),
            item(say("粘贴", "Paste"), #selector(NSText.paste(_:)), "v"),
            item(say("全选", "Select All"), #selector(NSText.selectAll(_:)), "a"),
        ])
        let view = [
            item(say("我的服务器", "My Servers"), #selector(showMine), "1"),
            item(say("示例数据", "Sample Data"), #selector(showSample), "2"),
            .separator(),
            item(say("刷新", "Reload"), #selector(reload), "r"),
            .separator(),
            item(say("关窗后继续防护", "Keep Protecting After Closing"), #selector(toggleBackground), ""),
            item(say("登录时打开", "Open at Login"), #selector(toggleLogin), ""),
        ]
        for own in view { own.target = self }
        add(say("显示", "View"), view)
        add(say("窗口", "Window"), [
            item(say("最小化", "Minimize"), #selector(NSWindow.performMiniaturize(_:)), "m"),
            item(say("关闭", "Close"), #selector(NSWindow.performClose(_:)), "w"),
        ])
        add(say("帮助", "Help"), helpItems())
        return bar
    }
}

let delegate = App()
NSApplication.shared.setActivationPolicy(.regular)
NSApplication.shared.delegate = delegate
NSApplication.shared.run()
