// KYUU for the Mac: the console in a window of its own, for the servers of its user or with the sample data of kyuu demo.
import Cocoa
import Security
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
    var log: URL { folder.appendingPathComponent("kyuu.log") }
    // The page keeps its language and the finished levels per address, so the port stays the same where it can.
    let port = (47878...47887).first(where: isFree) ?? 47878
    var page: URL { URL(string: "http://127.0.0.1:\(port)/")! }
    private let shell = Process()
    private let input = Pipe()

    init(_ shows: Shows) { self.shows = shows }

    func start(ended: @escaping () -> Void) throws {
        // That of kyuu demo is public.
        let passphrase = shows == .sample ? "kyuu-demo-ephemeral-passphrase" : try vaultPassphrase()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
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

// Moves the window. The page reaches under the title bar and would take the mouse there.
final class Handle: NSView {
    override func acceptsFirstMouse(for _: NSEvent?) -> Bool { true }
    override func mouseDown(with event: NSEvent) {
        if event.clickCount == 2 { window?.performZoom(nil) } else { window?.performDrag(with: event) }
    }
}

final class App: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, WKScriptMessageHandler, NSMenuItemValidation {
    private var server = Server(UserDefaults.standard.string(forKey: "shows").flatMap(Shows.init) ?? .mine)
    // Nothing else keeps a download alive.
    private var downloads = Set<WKDownload>()
    private lazy var web: WKWebView = {
        let settings = WKWebViewConfiguration()
        settings.userContentController.add(self, name: "kyuu")
        // The page leaves room for the buttons of the window.
        settings.userContentController.addUserScript(WKUserScript(
            source: "document.documentElement.dataset.shell = 'mac'", injectionTime: .atDocumentStart, forMainFrameOnly: true))
        return WKWebView(frame: .zero, configuration: settings)
    }()
    private let note = NSTextField(labelWithString: say("正在启动…", "Starting…"))
    private var changing = false // from one server to the next
    private var window: NSWindow!
    private var color: NSKeyValueObservation?

    func applicationDidFinishLaunching(_: Notification) {
        NSApp.mainMenu = menu()
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1240, height: 820),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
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
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        start()
    }

    private func start() {
        window.title = server.shows == .sample ? say("KYUU（示例数据）", "KYUU (sample data)") : "KYUU"
        DispatchQueue.global().async { [self] in
            _ = Server.path // asks the shell, which takes a moment
            DispatchQueue.main.async { [self] in
                do {
                    try server.start { [weak self] in self?.fail() }
                    open(until: Date() + 60)
                } catch {
                    fail(error)
                }
            }
        }
    }

    private func show(_ shows: Shows) {
        guard shows != server.shows, !changing else { return }
        changing = true
        web.isHidden = true
        note.isHidden = false
        UserDefaults.standard.set(shows.rawValue, forKey: "shows")
        DispatchQueue.global().async { [self] in
            server.stop()
            DispatchQueue.main.async { [self] in
                server = Server(shows)
                start()
                changing = false
            }
        }
    }

    // What the page asks for, see servers.js. The page names no file and no program.
    func userContentController(_: WKUserContentController, didReceive message: WKScriptMessage) {
        let from = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame, from.host == server.page.host, from.port == server.page.port, let text = message.body as? String else { return }
        if let shows = Shows(rawValue: text) { return show(shows) }
        guard text == "terminal", FileManager.default.fileExists(atPath: server.connect.path),
              let terminal = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Terminal") else { return }
        NSWorkspace.shared.open([server.connect], withApplicationAt: terminal, configuration: NSWorkspace.OpenConfiguration())
    }

    // The first start makes the sample data, which takes a few seconds.
    private func open(until end: Date) {
        URLSession.shared.dataTask(with: URLRequest(url: server.page, timeoutInterval: 2)) { [self] _, answer, _ in
            DispatchQueue.main.async { [self] in
                if (answer as? HTTPURLResponse)?.statusCode == 200 {
                    web.load(URLRequest(url: server.page))
                } else if Date() < end {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [self] in open(until: end) }
                } else {
                    fail()
                }
            }
        }.resume()
    }

    private func fail(_ error: Error? = nil) {
        let alert = NSAlert()
        alert.messageText = say("KYUU 没有启动成功", "KYUU did not start")
        alert.informativeText = error?.localizedDescription ?? String((try? String(contentsOf: server.log, encoding: .utf8))?.suffix(600) ?? "")
        alert.addButton(withTitle: say("退出", "Quit"))
        alert.runModal()
        NSApp.terminate(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { true }
    func applicationWillTerminate(_: Notification) { if !changing { server.stop() } }

    func webView(_: WKWebView, didFinish _: WKNavigation!) {
        note.isHidden = true
        web.isHidden = false
        web.underPageBackgroundColor = nil // back to that of the page, and tells the window
        window.makeFirstResponder(web)
    }

    // The window shows the console only. Everything else opens in the browser or the mail program.
    func webView(_: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        let own = url.host == server.page.host && url.port == server.page.port
        if action.shouldPerformDownload, own || url.scheme == "blob" { return decisionHandler(.download) }
        if own, action.targetFrame != nil { return decisionHandler(.allow) }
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

    func downloadDidFinish(_ download: WKDownload) { downloads.remove(download) }

    func download(_ download: WKDownload, didFailWithError _: Error, resumeData _: Data?) { downloads.remove(download) }

    @objc private func reload() { web.reload() }
    @objc private func showMine() { show(.mine) }
    @objc private func showSample() { show(.sample) }
    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        item.state = item.action == (server.shows == .mine ? #selector(showMine) : #selector(showSample)) ? .on : .off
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
        ]
        for own in view { own.target = self }
        add(say("显示", "View"), view)
        add(say("窗口", "Window"), [
            item(say("最小化", "Minimize"), #selector(NSWindow.performMiniaturize(_:)), "m"),
            item(say("关闭", "Close"), #selector(NSWindow.performClose(_:)), "w"),
        ])
        return bar
    }
}

let delegate = App()
NSApplication.shared.setActivationPolicy(.regular)
NSApplication.shared.delegate = delegate
NSApplication.shared.run()
