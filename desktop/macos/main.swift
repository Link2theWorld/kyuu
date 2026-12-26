// KYUU for the Mac: the console in a window of its own, with the sample data of kyuu demo.
import Cocoa
import WebKit

let chinese = Bundle.main.preferredLocalizations.first?.hasPrefix("zh") ?? false
func say(_ zh: String, _ en: String) -> String { chinese ? zh : en }

// Runs the kyuu program of the bundle. It ends with the app, also when the app crashes: the script then reads the end
// of its input.
final class Server {
    static let script = """
    exec 3<&0
    [ -f kyuu.yaml ] || "$KYUU" demo --work-dir "$PWD" --simulate-intrusion --no-llm --no-color </dev/null || exit 1
    "$KYUU" serve --listen "$ADDRESS" --dashboard --dashboard-interactive --no-llm --no-color </dev/null 3<&- &
    server=$!
    { read -r _; kill "$server"; } <&3 &
    watch=$!
    wait "$server"
    status=$?
    kill "$watch" 2>/dev/null
    exit "$status"
    """
    let folder = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("KYUU/demo")
    var log: URL { folder.appendingPathComponent("kyuu.log") }
    // The page keeps its language and the finished levels per address, so the port stays the same where it can.
    let port = (47878...47887).first(where: isFree) ?? 47878
    var page: URL { URL(string: "http://127.0.0.1:\(port)/")! }
    private let shell = Process()
    private let input = Pipe()

    func start(ended: @escaping () -> Void) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        FileManager.default.createFile(atPath: log.path, contents: nil, attributes: [.posixPermissions: 0o600])
        let output = try FileHandle(forWritingTo: log)
        shell.executableURL = URL(fileURLWithPath: "/bin/sh")
        shell.arguments = ["-c", Self.script]
        shell.currentDirectoryURL = folder
        shell.environment = [
            "HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "ADDRESS": "127.0.0.1:\(port)",
            "KYUU": Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/kyuu").path,
            "KYUU_PASSPHRASE": "kyuu-demo-ephemeral-passphrase", // the public one of kyuu demo
        ]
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

final class App: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate {
    private let server = Server()
    private let web: WKWebView = {
        let settings = WKWebViewConfiguration()
        // The page leaves room for the buttons of the window.
        settings.userContentController.addUserScript(WKUserScript(
            source: "document.documentElement.dataset.shell = 'mac'", injectionTime: .atDocumentStart, forMainFrameOnly: true))
        return WKWebView(frame: .zero, configuration: settings)
    }()
    private let note = NSTextField(labelWithString: say("正在启动…", "Starting…"))
    private var window: NSWindow!
    private var color: NSKeyValueObservation?

    func applicationDidFinishLaunching(_: Notification) {
        NSApp.mainMenu = menu()
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1240, height: 820),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.title = say("KYUU（示例数据）", "KYUU (sample data)")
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
        do {
            try server.start { [weak self] in self?.fail() }
            open(until: Date() + 60)
        } catch {
            fail()
        }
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

    private func fail() {
        let alert = NSAlert()
        alert.messageText = say("KYUU 没有启动成功", "KYUU did not start")
        alert.informativeText = String((try? String(contentsOf: server.log, encoding: .utf8))?.suffix(600) ?? "")
        alert.addButton(withTitle: say("退出", "Quit"))
        alert.runModal()
        NSApp.terminate(nil)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { true }
    func applicationWillTerminate(_: Notification) { server.stop() }

    func webView(_: WKWebView, didFinish _: WKNavigation!) {
        note.isHidden = true
        web.isHidden = false
        web.underPageBackgroundColor = nil // back to that of the page, and tells the window
        window.makeFirstResponder(web)
    }

    // The window shows the console only. Everything else opens in the browser or the mail program.
    func webView(_: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        if url.host == server.page.host, url.port == server.page.port, action.targetFrame != nil { return decisionHandler(.allow) }
        if ["https", "http", "mailto"].contains(url.scheme) { NSWorkspace.shared.open(url) }
        decisionHandler(.cancel)
    }

    @objc private func reload() { web.reload() }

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
        let again = item(say("刷新", "Reload"), #selector(reload), "r")
        again.target = self
        add(say("窗口", "Window"), [
            again,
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
