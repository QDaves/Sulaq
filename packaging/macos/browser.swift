import Cocoa
import Darwin
import Foundation
import Network
import Security
import WebKit

private let hookSource = """
(() => {
    if (window.__sulaqHooked) return;
    window.__sulaqHooked = true;
    const origSlice = Array.prototype.slice;
    const sent = new Set();
    const tracked = [];
    const log = (msg) => {
        try {
            window.webkit.messageHandlers.sulaqLog.postMessage(String(msg));
        } catch (_) {}
    };
    const frameTag = () => {
        try {
            return (window === window.top ? 'top' : 'iframe') + '@' + location.host;
        } catch (_) {
            return 'frame';
        }
    };
    log('hook loaded in ' + frameTag() + ' ' + location.href);
    window.addEventListener('error', (e) => {
        const src = (e.target && (e.target.src || e.target.href)) || e.filename || '';
        log('JS_ERR [' + frameTag() + ']: ' + (e.message || 'resource error') + ' ' + src + (e.lineno ? ':' + e.lineno : ''));
    }, true);
    window.addEventListener('unhandledrejection', (e) => {
        log('JS_REJ [' + frameTag() + ']: ' + String(e.reason));
    });
    const origErr = console.error;
    console.error = function() {
        try {
            log('CONSOLE_ERR [' + frameTag() + ']: ' + Array.from(arguments).map(String).join(' ').slice(0, 300));
        } catch (_) {}
        return origErr.apply(this, arguments);
    };
    const origWarn = console.warn;
    console.warn = function() {
        try {
            log('CONSOLE_WARN [' + frameTag() + ']: ' + Array.from(arguments).map(String).join(' ').slice(0, 240));
        } catch (_) {}
        return origWarn.apply(this, arguments);
    };
    const post = (arr, via) => {
        if (!arr || arr.length !== 256) return;
        const seen = new Uint8Array(256);
        const out = new Array(256);
        for (let i = 0; i < 256; i++) {
            const v = arr[i];
            if (typeof v !== 'number' || (v | 0) !== v || v < 0 || v > 255 || seen[v]) return;
            seen[v] = 1;
            out[i] = v;
        }
        const sig = origSlice.call(out, 0, 16).join(',') + '|' + origSlice.call(out, 240, 256).join(',');
        if (sent.has(sig)) return;
        sent.add(sig);
        if (sent.size > 64) sent.clear();
        log('RC4_KEY captured via ' + via + ' in ' + frameTag() + ' head=' + origSlice.call(out, 0, 6).join(','));
        try {
            window.webkit.messageHandlers.sulaq.postMessage(out);
        } catch (err) {
            log('RC4_KEY postMessage failed: ' + err);
        }
    };
    const scanObject = (obj, via) => {
        if (!obj || typeof obj !== 'object') return;
        try {
            for (const key of Object.keys(obj)) {
                const val = obj[key];
                if (val && val.length === 256) post(val, via);
            }
        } catch (_) {}
    };
    const track = (arr) => {
        if (typeof WeakRef === 'undefined' || !arr || arr.length !== 256) return;
        if (tracked.length >= 128) tracked.shift();
        tracked.push(new WeakRef(arr));
    };
    const flushTracked = (via) => {
        for (let i = tracked.length - 1; i >= 0; i--) {
            const ref = tracked[i].deref();
            if (!ref) {
                tracked.splice(i, 1);
            } else {
                post(ref, via);
            }
        }
    };
    const origDefineProperty = Object.defineProperty;
    Object.defineProperty = function(target, prop, desc) {
        const res = origDefineProperty.call(this, target, prop, desc);
        try {
            if (prop === 'name' && typeof target === 'function' && target.prototype) {
                const p = target.prototype;
                if (typeof p.init === 'function' && typeof p.next === 'function' && (typeof p.mark === 'function' || typeof p.encrypt === 'function') && !p.__sulaqWrapped) {
                    p.__sulaqWrapped = true;
                    log('RC4_CLASS wrapped in ' + frameTag() + ' name=' + String(desc && desc.value));
                    const origInit = p.init;
                    p.init = function() {
                        const ret = origInit.apply(this, arguments);
                        scanObject(this, 'init');
                        return ret;
                    };
                    if (typeof p.mark === 'function') {
                        const origMark = p.mark;
                        p.mark = function() {
                            scanObject(this, 'mark');
                            return origMark.apply(this, arguments);
                        };
                    }
                    if (typeof p.encrypt === 'function') {
                        const origEncrypt = p.encrypt;
                        let postCount = 0;
                        p.encrypt = function() {
                            scanObject(this, 'encrypt');
                            const ret = origEncrypt.apply(this, arguments);
                            if (postCount < 8) {
                                postCount++;
                                scanObject(this, 'encrypt_post');
                            }
                            return ret;
                        };
                    }
                }
            }
        } catch (_) {}
        return res;
    };
    const origFill = Array.prototype.fill;
    Array.prototype.fill = function() {
        const res = origFill.apply(this, arguments);
        if (this.length === 256) track(this);
        return res;
    };
    Array.prototype.slice = function() {
        if (arguments.length === 0 && this.length === 256) post(this, 'slice');
        return origSlice.apply(this, arguments);
    };
    const NativeWS = window.WebSocket;
    if (typeof NativeWS === 'function') {
        let sendLogged = 0;
        const WrappedWS = function(url, protocols) {
            log('WS_NEW [' + frameTag() + ']: ' + String(url) + ' proto=' + JSON.stringify(protocols || null));
            const ws = arguments.length > 1 ? new NativeWS(url, protocols) : new NativeWS(url);
            ws.addEventListener('open', () => log('WS_OPEN: ' + String(url)));
            ws.addEventListener('error', () => log('WS_ERR: ' + String(url)));
            ws.addEventListener('close', (ev) => log('WS_CLOSE: ' + String(url) + ' code=' + ev.code + ' reason=' + ev.reason));
            return ws;
        };
        WrappedWS.prototype = NativeWS.prototype;
        WrappedWS.CONNECTING = NativeWS.CONNECTING;
        WrappedWS.OPEN = NativeWS.OPEN;
        WrappedWS.CLOSING = NativeWS.CLOSING;
        WrappedWS.CLOSED = NativeWS.CLOSED;
        window.WebSocket = WrappedWS;
        const origSend = NativeWS.prototype.send;
        NativeWS.prototype.send = function(data) {
            flushTracked('ws.send');
            if (sendLogged < 8) {
                sendLogged++;
                const len = data ? (data.byteLength ?? data.length ?? '?') : 0;
                log('WS_SEND #' + sendLogged + ' len=' + len);
            }
            return origSend.apply(this, arguments);
        };
    }
    const origGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function(type) {
        const ctx = origGetContext.apply(this, arguments);
        if (ctx && type && String(type).toLowerCase().indexOf('webgl') !== -1) {
            try {
                const buf = ctx.createBuffer();
                if (!buf) {
                    log('WEBGL_FALLBACK: createBuffer returned null');
                    return null;
                }
                ctx.deleteBuffer(buf);
            } catch (err) {
                log('WEBGL_FALLBACK: ' + err);
                return null;
            }
        }
        return ctx;
    };
})();
"""

struct HotelOption {
    let code: String
    let label: String
    let host: String
    let url: String
}

private let hotels: [HotelOption] = [
    HotelOption(code: "COM", label: "habbo.com", host: "www.habbo.com", url: "https://www.habbo.com/hotel"),
    HotelOption(code: "DE", label: "habbo.de", host: "www.habbo.de", url: "https://www.habbo.de/hotel"),
    HotelOption(code: "BR", label: "habbo.com.br", host: "www.habbo.com.br", url: "https://www.habbo.com.br/hotel"),
    HotelOption(code: "ES", label: "habbo.es", host: "www.habbo.es", url: "https://www.habbo.es/hotel"),
    HotelOption(code: "FI", label: "habbo.fi", host: "www.habbo.fi", url: "https://www.habbo.fi/hotel"),
    HotelOption(code: "FR", label: "habbo.fr", host: "www.habbo.fr", url: "https://www.habbo.fr/hotel"),
    HotelOption(code: "IT", label: "habbo.it", host: "www.habbo.it", url: "https://www.habbo.it/hotel"),
    HotelOption(code: "NL", label: "habbo.nl", host: "www.habbo.nl", url: "https://www.habbo.nl/hotel"),
    HotelOption(code: "TR", label: "habbo.com.tr", host: "www.habbo.com.tr", url: "https://www.habbo.com.tr/hotel"),
    HotelOption(code: "S2", label: "sandbox.habbo.com", host: "sandbox.habbo.com", url: "https://sandbox.habbo.com/hotel"),
]

private let lastHotelKey = "sulaq.browser.lastHotelUrl"

final class DebugLogger {
    private let lock = NSLock()
    private var lines: [String] = []
    private let formatter: DateFormatter
    #if SULAQ_DEBUG_BROWSER
    private let fileUrl = URL(fileURLWithPath: "/tmp/sulaq-browser.log")
    #endif
    var onUpdate: ((String) -> Void)?

    init() {
        formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss.SSS"
        #if SULAQ_DEBUG_BROWSER
        try? "".write(to: fileUrl, atomically: true, encoding: .utf8)
        #endif
    }

    func log(_ message: String) {
        let stamp = formatter.string(from: Date())
        let line = "[\(stamp)] \(message)"
        var snapshot = ""
        lock.lock()
        lines.append(line)
        if lines.count > 400 {
            lines.removeFirst(lines.count - 400)
        }
        snapshot = lines.joined(separator: "\n")
        lock.unlock()
        #if SULAQ_DEBUG_BROWSER
        if let data = (line + "\n").data(using: .utf8) {
            if let handle = try? FileHandle(forWritingTo: fileUrl) {
                handle.seekToEndOfFile()
                handle.write(data)
                try? handle.close()
            } else {
                try? data.write(to: fileUrl)
            }
        }
        #endif
        DispatchQueue.main.async { [weak self] in
            self?.onUpdate?(snapshot)
        }
    }

    func fullText() -> String {
        lock.lock()
        var text = lines.joined(separator: "\n")
        lock.unlock()
        let home = FileManager.default.homeDirectoryForCurrentUser
        let appLog = home.appendingPathComponent("Library/Application Support/dev.sulaq.Sulaq/logs/sulaq.log")
        if let raw = try? String(contentsOf: appLog, encoding: .utf8) {
            let tail = raw.split(separator: "\n").suffix(40).joined(separator: "\n")
            if !tail.isEmpty {
                text += "\n\n=== sulaq.log ===\n" + tail
            }
        }
        return text
    }
}

func buildPickerHtml() -> String {
    let cards = hotels.map { h in
        """
        <button class="card" onclick="pick('\(h.url)')">
            <span class="code">\(h.code)</span>
            <span class="host">\(h.label)</span>
        </button>
        """
    }.joined(separator: "\n")

    return """
    <!doctype html>
    <html>
    <head>
    <meta charset="utf-8">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        html, body {
            height: 100%;
            background: #141416;
            color: #f2f2f5;
            font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif;
            -webkit-font-smoothing: antialiased;
            user-select: none;
        }
        .wrap {
            min-height: 100%;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 36px;
        }
        .box {
            width: 100%;
            max-width: 560px;
        }
        h1 {
            font-size: 20px;
            font-weight: 600;
            letter-spacing: -0.02em;
            margin-bottom: 6px;
        }
        p {
            font-size: 13px;
            color: #8e8e98;
            margin-bottom: 24px;
        }
        .grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 10px;
        }
        .card {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 13px 15px;
            background: #1c1c20;
            border: 1px solid #2a2a30;
            border-radius: 10px;
            color: #f2f2f5;
            font: inherit;
            cursor: pointer;
            text-align: left;
            transition: background 0.12s ease, border-color 0.12s ease;
        }
        .card:hover {
            background: #25252b;
            border-color: #3f3f48;
        }
        .card:active {
            background: #2d2d35;
        }
        .code {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 38px;
            height: 24px;
            border-radius: 6px;
            background: #28282f;
            color: #d4d4dc;
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.04em;
            flex-shrink: 0;
        }
        .host {
            font-size: 13px;
            font-weight: 500;
            color: #e6e6ec;
        }
    </style>
    </head>
    <body>
    <div class="wrap">
        <div class="box">
            <h1>Select a hotel</h1>
            <p>Your selection is remembered for the next connection. You can switch anytime in the bar above.</p>
            <div class="grid">
                \(cards)
            </div>
        </div>
    </div>
    <script>
        function pick(url) {
            try {
                window.webkit.messageHandlers.sulaqNav.postMessage(url);
            } catch (_) {
                location.href = url;
            }
        }
    </script>
    </body>
    </html>
    """
}

struct LaunchConfig {
    let initialSlot: Int
    let startUrl: URL?
    let proxyHost: String
    let proxyPort: UInt16
    let keyUrl: URL
    let keyToken: String
    let caPath: String?
    let matchDomains: [String]
}

func parseArgs() -> LaunchConfig {
    let args = CommandLine.arguments
    var initialSlot = 1
    var urlText = ""
    var proxyHost = "127.0.0.1"
    var proxyPort: UInt16 = 8088
    var keyUrlText = ""
    var caPath: String? = nil
    var matchDomains: [String] = []

    var index = 1
    while index < args.count {
        let arg = args[index]
        if arg == "--slot", index + 1 < args.count {
            if let parsed = Int(args[index + 1]), parsed >= 1 {
                initialSlot = parsed
            }
            index += 2
        } else if arg == "--url", index + 1 < args.count {
            urlText = args[index + 1]
            index += 2
        } else if arg == "--proxy-host", index + 1 < args.count {
            proxyHost = args[index + 1]
            index += 2
        } else if arg == "--proxy-port", index + 1 < args.count {
            if let parsed = UInt16(args[index + 1]) {
                proxyPort = parsed
            }
            index += 2
        } else if arg == "--key-url", index + 1 < args.count {
            keyUrlText = args[index + 1]
            index += 2
        } else if arg == "--ca", index + 1 < args.count {
            caPath = args[index + 1]
            index += 2
        } else if arg == "--match-domains", index + 1 < args.count {
            matchDomains = args[index + 1]
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            index += 2
        } else {
            index += 1
        }
    }

    if keyUrlText.isEmpty {
        keyUrlText = "http://\(proxyHost):\(proxyPort)/__sulaq_key"
    }
    let startUrl = urlText.isEmpty ? nil : URL(string: urlText)
    let keyUrl = URL(string: keyUrlText) ?? URL(string: "http://127.0.0.1:8088/__sulaq_key")!
    let token = ProcessInfo.processInfo.environment["SULAQ_KEY_TOKEN"] ?? ""
    return LaunchConfig(
        initialSlot: initialSlot,
        startUrl: startUrl,
        proxyHost: proxyHost,
        proxyPort: proxyPort,
        keyUrl: keyUrl,
        keyToken: token,
        caPath: caPath,
        matchDomains: matchDomains
    )
}

func loadCaCertificate(path: String?) -> SecCertificate? {
    guard let path = path, let pem = try? String(contentsOfFile: path, encoding: .utf8) else {
        return nil
    }
    let body = pem
        .components(separatedBy: .newlines)
        .filter { !$0.hasPrefix("-----") && !$0.isEmpty }
        .joined()
    guard let der = Data(base64Encoded: body) else {
        return nil
    }
    return SecCertificateCreateWithData(nil, der as CFData)
}

final class KeyForwarder: NSObject, WKScriptMessageHandler {
    private let proxyHost: String
    private let proxyPort: UInt16
    private let keyToken: String
    private let logger: DebugLogger
    private let queue = DispatchQueue(label: "sulaq.key.forwarder")

    init(proxyHost: String, proxyPort: UInt16, keyToken: String, logger: DebugLogger) {
        self.proxyHost = proxyHost
        self.proxyPort = proxyPort
        self.keyToken = keyToken
        self.logger = logger
        super.init()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let values = message.body as? [NSNumber], values.count == 256 else {
            logger.log("KEY_MSG invalid payload")
            return
        }
        var bytes = [UInt8](repeating: 0, count: 256)
        for index in 0..<256 {
            let v = values[index].intValue
            if v < 0 || v > 255 {
                return
            }
            bytes[index] = UInt8(v)
        }
        let host = self.proxyHost
        let port = self.proxyPort
        let token = self.keyToken
        let log = self.logger
        queue.async {
            let status = sendKeyRaw(host: host, port: port, token: token, table: bytes)
            log.log("KEY_POST \(host):\(port) -> \(status)")
        }
    }
}

func sendKeyRaw(host: String, port: UInt16, token: String, table: [UInt8]) -> String {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return "socket_err(\(errno))" }
    defer { Darwin.close(fd) }

    var tv = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    guard host.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) }) == 1 else {
        return "bad_host"
    }

    let connected = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard connected == 0 else { return "connect_err(\(errno))" }

    let head = "POST /__sulaq_key HTTP/1.1\r\nHost: \(host):\(port)\r\nX-Sulaq-Token: \(token)\r\nContent-Type: application/octet-stream\r\nContent-Length: 256\r\nConnection: close\r\n\r\n"
    var payload = Array(head.utf8)
    payload.append(contentsOf: table)
    payload.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var sent = 0
        while sent < raw.count {
            let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
            if n <= 0 { break }
            sent += n
        }
    }
    var reply = [UInt8](repeating: 0, count: 64)
    let got = Darwin.recv(fd, &reply, reply.count, 0)
    if got > 0 {
        let firstLine = String(bytes: reply[0..<got], encoding: .utf8)?.split(separator: "\r\n").first.map(String.init) ?? "ok"
        return firstLine
    }
    return "no_reply(\(errno))"
}

final class LogHandler: NSObject, WKScriptMessageHandler {
    private let logger: DebugLogger

    init(logger: DebugLogger) {
        self.logger = logger
        super.init()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if let text = message.body as? String {
            logger.log(text)
        }
    }
}

final class NavHandler: NSObject, WKScriptMessageHandler {
    private let onPick: (String) -> Void

    init(onPick: @escaping (String) -> Void) {
        self.onPick = onPick
        super.init()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame,
              let url = message.body as? String,
              let parsed = URL(string: url),
              parsed.scheme == "https",
              let host = parsed.host?.lowercased(),
              hotels.contains(where: { $0.host == host })
        else { return }
        onPick(url)
    }
}

final class PopupController: NSObject, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate {
    let window: NSWindow
    let webView: WKWebView
    private let caCert: SecCertificate?
    private let matchDomains: [String]
    private let logger: DebugLogger
    private let onClose: (PopupController) -> Void

    init(configuration: WKWebViewConfiguration, caCert: SecCertificate?, matchDomains: [String], logger: DebugLogger, onClose: @escaping (PopupController) -> Void) {
        self.caCert = caCert
        self.matchDomains = matchDomains
        self.logger = logger
        self.onClose = onClose
        let rect = NSRect(x: 0, y: 0, width: 520, height: 680)
        self.window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .resizable],
            backing: .buffered,
            defer: false
        )
        self.webView = WKWebView(frame: rect, configuration: configuration)
        super.init()
        window.isReleasedWhenClosed = false
        webView.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15"
        webView.navigationDelegate = self
        webView.uiDelegate = self
        window.title = "Sulaq"
        window.contentView = webView
        window.delegate = self
        window.center()
        window.makeKeyAndOrderFront(nil)
        logger.log("POPUP opened")
    }

    func windowWillClose(_ notification: Notification) {
        logger.log("POPUP closed")
        window.delegate = nil
        webView.navigationDelegate = nil
        webView.uiDelegate = nil
        DispatchQueue.main.async { [self] in
            onClose(self)
        }
    }

    func webViewDidClose(_ webView: WKWebView) {
        window.close()
    }

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let credential = trustSulaqCa(challenge: challenge, caCert: caCert, matchDomains: matchDomains, logger: logger) {
            completionHandler(.useCredential, credential)
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}

func hostMatches(_ host: String, domains: [String]) -> Bool {
    let lower = host.lowercased()
    return domains.contains { domain in
        let d = domain.lowercased()
        return lower == d || lower.hasSuffix(".\(d)")
    }
}

func trustSulaqCa(challenge: URLAuthenticationChallenge, caCert: SecCertificate?, matchDomains: [String], logger: DebugLogger) -> URLCredential? {
    guard #available(macOS 12.0, *),
          challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
          let trust = challenge.protectionSpace.serverTrust,
          let caCert = caCert,
          hostMatches(challenge.protectionSpace.host, domains: matchDomains),
          let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
          !chain.isEmpty else {
        return nil
    }
    var checkTrust: SecTrust?
    let policy = SecPolicyCreateSSL(true, challenge.protectionSpace.host as CFString)
    guard SecTrustCreateWithCertificates(chain as CFArray, policy, &checkTrust) == errSecSuccess,
          let candidate = checkTrust else {
        return nil
    }
    SecTrustSetAnchorCertificates(candidate, [caCert] as CFArray)
    SecTrustSetAnchorCertificatesOnly(candidate, true)
    var err: CFError?
    if SecTrustEvaluateWithError(candidate, &err) {
        logger.log("TLS_TRUSTED_CA host=\(challenge.protectionSpace.host)")
        return URLCredential(trust: candidate)
    }
    logger.log("TLS_CA_REJECT host=\(challenge.protectionSpace.host) err=\(String(describing: err))")
    return nil
}

final class SessionTab {
    let slot: Int
    var label: String
    let webView: WKWebView
    let controller: WKUserContentController
    let navHandler: NavHandler
    var detached: DetachedWindowController?

    init(slot: Int, webView: WKWebView, controller: WKUserContentController, navHandler: NavHandler) {
        self.slot = slot
        self.label = "Session \(slot)"
        self.webView = webView
        self.controller = controller
        self.navHandler = navHandler
    }
}

func syncHotelPopUp(_ picker: NSPopUpButton, for url: URL?) {
    guard let host = url?.host?.lowercased() else {
        picker.selectItem(at: 0)
        return
    }
    if let index = hotels.firstIndex(where: { $0.host == host || $0.label == host }) {
        picker.selectItem(at: index + 1)
    } else if let index = hotels.firstIndex(where: { host.hasSuffix(".\($0.label)") }) {
        picker.selectItem(at: index + 1)
    } else {
        picker.selectItem(at: 0)
    }
}

final class DetachedWindowController: NSObject, NSWindowDelegate {
    let tab: SessionTab
    let window: NSWindow
    private let rootView: NSView
    private let barView: NSView
    private let webContainer: NSView
    private let hotelPicker: NSPopUpButton
    private let onDock: (Int) -> Void
    private let onUserClose: (Int) -> Void
    private let onPickHotel: (SessionTab, Int) -> Void
    private let onReload: (SessionTab) -> Void
    private var isDocking = false
    private var isProgrammatic = false

    init(
        tab: SessionTab,
        originFrame: NSRect,
        onDock: @escaping (Int) -> Void,
        onUserClose: @escaping (Int) -> Void,
        onPickHotel: @escaping (SessionTab, Int) -> Void,
        onReload: @escaping (SessionTab) -> Void
    ) {
        self.tab = tab
        self.onDock = onDock
        self.onUserClose = onUserClose
        self.onPickHotel = onPickHotel
        self.onReload = onReload

        let frame = NSRect(
            x: originFrame.origin.x + 36,
            y: max(40, originFrame.origin.y - 36),
            width: max(960, min(originFrame.width, 1280)),
            height: max(640, min(originFrame.height, 820))
        )
        self.window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        self.rootView = NSView(frame: NSRect(origin: .zero, size: frame.size))
        let barHeight: CGFloat = 40
        self.barView = NSView(frame: NSRect(x: 0, y: frame.height - barHeight, width: frame.width, height: barHeight))
        self.webContainer = NSView(frame: NSRect(x: 0, y: 0, width: frame.width, height: frame.height - barHeight))
        self.hotelPicker = NSPopUpButton(frame: NSRect(x: 44, y: 7, width: 164, height: 26), pullsDown: false)
        super.init()

        window.title = "Sulaq — \(tab.label)"
        window.isReleasedWhenClosed = false
        window.collectionBehavior = [.fullScreenPrimary]
        window.minSize = NSSize(width: 720, height: 500)
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = NSColor(calibratedWhite: 0.08, alpha: 1.0)
        window.delegate = self

        rootView.autoresizingMask = [.width, .height]

        barView.autoresizingMask = [.width, .minYMargin]
        barView.wantsLayer = true
        barView.layer?.backgroundColor = NSColor(calibratedWhite: 0.11, alpha: 1.0).cgColor

        let reloadButton = NSButton(title: "↻", target: self, action: #selector(reloadPage))
        reloadButton.frame = NSRect(x: 8, y: 7, width: 28, height: 26)
        reloadButton.bezelStyle = .texturedRounded

        hotelPicker.addItem(withTitle: "Select hotel …")
        for hotel in hotels {
            hotelPicker.addItem(withTitle: hotel.label)
        }
        hotelPicker.target = self
        hotelPicker.action = #selector(hotelPicked)

        let dockButton = NSButton(title: "↙ Dock", target: self, action: #selector(dockClicked))
        dockButton.frame = NSRect(x: frame.width - 80, y: 7, width: 72, height: 26)
        dockButton.autoresizingMask = [.minXMargin]
        dockButton.bezelStyle = .texturedRounded
        dockButton.toolTip = "Dock back into main window"

        barView.addSubview(reloadButton)
        barView.addSubview(hotelPicker)
        barView.addSubview(dockButton)

        webContainer.autoresizingMask = [.width, .height]
        webContainer.wantsLayer = true
        webContainer.layer?.backgroundColor = NSColor(calibratedWhite: 0.08, alpha: 1.0).cgColor

        tab.webView.removeFromSuperview()
        tab.webView.frame = webContainer.bounds
        tab.webView.autoresizingMask = [.width, .height]
        webContainer.addSubview(tab.webView)

        rootView.addSubview(barView)
        rootView.addSubview(webContainer)
        window.contentView = rootView
        syncNav()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func syncNav() {
        window.title = "Sulaq — \(tab.label)"
        if let current = tab.webView.url, current.absoluteString != "about:blank" {
            syncHotelPopUp(hotelPicker, for: current)
        } else {
            hotelPicker.selectItem(at: 0)
        }
    }

    func forceClose() {
        isProgrammatic = true
        window.delegate = nil
        window.close()
    }

    func windowDidResize(_ notification: Notification) {
        let bounds = rootView.bounds
        let barHeight: CGFloat = 40
        barView.frame = NSRect(x: 0, y: bounds.height - barHeight, width: bounds.width, height: barHeight)
        webContainer.frame = NSRect(x: 0, y: 0, width: bounds.width, height: max(100, bounds.height - barHeight))
        tab.webView.frame = webContainer.bounds
    }

    func windowWillClose(_ notification: Notification) {
        window.delegate = nil
        if isDocking || isProgrammatic {
            return
        }
        let slot = tab.slot
        DispatchQueue.main.async { [self] in
            onUserClose(slot)
        }
    }

    @objc private func dockClicked() {
        isDocking = true
        window.delegate = nil
        let slot = tab.slot
        onDock(slot)
        window.close()
    }

    @objc private func reloadPage() {
        onReload(tab)
    }

    @objc private func hotelPicked() {
        onPickHotel(tab, hotelPicker.indexOfSelectedItem)
    }
}

func hotelKey(forSlot slot: Int) -> String {
    slot <= 1 ? lastHotelKey : "\(lastHotelKey).\(slot)"
}

func dataStore(forSlot slot: Int, proxyHost: String, proxyPort: UInt16, matchDomains: [String], logger: DebugLogger) -> WKWebsiteDataStore {
    let store: WKWebsiteDataStore
    if slot <= 1 {
        store = WKWebsiteDataStore.default()
    } else if #available(macOS 14.0, *),
              let uuid = UUID(uuidString: String(format: "53554C41-5100-4000-8000-%012X", slot)) {
        store = WKWebsiteDataStore(forIdentifier: uuid)
    } else {
        store = WKWebsiteDataStore.nonPersistent()
    }
    if #available(macOS 14.0, *) {
        if let port = NWEndpoint.Port(rawValue: proxyPort) {
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(proxyHost), port: port)
            var proxy = ProxyConfiguration(httpCONNECTProxy: endpoint)
            if !matchDomains.isEmpty {
                proxy.matchDomains = matchDomains
            }
            store.proxyConfigurations = [proxy]
            logger.log("WK_PROXY slot=\(slot) matchDomains=\(matchDomains.count)")
        }
    } else {
        logger.log("WK_PROXY unavailable (macOS < 14)")
    }
    return store
}

final class BrowserAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate {
    private let config: LaunchConfig
    private let caCert: SecCertificate?
    private let logger = DebugLogger()
    private let forwarder: KeyForwarder
    private let logHandler: LogHandler
    private var window: NSWindow!
    private var rootView: NSView!
    private var barView: NSView!
    private var webContainer: NSView!
    #if SULAQ_DEBUG_BROWSER
    private var logPanel: NSView!
    private var logTextView: NSTextView!
    private var logButton: NSButton!
    private var logOpen = false
    #endif
    private var hotelPicker: NSPopUpButton!
    private var sessionPicker: NSPopUpButton!
    private var detachButton: NSButton!
    private var closeSessionButton: NSButton!
    private var tabs: [SessionTab] = []
    private var activeSlot: Int = 1
    private var popups: [PopupController] = []

    init(config: LaunchConfig) {
        self.config = config
        self.caCert = loadCaCertificate(path: config.caPath)
        self.forwarder = KeyForwarder(proxyHost: config.proxyHost, proxyPort: config.proxyPort, keyToken: config.keyToken, logger: logger)
        self.logHandler = LogHandler(logger: logger)
        super.init()
    }

    private var dockedTabs: [SessionTab] {
        tabs.filter { $0.detached == nil }
    }

    private var activeTab: SessionTab? {
        dockedTabs.first(where: { $0.slot == activeSlot }) ?? dockedTabs.first
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMenus()

        logger.log("START sulaq-browser slot=\(config.initialSlot) macOS=\(ProcessInfo.processInfo.operatingSystemVersionString)")
        logger.log("PROXY \(config.proxyHost):\(config.proxyPort) domains=\(config.matchDomains.joined(separator: ",")) ca=\(caCert != nil) tokenLen=\(config.keyToken.count)")

        let frame = NSRect(x: 0, y: 0, width: 1280, height: 820)
        window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        #if SULAQ_DEBUG_BROWSER
        window.title = "Sulaq — Habbo (debug)"
        #else
        window.title = "Sulaq — Habbo"
        #endif
        window.isReleasedWhenClosed = false
        window.collectionBehavior = [.fullScreenPrimary]
        window.minSize = NSSize(width: 720, height: 500)
        window.appearance = NSAppearance(named: .darkAqua)
        window.backgroundColor = NSColor(calibratedWhite: 0.08, alpha: 1.0)
        window.delegate = self

        rootView = NSView(frame: frame)
        rootView.autoresizingMask = [.width, .height]

        let barHeight: CGFloat = 40
        barView = NSView(frame: NSRect(x: 0, y: frame.height - barHeight, width: frame.width, height: barHeight))
        barView.autoresizingMask = [.width, .minYMargin]
        barView.wantsLayer = true
        barView.layer?.backgroundColor = NSColor(calibratedWhite: 0.11, alpha: 1.0).cgColor

        let reloadButton = NSButton(title: "↻", target: self, action: #selector(reloadPage))
        reloadButton.frame = NSRect(x: 8, y: 7, width: 28, height: 26)
        reloadButton.bezelStyle = .texturedRounded

        hotelPicker = NSPopUpButton(frame: NSRect(x: 44, y: 7, width: 164, height: 26), pullsDown: false)
        hotelPicker.addItem(withTitle: "Select hotel …")
        for hotel in hotels {
            hotelPicker.addItem(withTitle: hotel.label)
        }
        hotelPicker.target = self
        hotelPicker.action = #selector(hotelPicked)

        sessionPicker = NSPopUpButton(frame: NSRect(x: 216, y: 7, width: 176, height: 26), pullsDown: false)
        sessionPicker.target = self
        sessionPicker.action = #selector(sessionPicked)
        sessionPicker.isHidden = true

        detachButton = NSButton(title: "↗", target: self, action: #selector(detachCurrent))
        detachButton.frame = NSRect(x: 398, y: 7, width: 30, height: 26)
        detachButton.bezelStyle = .texturedRounded
        detachButton.toolTip = "Detach into separate window"
        detachButton.isHidden = true

        closeSessionButton = NSButton(title: "×", target: self, action: #selector(closeCurrentSession))
        closeSessionButton.frame = NSRect(x: 432, y: 7, width: 28, height: 26)
        closeSessionButton.bezelStyle = .texturedRounded
        closeSessionButton.toolTip = "Close session"
        closeSessionButton.isHidden = true

        barView.addSubview(reloadButton)
        barView.addSubview(hotelPicker)
        barView.addSubview(sessionPicker)
        barView.addSubview(detachButton)
        barView.addSubview(closeSessionButton)

        #if SULAQ_DEBUG_BROWSER
        logButton = NSButton(title: "Debug", target: self, action: #selector(toggleLog))
        logButton.frame = NSRect(x: frame.width - 146, y: 7, width: 64, height: 26)
        logButton.autoresizingMask = [.minXMargin]
        logButton.bezelStyle = .texturedRounded

        let copyLogButton = NSButton(title: "Copy log", target: self, action: #selector(copyLog))
        copyLogButton.frame = NSRect(x: frame.width - 78, y: 7, width: 70, height: 26)
        copyLogButton.autoresizingMask = [.minXMargin]
        copyLogButton.bezelStyle = .texturedRounded

        barView.addSubview(logButton)
        barView.addSubview(copyLogButton)
        #endif

        webContainer = NSView(frame: NSRect(x: 0, y: 0, width: frame.width, height: frame.height - barHeight))
        webContainer.autoresizingMask = [.width, .height]
        webContainer.wantsLayer = true
        webContainer.layer?.backgroundColor = NSColor(calibratedWhite: 0.08, alpha: 1.0).cgColor

        rootView.addSubview(barView)
        rootView.addSubview(webContainer)

        #if SULAQ_DEBUG_BROWSER
        logPanel = NSView(frame: NSRect(x: 0, y: 0, width: frame.width, height: 220))
        logPanel.autoresizingMask = [.width, .maxYMargin]
        logPanel.wantsLayer = true
        logPanel.layer?.backgroundColor = NSColor(calibratedWhite: 0.06, alpha: 1.0).cgColor
        logPanel.isHidden = true

        let scroll = NSScrollView(frame: logPanel.bounds)
        scroll.autoresizingMask = [.width, .height]
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false

        logTextView = NSTextView(frame: scroll.bounds)
        logTextView.autoresizingMask = [.width]
        logTextView.isEditable = false
        logTextView.isSelectable = true
        logTextView.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        logTextView.textColor = NSColor(calibratedWhite: 0.88, alpha: 1.0)
        logTextView.backgroundColor = NSColor(calibratedWhite: 0.06, alpha: 1.0)
        scroll.documentView = logTextView
        logPanel.addSubview(scroll)

        logger.onUpdate = { [weak self] text in
            guard let self = self else { return }
            self.logTextView.string = text
            self.logTextView.scrollToEndOfDocument(nil)
        }
        rootView.addSubview(logPanel)
        #endif

        window.contentView = rootView
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        openOrFocusTab(slot: config.initialSlot, explicitUrl: config.startUrl)
        startCommandLoop()
    }

    private func startCommandLoop() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            while let raw = readLine() {
                let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if line.isEmpty { continue }
                let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
                guard parts.count >= 2, let slot = Int(parts[1]), slot >= 1 else { continue }
                let cmd = String(parts[0])
                let arg = parts.count >= 3 ? String(parts[2]) : nil
                DispatchQueue.main.async { [weak self] in
                    guard let self = self else { return }
                    if cmd == "OPEN" {
                        let url = arg.flatMap { URL(string: $0) }
                        self.openOrFocusTab(slot: slot, explicitUrl: url)
                    } else if cmd == "CLOSE" {
                        self.closeTab(slot: slot, notify: false)
                    } else if cmd == "LABEL", let text = arg, !text.isEmpty {
                        self.renameTab(slot: slot, account: text)
                    }
                }
            }
            DispatchQueue.main.async {
                NSApp.terminate(nil)
            }
        }
    }

    private func openOrFocusTab(slot: Int, explicitUrl: URL?) {
        if let existing = tabs.first(where: { $0.slot == slot }) {
            if let detached = existing.detached {
                if let url = explicitUrl {
                    openHotelUrl(url.absoluteString, in: existing)
                }
                detached.window.makeKeyAndOrderFront(nil)
                NSApp.activate(ignoringOtherApps: true)
                return
            }
            selectTab(slot: existing.slot)
            if let url = explicitUrl {
                openHotelUrl(url.absoluteString, in: existing)
            }
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }

        let webConfig = WKWebViewConfiguration()
        webConfig.websiteDataStore = dataStore(
            forSlot: slot,
            proxyHost: config.proxyHost,
            proxyPort: config.proxyPort,
            matchDomains: config.matchDomains,
            logger: logger
        )
        webConfig.preferences.javaScriptCanOpenWindowsAutomatically = true
        if #available(macOS 12.3, *) {
            webConfig.preferences.isElementFullscreenEnabled = true
        }

        let navHandler = NavHandler { [weak self] url in
            guard let self = self, let tab = self.tabs.first(where: { $0.slot == slot }) else { return }
            self.openHotelUrl(url, in: tab)
        }
        let controller = WKUserContentController()
        controller.add(forwarder, name: "sulaq")
        controller.add(logHandler, name: "sulaqLog")
        controller.add(navHandler, name: "sulaqNav")
        let script = WKUserScript(source: hookSource, injectionTime: .atDocumentStart, forMainFrameOnly: false)
        controller.addUserScript(script)
        webConfig.userContentController = controller

        let wv = WKWebView(frame: webContainer.bounds, configuration: webConfig)
        wv.autoresizingMask = [.width, .height]
        wv.wantsLayer = true
        wv.layer?.backgroundColor = NSColor(calibratedWhite: 0.08, alpha: 1.0).cgColor
        wv.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15"
        #if SULAQ_DEBUG_BROWSER
        if #available(macOS 13.3, *) {
            wv.isInspectable = true
        }
        #endif
        wv.navigationDelegate = self
        wv.uiDelegate = self
        wv.allowsBackForwardNavigationGestures = true

        let tab = SessionTab(slot: slot, webView: wv, controller: controller, navHandler: navHandler)
        tabs.append(tab)
        tabs.sort { $0.slot < $1.slot }
        webContainer.addSubview(wv)
        activeSlot = slot
        layoutContent()

        if let explicit = explicitUrl {
            syncHotelPopUp(hotelPicker, for: explicit)
            wv.load(URLRequest(url: explicit))
        } else if let saved = UserDefaults.standard.string(forKey: hotelKey(forSlot: slot)),
                  let savedUrl = URL(string: saved) {
            syncHotelPopUp(hotelPicker, for: savedUrl)
            wv.load(URLRequest(url: savedUrl))
        } else {
            showHotelPicker(in: tab)
        }
        selectTab(slot: slot)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func selectTab(slot: Int) {
        guard let target = dockedTabs.first(where: { $0.slot == slot }) else { return }
        activeSlot = slot
        target.webView.frame = webContainer.bounds
        webContainer.addSubview(target.webView, positioned: .above, relativeTo: nil)
        rebuildSessionSwitcher()
        updateNav()
    }

    private func renameTab(slot: Int, account: String) {
        guard let tab = tabs.first(where: { $0.slot == slot }) else { return }
        tab.label = "\(slot) · \(account)"
        tab.detached?.syncNav()
        rebuildSessionSwitcher()
        updateMainTitle()
    }

    private func updateMainTitle() {
        #if SULAQ_DEBUG_BROWSER
        let suffix = " (debug)"
        #else
        let suffix = ""
        #endif
        if tabs.count > 1, let active = activeTab {
            window.title = "Sulaq — \(active.label)\(suffix)"
        } else {
            window.title = "Sulaq — Habbo\(suffix)"
        }
    }

    private func emitClosed(slot: Int) {
        let msg = "CLOSED \(slot)\n"
        msg.withCString { ptr in
            _ = Darwin.write(STDOUT_FILENO, ptr, strlen(ptr))
        }
    }

    private func closeTab(slot: Int, notify: Bool) {
        guard let idx = tabs.firstIndex(where: { $0.slot == slot }) else { return }
        let removed = tabs.remove(at: idx)
        if let detached = removed.detached {
            removed.detached = nil
            detached.forceClose()
        }
        if notify {
            emitClosed(slot: slot)
        }
        removed.controller.removeScriptMessageHandler(forName: "sulaq")
        removed.controller.removeScriptMessageHandler(forName: "sulaqLog")
        removed.controller.removeScriptMessageHandler(forName: "sulaqNav")
        removed.webView.stopLoading()
        removed.webView.loadHTMLString("", baseURL: nil)
        removed.webView.navigationDelegate = nil
        removed.webView.uiDelegate = nil
        removed.webView.removeFromSuperview()
        if tabs.isEmpty {
            NSApp.terminate(nil)
            return
        }
        if dockedTabs.isEmpty {
            window.orderOut(nil)
            return
        }
        if activeSlot == slot || !dockedTabs.contains(where: { $0.slot == activeSlot }) {
            activeSlot = dockedTabs[0].slot
        }
        rebuildSessionSwitcher()
        layoutContent()
        selectTab(slot: activeSlot)
    }

    private func rebuildSessionSwitcher() {
        let multi = tabs.count > 1
        sessionPicker.isHidden = !multi
        detachButton.isHidden = !multi || activeTab == nil
        closeSessionButton.isHidden = !multi || activeTab == nil
        sessionPicker.removeAllItems()
        var selectedIdx = 0
        for (idx, tab) in tabs.enumerated() {
            let title = tab.detached != nil ? "↗ \(tab.label)" : tab.label
            sessionPicker.addItem(withTitle: title)
            sessionPicker.lastItem?.tag = tab.slot
            if tab.detached == nil && tab.slot == activeSlot {
                selectedIdx = idx
            }
        }
        if sessionPicker.numberOfItems > 0 {
            sessionPicker.selectItem(at: selectedIdx)
        }
        updateMainTitle()
    }

    @objc private func sessionPicked() {
        guard let item = sessionPicker.selectedItem else { return }
        let slot = item.tag
        guard let target = tabs.first(where: { $0.slot == slot }) else { return }
        if let detached = target.detached {
            detached.window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            rebuildSessionSwitcher()
            return
        }
        selectTab(slot: slot)
    }

    @objc private func detachCurrent() {
        guard let tab = activeTab else { return }
        let ctrl = DetachedWindowController(
            tab: tab,
            originFrame: window.frame,
            onDock: { [weak self] dockSlot in
                self?.dockBack(slot: dockSlot)
            },
            onUserClose: { [weak self] closedSlot in
                self?.closeTab(slot: closedSlot, notify: true)
            },
            onPickHotel: { [weak self] targetTab, idx in
                self?.pickHotel(in: targetTab, index: idx)
            },
            onReload: { [weak self] targetTab in
                self?.reloadTab(targetTab)
            }
        )
        tab.detached = ctrl
        if let next = dockedTabs.first {
            activeSlot = next.slot
            selectTab(slot: next.slot)
        } else {
            rebuildSessionSwitcher()
            window.orderOut(nil)
        }
    }

    private func dockBack(slot: Int) {
        guard let tab = tabs.first(where: { $0.slot == slot }) else { return }
        tab.detached = nil
        tab.webView.removeFromSuperview()
        tab.webView.frame = webContainer.bounds
        tab.webView.autoresizingMask = [.width, .height]
        webContainer.addSubview(tab.webView)
        activeSlot = slot
        layoutContent()
        selectTab(slot: slot)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func closeCurrentSession() {
        guard let tab = activeTab else { return }
        closeTab(slot: tab.slot, notify: true)
    }

    private func layoutContent() {
        let bounds = rootView.bounds
        let barHeight: CGFloat = 40
        barView.frame = NSRect(x: 0, y: bounds.height - barHeight, width: bounds.width, height: barHeight)
        #if SULAQ_DEBUG_BROWSER
        let drawerHeight: CGFloat = logOpen ? 220 : 0
        logPanel.isHidden = !logOpen
        logPanel.frame = NSRect(x: 0, y: 0, width: bounds.width, height: drawerHeight)
        webContainer.frame = NSRect(x: 0, y: drawerHeight, width: bounds.width, height: max(100, bounds.height - barHeight - drawerHeight))
        #else
        webContainer.frame = NSRect(x: 0, y: 0, width: bounds.width, height: max(100, bounds.height - barHeight))
        #endif
        for tab in dockedTabs {
            tab.webView.frame = webContainer.bounds
        }
    }

    func windowDidResize(_ notification: Notification) {
        layoutContent()
    }

    #if SULAQ_DEBUG_BROWSER
    @objc private func toggleLog() {
        logOpen.toggle()
        layoutContent()
        if logOpen {
            logTextView.string = logger.fullText()
            logTextView.scrollToEndOfDocument(nil)
        }
    }

    @objc private func copyLog() {
        let text = logger.fullText()
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        logger.log("COPIED log to clipboard (\(text.count) chars)")
    }
    #endif

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func windowWillClose(_ notification: Notification) {
        let closing = dockedTabs.map { $0.slot }
        for slot in closing {
            closeTab(slot: slot, notify: true)
        }
        if tabs.isEmpty {
            NSApp.terminate(nil)
        }
    }

    private func showHotelPicker(in tab: SessionTab) {
        if let detached = tab.detached {
            detached.syncNav()
        } else if tab.slot == activeSlot {
            hotelPicker.selectItem(at: 0)
        }
        tab.webView.loadHTMLString(buildPickerHtml(), baseURL: nil)
    }

    private func openHotelUrl(_ urlString: String, in tab: SessionTab) {
        guard let target = URL(string: urlString) else { return }
        logger.log("PICK slot=\(tab.slot) \(urlString)")
        UserDefaults.standard.set(urlString, forKey: hotelKey(forSlot: tab.slot))
        if let detached = tab.detached {
            detached.syncNav()
        } else if tab.slot == activeSlot {
            syncHotelPopUp(hotelPicker, for: target)
        }
        tab.webView.load(URLRequest(url: target))
    }

    private func pickHotel(in tab: SessionTab, index: Int) {
        if index == 0 {
            showHotelPicker(in: tab)
            return
        }
        let hotel = hotels[index - 1]
        openHotelUrl(hotel.url, in: tab)
    }

    @objc private func hotelPicked() {
        guard let tab = activeTab else { return }
        pickHotel(in: tab, index: hotelPicker.indexOfSelectedItem)
    }

    private func reloadTab(_ tab: SessionTab) {
        if tab.webView.url == nil || tab.webView.url?.absoluteString == "about:blank" {
            showHotelPicker(in: tab)
        } else {
            tab.webView.reload()
        }
    }

    @objc private func reloadPage() {
        guard let tab = activeTab else { return }
        reloadTab(tab)
    }

    private func updateNav() {
        guard let tab = activeTab else {
            hotelPicker.selectItem(at: 0)
            return
        }
        if let current = tab.webView.url, current.absoluteString != "about:blank" {
            syncHotelPopUp(hotelPicker, for: current)
        } else {
            hotelPicker.selectItem(at: 0)
        }
        updateMainTitle()
    }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        logger.log("NAV_COMMIT \(webView.url?.absoluteString ?? "nil")")
        if let detached = tabs.first(where: { $0.webView === webView })?.detached {
            detached.syncNav()
        } else if webView === activeTab?.webView {
            updateNav()
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        logger.log("NAV_FINISH \(webView.url?.absoluteString ?? "nil")")
        if let detached = tabs.first(where: { $0.webView === webView })?.detached {
            detached.syncNav()
        } else if webView === activeTab?.webView {
            updateNav()
        }
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        logger.log("NAV_FAIL_PROV \(error.localizedDescription)")
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        logger.log("NAV_FAIL \(error.localizedDescription)")
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        logger.log("WEBCONTENT_TERMINATED")
        webView.reload()
    }

    func webView(_ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if let credential = trustSulaqCa(challenge: challenge, caCert: caCert, matchDomains: config.matchDomains, logger: logger) {
            completionHandler(.useCredential, credential)
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if navigationAction.targetFrame == nil {
            let popup = PopupController(configuration: configuration, caCert: caCert, matchDomains: config.matchDomains, logger: logger) { [weak self] closed in
                self?.popups.removeAll { $0 === closed }
            }
            popups.append(popup)
            return popup.webView
        }
        return nil
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle: "OK")
        alert.runModal()
        completionHandler()
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle: "OK")
        alert.addButton(withTitle: "Cancel")
        completionHandler(alert.runModal() == .alertFirstButtonReturn)
    }

    private func setupMenus() {
        let mainMenu = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Quit Sulaq Browser", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        mainMenu.addItem(appItem)

        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)

        let viewItem = NSMenuItem()
        let viewMenu = NSMenu(title: "View")
        viewMenu.addItem(withTitle: "Reload", action: #selector(reloadPage), keyEquivalent: "r")
        let fullScreenItem = NSMenuItem(title: "Toggle Full Screen", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
        fullScreenItem.keyEquivalentModifierMask = [.control, .command]
        viewMenu.addItem(fullScreenItem)
        #if SULAQ_DEBUG_BROWSER
        viewMenu.addItem(withTitle: "Toggle Debug Log", action: #selector(toggleLog), keyEquivalent: "d")
        #endif
        viewItem.submenu = viewMenu
        mainMenu.addItem(viewItem)

        NSApp.mainMenu = mainMenu
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = BrowserAppDelegate(config: parseArgs())
app.delegate = delegate
app.run()
