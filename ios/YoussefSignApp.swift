import SwiftUI
import WebKit

@_silgen_name("start_youssefsign")
func startYoussefSign()

@main
struct YoussefSignApp: App {
    init() {
        startYoussefSign()
    }

    var body: some Scene {
        WindowGroup {
            YoussefSignWebView()
                .ignoresSafeArea()
        }
    }
}

struct YoussefSignWebView: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.preferences.javaScriptEnabled = true
        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.scrollView.bounces = false
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        if let url = URL(string: "http://127.0.0.1:8080") {
            webView.load(URLRequest(url: url))
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}
