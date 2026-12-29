package org.chrysalis.selftest;

import android.app.Activity;
import android.content.res.AssetManager;
import android.net.Uri;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import org.chrysalis.assets.ChrysalisWebViewClient;

/** Check exact callback bytes, then have the platform WebView execute the offline page. */
final class WebAssetsProbe {
    private static final String START = ChrysalisWebViewClient.START_URL;

    private static WebResourceRequest request(String url, String method) {
        return new WebResourceRequest() {
            public Uri getUrl() { return Uri.parse(url); }
            public String getMethod() { return method; }
            public boolean isForMainFrame() { return url.equals(START); }
            public boolean isRedirect() { return false; }
            public boolean hasGesture() { return false; }
            public Map<String, String> getRequestHeaders() { return Collections.emptyMap(); }
        };
    }

    private static void check(ChrysalisWebViewClient client, String url, String method,
                              int status, String mime, String expected) throws IOException {
        WebResourceResponse result = client.shouldInterceptRequest(null, request(url, method));
        if (result == null || result.getStatusCode() != status || !mime.equals(result.getMimeType())
                || !"no-store".equals(result.getResponseHeaders().get("Cache-Control")))
            throw new AssertionError("Unexpected response for " + url);
        try (InputStream body = result.getData()) {
            if (!expected.equals(new String(body.readAllBytes(), StandardCharsets.UTF_8)))
                throw new AssertionError("Unexpected content for " + url);
        }
    }

    static WebView render(Activity activity, Runnable onSuccess) {
        WebView web = new WebView(activity);
        WebSettings settings = web.getSettings();
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        settings.setBlockNetworkLoads(true);
        settings.setJavaScriptEnabled(true);
        web.setWebViewClient(new ChrysalisWebViewClient(activity.getAssets()));
        web.setWebChromeClient(new WebChromeClient() {
            @Override public void onReceivedTitle(WebView view, String title) {
                // Only the separately encrypted app.js sets this title.
                if ("Chrysalis".equals(title) && START.equals(view.getUrl())) onSuccess.run();
            }
        });
        web.loadUrl(START);
        return web;
    }

    static void run(AssetManager assets) throws IOException {
        ChrysalisWebViewClient client = new ChrysalisWebViewClient(assets);
        check(client, START, "GET", 200, "text/html", "<!doctype html><script src=\"app.js\"></script>\n");
        check(client, START.replace("index.html", "app.js"), "GET", 200, "text/javascript",
                "document.title = 'Chrysalis';\n");
        for (String url : new String[]{
                START.replace("https:", "http:"), START.replace(".net/", ".net.example/"),
                START.replace(".net/", ".net@elsewhere.example/"), "file:///android_asset/web/index.html",
                START.replace("index", "../web/index"), START.replace("index", "%2e%2e/web/index"),
                START.replace("index", "missing"), START.replace("web/", "private/")}) {
            check(client, url, "GET", 404, "text/plain", "");
        }
        check(client, START, "POST", 404, "text/plain", "");
    }
}
