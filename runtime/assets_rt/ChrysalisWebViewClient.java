package org.chrysalis.assets;

import android.content.res.AssetManager;
import android.net.Uri;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;

/** Dedicated offline WebView, API 21+. Serve only encrypted files under assets/web/. */
public final class ChrysalisWebViewClient extends WebViewClient {
    public static final String START_URL = "https://appassets.androidplatform.net/web/index.html";
    private final AssetManager assets;

    public ChrysalisWebViewClient(AssetManager assets) {
        this.assets = assets;
    }

    private static boolean local(Uri url) {
        if (!"https".equals(url.getScheme())
                || !"appassets.androidplatform.net".equals(url.getEncodedAuthority())) return false;
        String path = url.getEncodedPath();
        return path != null && path.startsWith("/web/") && path.length() <= 1024
                && path.matches("/[A-Za-z0-9_./-]+") && !path.contains("//")
                && !path.contains("/./") && !path.contains("/../");
    }

    @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
        return !local(request.getUrl());
    }

    @SuppressWarnings("deprecation")
    @Override public boolean shouldOverrideUrlLoading(WebView view, String url) {
        return !local(Uri.parse(url));
    }

    @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
        Uri url = request.getUrl();
        if ("GET".equals(request.getMethod()) && local(url)) {
            String path = url.getEncodedPath().substring(1);
            String mime = path.endsWith(".html") ? "text/html"
                    : path.endsWith(".js") ? "text/javascript"
                    : path.endsWith(".css") ? "text/css" : null;
            if (mime != null) {
                try {
                    return response(mime, 200, "OK", ChrysalisAssets.open(assets::open, path));
                } catch (IOException | SecurityException | UnsatisfiedLinkError refused) {
                    // Never fall back to a network request or the encrypted file.
                }
            }
        }
        return response("text/plain", 404, "Not Found", new ByteArrayInputStream(new byte[0]));
    }

    private static WebResourceResponse response(String mime, int status, String reason, InputStream data) {
        Map<String, String> headers = new HashMap<>();
        headers.put("Cache-Control", "no-store");
        headers.put("X-Content-Type-Options", "nosniff");
        headers.put("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'");
        return new WebResourceResponse(mime, "UTF-8", status, reason, headers, data);
    }
}
