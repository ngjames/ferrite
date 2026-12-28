// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// Copyright (c) 2026 James Ng

package io.ngjames.ferrite

import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.URLDecoder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Zero-dependency embedded LAN HTTP portal (`http://<tv-ip>:8765`) for Android TV / Google TV,
 * allowing users to push M3U URLs, raw M3U playlists, or Xtream Codes credentials from a phone
 * or laptop browser on the same Wi-Fi without typing URLs via a TV D-pad remote.
 *
 * The portal is gated behind a random six-digit pairing code shown on the TV: a browser must
 * POST it to `/pair` before it receives an HttpOnly session cookie, and every state-changing
 * request must carry that cookie plus a matching `csrf` form token. Host headers must be an
 * IP literal or `localhost` to block DNS rebinding.
 */
class LanDropServer(
    private val port: Int = 8765,
    private val onSubmission: (Map<String, String>) -> Unit
) {
    private val active = AtomicBoolean(false)
    @Volatile
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var acceptThread: Thread? = null
    private val clientPool = java.util.concurrent.Executors.newFixedThreadPool(4)
    private val sessionCookieName = "ferrite_session"
    private val sessions = ConcurrentHashMap.newKeySet<String>()
    private val failureLock = Any()
    private val failures = HashMap<String, Pair<Int, Long>>()

    /** Six-digit code shown on the TV that a browser must enter to pair. */
    val pairingCode: String = (100000 + SecureRandom().nextInt(900000)).toString()

    val listeningUrl: String
        get() = "http://${resolveLanIpv4() ?: "android-tv.local"}:$port"

    fun start() {
        if (!active.compareAndSet(false, true)) return
        acceptThread = Thread({
            try {
                val srv = ServerSocket(port)
                serverSocket = srv
                while (active.get()) {
                    val sock = try {
                        srv.accept()
                    } catch (_: Throwable) {
                        if (!active.get()) break
                        continue
                    }
                    clientPool.execute {
                        try {
                            sock.soTimeout = 5_000
                            sock.use { client ->
                                handleClient(client)
                            }
                        } catch (_: Throwable) {
                            // Isolate per-client errors so a single malformed request cannot kill the server
                        }
                    }
                }
            } catch (_: Throwable) {
                active.set(false)
            }
        }, "ferrite-lan-drop").also { it.start() }
    }

    private fun handleClient(client: java.net.Socket) {
        val inp = client.getInputStream()
        val headerBuf = java.io.ByteArrayOutputStream()
        val tmp = ByteArray(4096)
        var headerEnd = -1
        var state = 0
        var scanned = 0
        while (headerBuf.size() < 32_768) {
            val n = inp.read(tmp)
            if (n <= 0) break
            headerBuf.write(tmp, 0, n)
            for (i in 0 until n) {
                val b = tmp[i]
                state = when {
                    state == 0 && b == 13.toByte() -> 1
                    state == 1 && b == 10.toByte() -> 2
                    state == 2 && b == 13.toByte() -> 3
                    state == 3 && b == 10.toByte() -> {
                        headerEnd = scanned + i - 3
                        4
                    }
                    b == 13.toByte() -> 1
                    else -> 0
                }
                if (headerEnd >= 0) break
            }
            scanned += n
            if (headerEnd >= 0) break
        }
        if (headerEnd < 0) return

        val allInitial = headerBuf.toByteArray()
        val hdrText = String(allInitial, 0, headerEnd, Charsets.UTF_8)
        val lines = hdrText.split("\r\n")
        val firstLine = lines.firstOrNull() ?: return
        val method = firstLine.substringBefore(' ').uppercase()
        val reqPath = firstLine.split(' ').getOrNull(1)?.substringBefore('?') ?: ""

        var contentLength = 0
        var hasContentLength = false
        var hostHdr: String? = null
        var originHdr: String? = null
        var cookieHdr: String? = null
        for (line in lines.drop(1)) {
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            val k = line.substring(0, idx).trim().lowercase()
            val v = line.substring(idx + 1).trim()
            when (k) {
                "content-length" -> {
                    hasContentLength = true
                    contentLength = v.toIntOrNull() ?: -1
                }
                "host" -> hostHdr = v
                "origin" -> originHdr = v
                "cookie" -> cookieHdr = v
            }
        }

        if (!isAllowedHostHeader(hostHdr)) {
            writeHttp(client, 400, "Bad Request", "application/json; charset=utf-8", "{\"error\":\"invalid_host\"}")
            return
        }

        val maxBodyBytes = 512 * 1024
        if (hasContentLength && contentLength < 0) {
            writeHttp(client, 400, "Bad Request", "text/plain; charset=utf-8", "Invalid Content-Length")
            return
        }
        if (contentLength > maxBodyBytes) {
            writeHttp(client, 413, "Payload Too Large", "text/plain; charset=utf-8", "Payload too large")
            return
        }

        if (method == "POST") {
            if (originHdr != null && !isSameOrigin(originHdr, hostHdr)) {
                writeHttp(client, 403, "Forbidden", "text/plain; charset=utf-8", "Cross-origin POST rejected")
                return
            }
        }

        val bodyOut = java.io.ByteArrayOutputStream()
        val bodyStart = headerEnd + 4
        if (bodyStart < allInitial.size && contentLength > 0) {
            bodyOut.write(allInitial, bodyStart, (allInitial.size - bodyStart).coerceAtMost(contentLength))
        }
        while (bodyOut.size() < contentLength) {
            val rem = contentLength - bodyOut.size()
            val n = inp.read(tmp, 0, rem.coerceAtMost(tmp.size))
            if (n <= 0) break
            bodyOut.write(tmp, 0, n)
        }

        val peerIp = client.inetAddress?.hostAddress ?: "unknown"
        val sessionToken = extractCookieValue(cookieHdr, sessionCookieName)
        val hasValidSession = sessionToken != null && sessions.contains(sessionToken)

        if (method == "GET" || method == "HEAD") {
            if (reqPath == "/") {
                val csrf = if (hasValidSession) sessionToken else null
                writeHttp(client, 200, "OK", "text/html; charset=utf-8", buildPortalHtml(null, csrf))
                return
            }
            writeHttp(client, 404, "Not Found", "text/plain; charset=utf-8", "Not found")
            return
        }

        if (method != "POST") {
            writeHttp(client, 404, "Not Found", "text/plain; charset=utf-8", "Not found")
            return
        }

        val bodyStr = String(bodyOut.toByteArray(), Charsets.UTF_8)
        val form = parseForm(bodyStr)

        if (reqPath == "/pair") {
            if (isPairRateLimited(peerIp)) {
                writeHttp(client, 429, "Too Many Requests", "text/html; charset=utf-8", buildPortalHtml("Too many pairing attempts — try again later.", null))
                return
            }
            val provided = form["code"]?.trim() ?: ""
            if (!constantTimeEquals(provided, pairingCode)) {
                recordPairFailure(peerIp)
                writeHttp(client, 403, "Forbidden", "text/html; charset=utf-8", buildPortalHtml("Invalid pairing code — check the code shown on your TV.", null))
                return
            }
            clearPairFailures(peerIp)
            val token = java.util.UUID.randomUUID().toString().replace("-", "")
            if (sessions.size >= MAX_PAIRED_SESSIONS) {
                val stale = sessions.iterator()
                if (stale.hasNext()) {
                    sessions.remove(stale.next())
                }
            }
            sessions.add(token)
            val cookie = "$sessionCookieName=$token; HttpOnly; SameSite=Strict; Path=/"
            writeHttp(
                client,
                200,
                "OK",
                "text/html; charset=utf-8",
                buildPortalHtml("Paired! Send a playlist or Xtream account below.", token),
                listOf("Set-Cookie" to cookie)
            )
            return
        }

        if (reqPath != "/" && reqPath != "/import") {
            writeHttp(client, 404, "Not Found", "text/plain; charset=utf-8", "Not found")
            return
        }

        if (!hasValidSession) {
            writeHttp(client, 403, "Forbidden", "text/html; charset=utf-8", buildPortalHtml("Pair this browser first using the 6-digit code shown on your TV.", null))
            return
        }
        val providedCsrf = form["csrf"] ?: ""
        if (!constantTimeEquals(providedCsrf, sessionToken ?: "")) {
            writeHttp(client, 403, "Forbidden", "text/html; charset=utf-8", buildPortalHtml("Session expired — reload page and retry.", sessionToken))
            return
        }

        val candidateUrls = listOfNotNull(form["url"], form["epg"], form["server"]).filter { it.isNotBlank() }
        if (candidateUrls.any { !isSafeRemoteHttpUrl(it) }) {
            writeHttp(client, 400, "Bad Request", "text/html; charset=utf-8", buildPortalHtml("Blocked unsupported or local/loopback URL.", sessionToken))
            return
        }
        onSubmission(form)
        writeHttp(client, 200, "OK", "text/html; charset=utf-8", buildPortalHtml("Sent to Ferrite TV!", sessionToken))
    }

    private fun extractCookieValue(cookieHeader: String?, name: String): String? {
        if (cookieHeader == null) return null
        for (part in cookieHeader.split(';')) {
            val trimmed = part.trim()
            val eq = trimmed.indexOf('=')
            if (eq <= 0) continue
            if (trimmed.substring(0, eq).trim() == name) {
                val value = trimmed.substring(eq + 1).trim()
                if (value.isNotEmpty() && !value.contains('\r') && !value.contains('\n')) {
                    return value
                }
            }
        }
        return null
    }

    private fun isPairRateLimited(peerIp: String): Boolean {
        synchronized(failureLock) {
            val entry = failures[peerIp] ?: return false
            if (System.currentTimeMillis() - entry.second > 300_000L) {
                failures.remove(peerIp)
                return false
            }
            return entry.first >= 5
        }
    }

    private fun recordPairFailure(peerIp: String) {
        synchronized(failureLock) {
            val now = System.currentTimeMillis()
            val entry = failures[peerIp]
            failures[peerIp] = if (entry == null || now - entry.second > 300_000L) {
                1 to now
            } else {
                (entry.first + 1) to entry.second
            }
        }
    }

    private fun clearPairFailures(peerIp: String) {
        synchronized(failureLock) {
            failures.remove(peerIp)
        }
    }

    private fun isSameOrigin(origin: String, host: String?): Boolean {
        val h = host?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val stripped = origin.trim()
            .removePrefix("http://")
            .removePrefix("https://")
            .substringBefore('/')
        return stripped.isNotEmpty() && stripped.equals(h, ignoreCase = true)
    }

    private fun writeHttp(
        client: java.net.Socket,
        status: Int,
        reason: String,
        contentType: String,
        body: String,
        extraHeaders: List<Pair<String, String>> = emptyList()
    ) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        val sb = StringBuilder()
        sb.append("HTTP/1.1 $status $reason\r\n")
        sb.append("Content-Type: $contentType\r\n")
        sb.append("Content-Length: ${bytes.size}\r\n")
        sb.append("X-Content-Type-Options: nosniff\r\n")
        sb.append("Referrer-Policy: no-referrer\r\n")
        for ((k, v) in extraHeaders) {
            sb.append("$k: $v\r\n")
        }
        sb.append("Connection: close\r\n\r\n")
        val hdr = sb.toString().toByteArray(Charsets.UTF_8)
        val out = client.getOutputStream()
        out.write(hdr)
        out.write(bytes)
        out.flush()
    }

    fun stop() {
        active.set(false)
        try { serverSocket?.close() } catch (_: Throwable) {}
        serverSocket = null
        acceptThread?.interrupt()
        acceptThread = null
        try { clientPool.shutdownNow() } catch (_: Throwable) {}
    }

    private fun parseForm(body: String): Map<String, String> {
        val map = HashMap<String, String>()
        for (pair in body.split('&')) {
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            val k = runCatching { URLDecoder.decode(pair.substring(0, eq), "UTF-8") }.getOrNull() ?: continue
            val v = runCatching { URLDecoder.decode(pair.substring(eq + 1), "UTF-8") }.getOrNull() ?: continue
            map[k] = v
        }
        return map
    }

    private fun resolveLanIpv4(): String? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return null
            for (nif in ifaces) {
                if (!nif.isUp || nif.isLoopback) continue
                for (addr in nif.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        return addr.hostAddress
                    }
                }
            }
            null
        } catch (_: Throwable) {
            null
        }
    }

    private fun buildPortalHtml(banner: String?, csrf: String?): String {
        val b = if (banner != null) {
            "<div style='padding:12px;background:#14532d;border-radius:8px;margin-bottom:16px;'>${escapeHtml(banner)}</div>"
        } else ""
        val forms = if (csrf == null) {
            """
            <form class="card" method="POST" action="/pair">
              <h3>Pair this browser</h3>
              <p>Enter the 6-digit pairing code shown on your Ferrite TV.</p>
              <input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="6-digit pairing code" required>
              <button type="submit">Pair</button>
            </form>
            """.trimIndent()
        } else {
            """
            <form class="card" method="POST" action="/">
              <h3>M3U / M3U8 URL + Optional XMLTV EPG</h3>
              <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
              <input type="hidden" name="mode" value="url">
              <input name="name" placeholder="Source Name">
              <input name="url" placeholder="https://example.com/playlist.m3u8" required>
              <input name="epg" placeholder="Optional https://example.com/epg.xml.gz">
              <button type="submit">Send M3U to Android TV</button>
            </form>
            <form class="card" method="POST" action="/">
              <h3>Xtream Codes Account</h3>
              <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
              <input type="hidden" name="mode" value="xtream">
              <input name="name" placeholder="Source Name">
              <input name="server" placeholder="http://panel.example.com:8080" required>
              <input name="username" placeholder="Username" required>
              <input name="password" type="password" placeholder="Password" required>
              <button type="submit">Send Xtream to Android TV</button>
            </form>
            """.trimIndent()
        }
        return """
            <!doctype html><html><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <title>Ferrite Android TV Importer</title>
            <style>
            body{font-family:system-ui,sans-serif;background:#090a0f;color:#f3f4f6;max-width:520px;margin:24px auto;padding:0 16px;}
            .card{background:#141722;border:1px solid #262b3d;border-radius:12px;padding:16px;margin-bottom:16px;}
            input,textarea,button{width:100%;box-sizing:border-box;margin-top:8px;padding:10px;border-radius:8px;border:1px solid #32394f;background:#0d0f17;color:#fff;}
            button{background:#2563eb;border:none;font-weight:600;cursor:pointer;margin-top:12px;}
            </style></head><body>
            <h1>Ferrite · Android TV LAN Drop</h1>$b
            $forms
            </body></html>
        """.trimIndent()
    }

    companion object {
        private const val MAX_PAIRED_SESSIONS = 64

        fun escapeHtml(raw: String): String = buildString(raw.length + 16) {
            for (ch in raw) {
                when (ch) {
                    '&' -> append("&amp;")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '"' -> append("&quot;")
                    '\'' -> append("&#39;")
                    else -> append(ch)
                }
            }
        }

        fun constantTimeEquals(a: String, b: String): Boolean {
            return java.security.MessageDigest.isEqual(
                a.toByteArray(Charsets.UTF_8),
                b.toByteArray(Charsets.UTF_8)
            )
        }

        /** Returns true when the Host header is an IP literal (optionally with port) or localhost. */
        fun isAllowedHostHeader(host: String?): Boolean {
            val raw = host?.trim().orEmpty()
            if (raw.isEmpty()) return false
            if (raw.any { it.isWhitespace() || it.isISOControl() || it == '/' || it == '@' }) return false
            val hostPart: String
            val portPart: String?
            if (raw.startsWith("[")) {
                val close = raw.indexOf(']')
                if (close < 0) return false
                hostPart = raw.substring(1, close)
                val after = raw.substring(close + 1)
                portPart = when {
                    after.isEmpty() -> null
                    after.startsWith(":") -> after.substring(1)
                    else -> return false
                }
            } else if (raw.contains(':')) {
                val idx = raw.lastIndexOf(':')
                hostPart = raw.substring(0, idx)
                portPart = raw.substring(idx + 1)
                if (hostPart.contains(':')) return false
            } else {
                hostPart = raw
                portPart = null
            }
            if (portPart != null) {
                if (portPart.isEmpty() || !portPart.all { it.isDigit() }) return false
                val portNum = portPart.toIntOrNull() ?: return false
                if (portNum !in 1..65535) return false
            }
            if (hostPart.equals("localhost", ignoreCase = true)) return true
            val parts = hostPart.split('.')
            if (parts.size == 4 && parts.all { p ->
                    p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } &&
                        (p.toIntOrNull() ?: 256) in 0..255
                }
            ) {
                return true
            }
            val v6 = hostPart.substringBefore('%')
            return v6.count { it == ':' } >= 2 &&
                v6.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':' }
        }

        fun isSafeRemoteHttpUrl(raw: String): Boolean {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.contains('\r') || trimmed.contains('\n')) return false
            val uri = try { java.net.URI(trimmed) } catch (_: Throwable) { return false }
            val scheme = uri.scheme?.lowercase() ?: return false
            if (scheme != "http" && scheme != "https") return false
            val host = uri.host?.lowercase()?.trim('[', ']') ?: return false
            if (host == "localhost" || host.endsWith(".localhost") || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0") {
                return false
            }
            if (host.startsWith("169.254.") || host.startsWith("fe80:")) return false
            return true
        }
    }
}
