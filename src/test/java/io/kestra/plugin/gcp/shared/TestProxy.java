package io.kestra.plugin.gcp.shared;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * In-process proxy for tests. HTTP mode handles absolute-form requests and {@code CONNECT}: it answers
 * 407 unless the expected {@code Proxy-Authorization} is present, serves a canned token for
 * absolute-form requests and refuses every tunnel with 403. SOCKS mode (no authentication) records
 * the requested target and refuses the connection.
 */
final class TestProxy implements AutoCloseable {
    record Attempt(String request, String authorization, int status) {
    }

    record Received(String request, Map<String, String> headers, byte[] body) {
    }

    private final ServerSocket serverSocket;
    private final ExecutorService executor = Executors.newCachedThreadPool();
    private final List<Attempt> attempts = new CopyOnWriteArrayList<>();
    private final List<Received> received = new CopyOnWriteArrayList<>();
    private final List<String> socksTargets = new CopyOnWriteArrayList<>();
    private final String expectedAuthorization;
    private final String challenge;

    private TestProxy(String expectedAuthorization, String challenge, boolean socks) throws IOException {
        this.expectedAuthorization = expectedAuthorization;
        this.challenge = challenge;
        // A loopback proxy would hide the JVM-wide socksProxyHost, which the JDK never applies to loopback.
        this.serverSocket = new ServerSocket(0, 50, localAddress());
        executor.submit(() -> acceptLoop(socks));
    }

    static TestProxy http(String username, String password) throws IOException {
        var credentials = Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
        return new TestProxy("Basic " + credentials, "Basic realm=\"qa\"", false);
    }

    static TestProxy httpRequiringScheme(String challenge) throws IOException {
        return new TestProxy(null, challenge, false);
    }

    static TestProxy socks() throws IOException {
        return new TestProxy(null, null, true);
    }

    String host() {
        return serverSocket.getInetAddress().getHostAddress();
    }

    int port() {
        return serverSocket.getLocalPort();
    }

    List<Attempt> attempts() {
        return attempts;
    }

    List<Received> received() {
        return received;
    }

    List<String> socksTargets() {
        return socksTargets;
    }

    static String basic(String username, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
        executor.shutdownNow();
    }

    private static InetAddress localAddress() throws IOException {
        for (var networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!networkInterface.isUp() || networkInterface.isLoopback()) {
                continue;
            }
            for (var address : Collections.list(networkInterface.getInetAddresses())) {
                if (address.getAddress().length == 4 && !address.isLinkLocalAddress()) {
                    return address;
                }
            }
        }
        return InetAddress.getLoopbackAddress();
    }

    private void acceptLoop(boolean socks) {
        while (!serverSocket.isClosed()) {
            try {
                var socket = serverSocket.accept();
                executor.submit(() -> {
                    try (socket) {
                        if (socks) {
                            handleSocks(socket);
                        } else {
                            handleHttp(socket);
                        }
                    } catch (IOException ignored) {
                        // the client may hang up at any time
                    }
                });
            } catch (IOException e) {
                return;
            }
        }
    }

    private void handleHttp(Socket socket) throws IOException {
        var in = socket.getInputStream();
        var requestLine = readLine(in);
        if (requestLine == null || requestLine.isEmpty()) {
            return;
        }
        String authorization = null;
        var contentLength = 0;
        var chunked = false;
        var headers = new TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER);
        String line;
        while ((line = readLine(in)) != null && !line.isEmpty()) {
            var lower = line.toLowerCase();
            headers.put(line.substring(0, line.indexOf(':')), line.substring(line.indexOf(':') + 1).strip());
            if (lower.startsWith("transfer-encoding:") && lower.contains("chunked")) {
                chunked = true;
            }
            if (lower.startsWith("proxy-authorization:")) {
                authorization = line.substring(line.indexOf(':') + 1).strip();
            } else if (lower.startsWith("content-length:")) {
                contentLength = Integer.parseInt(line.substring(line.indexOf(':') + 1).strip());
            }
        }
        var requestBody = chunked ? readChunked(in) : in.readNBytes(contentLength);

        var authorized = expectedAuthorization != null && expectedAuthorization.equals(authorization);
        var connect = requestLine.startsWith("CONNECT ");
        String response;
        int status;
        if (!authorized) {
            status = 407;
            response = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: " + challenge + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        } else if (connect) {
            status = 403;
            var body = "{\"error\":\"tunnel_refused\"}";
            response = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: " + body.length() + "\r\nConnection: close\r\n\r\n" + body;
        } else {
            status = 200;
            var tokenBody = "{\"access_token\":\"test-token\",\"expires_in\":3600,\"token_type\":\"Bearer\"}";
            response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + tokenBody.length() + "\r\nConnection: close\r\n\r\n" + tokenBody;
        }
        attempts.add(new Attempt(requestLine, authorization, status));
        if (authorized && !connect) {
            received.add(new Received(requestLine, headers, requestBody));
        }
        socket.getOutputStream().write(response.getBytes(StandardCharsets.UTF_8));
        socket.getOutputStream().flush();
    }

    private void handleSocks(Socket socket) throws IOException {
        var in = socket.getInputStream();
        var out = socket.getOutputStream();
        in.read();
        in.readNBytes(in.read());
        out.write(new byte[]{5, 0});
        out.flush();

        in.readNBytes(3);
        var addressType = in.read();
        String target;
        if (addressType == 3) {
            target = new String(in.readNBytes(in.read()), StandardCharsets.US_ASCII);
        } else {
            target = InetAddress.getByAddress(in.readNBytes(addressType == 1 ? 4 : 16)).getHostAddress();
        }
        var port = (in.read() << 8) | in.read();
        socksTargets.add(target + ":" + port);
        out.write(new byte[]{5, 5, 0, 1, 0, 0, 0, 0, 0, 0});
        out.flush();
    }

    private static byte[] readChunked(InputStream in) throws IOException {
        var body = new ByteArrayOutputStream();
        while (true) {
            var size = Integer.parseInt(readLine(in).strip(), 16);
            if (size == 0) {
                while (!readLine(in).isEmpty()) {
                    // skip trailers
                }
                return body.toByteArray();
            }
            body.write(in.readNBytes(size));
            readLine(in);
        }
    }

    private static String readLine(InputStream in) throws IOException {
        var buffer = new ByteArrayOutputStream();
        int read;
        while ((read = in.read()) != -1) {
            if (read == '\n') {
                break;
            }
            if (read != '\r') {
                buffer.write(read);
            }
        }
        return read == -1 && buffer.size() == 0 ? null : buffer.toString(StandardCharsets.UTF_8);
    }
}
