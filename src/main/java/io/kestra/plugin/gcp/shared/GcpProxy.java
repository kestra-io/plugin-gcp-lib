package io.kestra.plugin.gcp.shared;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

import com.google.api.client.http.apache.v2.ApacheHttpTransport;
import com.google.api.client.http.HttpTransport;
import com.google.auth.http.HttpTransportFactory;

import io.kestra.core.exceptions.IllegalVariableEvaluationException;
import io.kestra.core.http.client.configurations.ProxyConfiguration;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContext;

import org.apache.http.HttpException;
import org.apache.http.HttpHost;
import org.apache.http.HttpRequest;
import org.apache.http.HttpRequestInterceptor;
import org.apache.http.auth.AuthSchemeProvider;
import org.apache.http.auth.AuthScope;
import org.apache.http.auth.ChallengeState;
import org.apache.http.auth.UsernamePasswordCredentials;
import org.apache.http.client.config.AuthSchemes;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.protocol.HttpClientContext;
import org.apache.http.config.Registry;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.conn.ClientConnectionManager;
import org.apache.http.conn.DnsResolver;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.conn.socket.PlainConnectionSocketFactory;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.auth.BasicScheme;
import org.apache.http.impl.auth.BasicSchemeFactory;
import org.apache.http.impl.client.BasicAuthCache;
import org.apache.http.impl.client.BasicCredentialsProvider;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.impl.conn.DefaultProxyRoutePlanner;
import org.apache.http.impl.conn.DefaultRoutePlanner;
import org.apache.http.impl.conn.PoolingHttpClientConnectionManager;
import org.apache.http.impl.conn.SystemDefaultDnsResolver;
import org.apache.http.params.HttpParams;
import org.apache.http.protocol.HttpContext;
import org.apache.http.ssl.SSLContexts;
import org.slf4j.Logger;

/**
 * Resolves the {@code proxy} property and builds the HTTP transport that carries the credential
 * (token) calls through it. Google's default {@code NetHttpTransport} cannot send proxy credentials,
 * so an Apache transport is used instead, built from explicit settings rather than JVM properties.
 */
public final class GcpProxy {
    static final String REJECTED_MESSAGE = "The proxy rejected the request (HTTP 407): check `proxy.username` and `proxy.password`; "
        + "the proxy may also require an authentication scheme other than Basic, which is not supported.";

    private static final String METADATA_HOST = "metadata.google.internal";
    private static final String IPV6_METADATA_HOST = "fd00:ec2::254";
    private static final Pattern IPV4_LINK_LOCAL_OR_LOOPBACK = Pattern.compile("^(169\\.254|127\\.\\d{1,3})\\.\\d{1,3}\\.\\d{1,3}$");
    private static final int MAX_CONNECTIONS = 20;
    private static final long CONNECTION_TTL_SECONDS = 60;
    private static final long KEEP_ALIVE_MILLIS = 30_000;

    private GcpProxy() {
    }

    /**
     * The rendered and validated proxy settings. {@code toString()} masks the credentials.
     */
    public record Resolved(Proxy.Type type, String host, int port, String username, String password) {
        /**
         * The same proxy as a core {@link ProxyConfiguration} with rendered values, for call sites that
         * use Kestra's own {@code HttpClient}.
         *
         * @throws IllegalArgumentException for a SOCKS proxy, which that client would silently ignore
         */
        public ProxyConfiguration toProxyConfiguration() {
            if (type == Proxy.Type.SOCKS) {
                throw new IllegalArgumentException("SOCKS proxies are not supported for this call: use proxy.type HTTP (proxy.type).");
            }
            var builder = ProxyConfiguration.builder()
                .type(Property.ofValue(type))
                .address(Property.ofValue(host))
                .port(Property.ofValue(port));
            if (username != null) {
                builder.username(Property.ofValue(username));
                builder.password(Property.ofValue(password == null ? "" : password));
            }
            return builder.build();
        }

        @Override
        public String toString() {
            return "Resolved[type=" + type + ", host=" + host + ", port=" + port
                + ", username=" + (username == null ? null : "****")
                + ", password=" + (password == null ? null : "****") + "]";
        }
    }

    /**
     * Renders and validates the proxy. Empty when no proxy address is configured, in which case the
     * default transport and the JVM settings keep applying.
     */
    public static Optional<Resolved> resolve(RunContext runContext, ProxyConfiguration proxy) throws IllegalVariableEvaluationException {
        if (proxy == null) {
            return Optional.empty();
        }
        var logger = runContext.logger();
        var rAddress = CredentialService.renderNonBlank(runContext, proxy.getAddress());
        var rUsername = CredentialService.renderNonBlank(runContext, proxy.getUsername());
        var rPassword = CredentialService.renderNonBlank(runContext, proxy.getPassword());

        if (rAddress.isEmpty()) {
            if (rUsername.isPresent() || rPassword.isPresent()) {
                logger.warn("proxy.username/proxy.password are ignored because no proxy is configured: set proxy.address and proxy.port.");
            }
            return Optional.empty();
        }

        if (rAddress.get().contains("@") || rAddress.get().contains("/")) {
            throw new IllegalArgumentException(
                "proxy.address must be a bare host name or IP address: move any credentials to proxy.username and proxy.password, and remove the scheme or path."
            );
        }

        var rPort = proxy.getPort() == null ? Optional.<Integer>empty() : runContext.render(proxy.getPort()).as(Integer.class);
        var port = rPort.orElseThrow(() -> new IllegalArgumentException("A proxy port is required when a proxy address is set (proxy.port)."));
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("proxy.port must be between 1 and 65535.");
        }

        var rType = proxy.getType() == null ? Optional.<Proxy.Type>empty() : runContext.render(proxy.getType()).as(Proxy.Type.class);
        var type = rType.filter(value -> value != Proxy.Type.DIRECT).orElse(Proxy.Type.HTTP);

        if (rUsername.isEmpty() && rPassword.isPresent()) {
            logger.warn("proxy.password is ignored because proxy.username is not set.");
        }
        if (type == Proxy.Type.SOCKS && (rUsername.isPresent() || rPassword.isPresent())) {
            throw new IllegalArgumentException(
                "SOCKS proxy authentication is not supported: remove proxy.username and proxy.password, or use proxy.type HTTP (proxy.type)."
            );
        }

        return Optional.of(new Resolved(
            type,
            rAddress.get(),
            port,
            rUsername.orElse(null),
            rUsername.isPresent() ? rPassword.orElse("") : null
        ));
    }

    /**
     * Builds the transport factory that routes the credential calls through the proxy. The caller owns
     * the returned factory and should close it once the credentials are no longer used; a pool that is
     * never closed is shut down when garbage collected.
     */
    public static ProxyTransportFactory transportFactory(RunContext runContext, Resolved proxy) {
        var socks = proxy.type() == Proxy.Type.SOCKS;
        var proxyHost = new HttpHost(proxy.host(), proxy.port());
        var metadataHost = System.getenv("GCE_METADATA_HOST");

        var builder = HttpClientBuilder.create()
            .disableRedirectHandling()
            .disableAutomaticRetries()
            .setKeepAliveStrategy((response, context) -> KEEP_ALIVE_MILLIS)
            .setConnectionManager(connectionManager(proxy, socks, metadataHost))
            .setRoutePlanner(socks ? new DefaultRoutePlanner(null) : new BypassingRoutePlanner(proxyHost, metadataHost));

        if (proxy.username() != null) {
            var credentialsProvider = new BasicCredentialsProvider();
            credentialsProvider.setCredentials(
                new AuthScope(proxy.host(), proxy.port()),
                new UsernamePasswordCredentials(proxy.username(), proxy.password())
            );
            builder.setDefaultCredentialsProvider(credentialsProvider)
                .setDefaultAuthSchemeRegistry(RegistryBuilder.<AuthSchemeProvider>create()
                    .register(AuthSchemes.BASIC, new BasicSchemeFactory())
                    .build())
                // A challenge-response 407 cannot be replayed: the request body of google-http-client is not repeatable.
                .addInterceptorFirst((HttpRequestInterceptor) (request, context) -> {
                    var authCache = new BasicAuthCache();
                    authCache.put(proxyHost, new BasicScheme(ChallengeState.PROXY));
                    HttpClientContext.adapt(context).setAuthCache(authCache);
                });
        }

        var client = new FailFastHttpClient(builder.build(), runContext.logger());
        return new ProxyTransportFactory(new BodySafeHttpTransport(new ApacheHttpTransport(client)));
    }

    /**
     * Whether a host is the metadata server, link-local or loopback and must never go through the proxy.
     */
    public static boolean isBypassed(String host) {
        return isBypassed(host, System.getenv("GCE_METADATA_HOST"));
    }

    static boolean isBypassed(String host, String gceMetadataHost) {
        if (host == null) {
            return false;
        }
        var normalized = host.toLowerCase(Locale.ROOT);
        if (normalized.startsWith("[") && normalized.endsWith("]")) {
            normalized = normalized.substring(1, normalized.length() - 1);
        }
        if (normalized.equals(METADATA_HOST) || normalized.equals(IPV6_METADATA_HOST)
            || normalized.equals("localhost") || normalized.equals("::1")
            || IPV4_LINK_LOCAL_OR_LOOPBACK.matcher(normalized).matches()) {
            return true;
        }
        if (gceMetadataHost == null || gceMetadataHost.isBlank()) {
            return false;
        }
        var configured = gceMetadataHost.toLowerCase(Locale.ROOT).strip();
        var colon = configured.lastIndexOf(':');
        var configuredHost = colon > 0 && configured.indexOf(':') == colon ? configured.substring(0, colon) : configured;
        return normalized.equals(configured) || normalized.equals(configuredHost);
    }

    private static PoolingHttpClientConnectionManager connectionManager(Resolved proxy, boolean socks, String metadataHost) {
        Registry<ConnectionSocketFactory> registry;
        DnsResolver dnsResolver;
        if (socks) {
            registry = RegistryBuilder.<ConnectionSocketFactory>create()
                .register("http", new SocksPlainSocketFactory(proxy, metadataHost))
                .register("https", new SocksSslSocketFactory(proxy, metadataHost))
                .build();
            dnsResolver = new SocksDnsResolver(metadataHost);
        } else {
            // Without these, the JVM-wide socksProxyHost would also capture the connection to the HTTP proxy.
            registry = RegistryBuilder.<ConnectionSocketFactory>create()
                .register("http", new PlainConnectionSocketFactory() {
                    @Override
                    public Socket createSocket(HttpContext context) {
                        return new Socket(Proxy.NO_PROXY);
                    }
                })
                .register("https", new SSLConnectionSocketFactory(SSLContexts.createSystemDefault()) {
                    @Override
                    public Socket createSocket(HttpContext context) {
                        return new Socket(Proxy.NO_PROXY);
                    }
                })
                .build();
            dnsResolver = SystemDefaultDnsResolver.INSTANCE;
        }

        var manager = new PoolingHttpClientConnectionManager(registry, null, null, dnsResolver, CONNECTION_TTL_SECONDS, TimeUnit.SECONDS);
        manager.setMaxTotal(MAX_CONNECTIONS);
        manager.setDefaultMaxPerRoute(MAX_CONNECTIONS);
        return manager;
    }

    /**
     * Transport factory returning one shared proxied transport. Close it with the credentials it serves.
     */
    public static final class ProxyTransportFactory implements HttpTransportFactory, AutoCloseable {
        private final BodySafeHttpTransport transport;

        private ProxyTransportFactory(BodySafeHttpTransport transport) {
            this.transport = transport;
        }

        @Override
        public HttpTransport create() {
            return transport;
        }

        @Override
        public void close() throws IOException {
            transport.shutdown();
        }
    }

    private static final class BypassingRoutePlanner extends DefaultProxyRoutePlanner {
        private final String metadataHost;

        private BypassingRoutePlanner(HttpHost proxy, String metadataHost) {
            super(proxy);
            this.metadataHost = metadataHost;
        }

        @Override
        protected HttpHost determineProxy(HttpHost target, HttpRequest request, HttpContext context) throws HttpException {
            return isBypassed(target.getHostName(), metadataHost) ? null : super.determineProxy(target, request, context);
        }
    }

    /**
     * Stops the requests after the proxy answered 407: the credentials are wrong or missing, and
     * sending them again would only risk locking the account.
     */
    private static final class FailFastHttpClient extends CloseableHttpClient {
        private final CloseableHttpClient delegate;
        private final Logger logger;
        private final AtomicBoolean rejected = new AtomicBoolean();

        private FailFastHttpClient(CloseableHttpClient delegate, Logger logger) {
            this.delegate = delegate;
            this.logger = logger;
        }

        @Override
        protected CloseableHttpResponse doExecute(HttpHost target, HttpRequest request, HttpContext context) throws IOException {
            if (rejected.get()) {
                throw new IOException(REJECTED_MESSAGE);
            }
            var response = delegate.execute(target, request, context);
            if (response.getStatusLine().getStatusCode() == 407 && rejected.compareAndSet(false, true)) {
                logger.warn(REJECTED_MESSAGE);
            }
            return response;
        }

        @Override
        public void close() throws IOException {
            delegate.close();
        }

        @Override
        @Deprecated
        public HttpParams getParams() {
            return delegate.getParams();
        }

        @Override
        @Deprecated
        public ClientConnectionManager getConnectionManager() {
            return delegate.getConnectionManager();
        }
    }

    /**
     * Keeps the target hostname unresolved so that the SOCKS proxy resolves it; the placeholder
     * address is replaced by the socket factories before connecting.
     */
    private static final class SocksDnsResolver implements DnsResolver {
        private final String metadataHost;

        private SocksDnsResolver(String metadataHost) {
            this.metadataHost = metadataHost;
        }

        @Override
        public InetAddress[] resolve(String host) throws UnknownHostException {
            if (isBypassed(host, metadataHost)) {
                return SystemDefaultDnsResolver.INSTANCE.resolve(host);
            }
            return new InetAddress[]{InetAddress.getByAddress(host, new byte[]{0, 0, 0, 0})};
        }
    }

    private static Socket socksSocket(Resolved proxy) {
        return new Socket(new Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved(proxy.host(), proxy.port())));
    }

    private static InetSocketAddress socksTarget(String host, InetSocketAddress remote, String metadataHost) {
        return isBypassed(host, metadataHost) ? remote : InetSocketAddress.createUnresolved(host, remote.getPort());
    }

    private static final class SocksPlainSocketFactory extends PlainConnectionSocketFactory {
        private final Resolved proxy;
        private final String metadataHost;

        private SocksPlainSocketFactory(Resolved proxy, String metadataHost) {
            this.proxy = proxy;
            this.metadataHost = metadataHost;
        }

        @Override
        public Socket createSocket(HttpContext context) {
            return socksSocket(proxy);
        }

        @Override
        public Socket connectSocket(int connectTimeout, Socket socket, HttpHost host, InetSocketAddress remoteAddress, InetSocketAddress localAddress, HttpContext context) throws IOException {
            return super.connectSocket(
                connectTimeout,
                directIfBypassed(socket, host, metadataHost),
                host,
                socksTarget(host.getHostName(), remoteAddress, metadataHost),
                localAddress,
                context
            );
        }
    }

    private static final class SocksSslSocketFactory extends SSLConnectionSocketFactory {
        private final Resolved proxy;
        private final String metadataHost;

        private SocksSslSocketFactory(Resolved proxy, String metadataHost) {
            super(SSLContexts.createSystemDefault());
            this.proxy = proxy;
            this.metadataHost = metadataHost;
        }

        @Override
        public Socket createSocket(HttpContext context) {
            return socksSocket(proxy);
        }

        @Override
        public Socket connectSocket(int connectTimeout, Socket socket, HttpHost host, InetSocketAddress remoteAddress, InetSocketAddress localAddress, HttpContext context) throws IOException {
            return super.connectSocket(
                connectTimeout,
                directIfBypassed(socket, host, metadataHost),
                host,
                socksTarget(host.getHostName(), remoteAddress, metadataHost),
                localAddress,
                context
            );
        }
    }

    private static Socket directIfBypassed(Socket socket, HttpHost host, String metadataHost) throws IOException {
        if (socket != null && isBypassed(host.getHostName(), metadataHost)) {
            socket.close();
            return new Socket(Proxy.NO_PROXY);
        }
        return socket;
    }
}
