package io.kestra.plugin.gcp.shared;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import com.google.api.client.http.ByteArrayContent;
import com.google.api.client.http.EmptyContent;
import com.google.api.client.http.GenericUrl;
import com.google.api.client.http.HttpContent;
import com.google.api.client.http.HttpResponse;
import com.google.api.client.http.InputStreamContent;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.auth.http.HttpTransportFactory;
import com.google.auth.oauth2.ComputeEngineCredentials;
import com.google.auth.oauth2.GoogleCredentials;
import com.google.auth.oauth2.ImpersonatedCredentials;
import com.google.auth.oauth2.ServiceAccountCredentials;

import io.grpc.HttpConnectProxiedSocketAddress;
import io.kestra.core.http.client.configurations.ProxyConfiguration;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.executions.LogEntry;
import io.kestra.core.models.property.Property;
import io.kestra.core.queues.QueueFactoryInterface;
import io.kestra.core.queues.QueueInterface;
import io.kestra.core.runners.RunContext;
import io.kestra.core.runners.RunContextFactory;
import io.kestra.core.utils.IdUtils;
import io.kestra.core.utils.TestsUtils;

import jakarta.inject.Inject;
import jakarta.inject.Named;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.slf4j.event.Level;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertThrows;

@KestraTest
class GcpProxyTest {
    private static final String PASSWORD = "s3cr3t-pw";
    private static final String TOKEN_URI = "http://oauth2.invalid/token";
    private static final String WIF_AUDIENCE = "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/k";

    @Inject
    private RunContextFactory runContextFactory;

    @Inject
    @Named(QueueFactoryInterface.WORKERTASKLOG_NAMED)
    private QueueInterface<LogEntry> logQueue;

    private final List<LogEntry> logs = new CopyOnWriteArrayList<>();

    private final List<AutoCloseable> closeables = new ArrayList<>();

    @AfterEach
    void tearDown() throws Exception {
        for (var closeable : closeables) {
            closeable.close();
        }
    }

    private record TestInterface(
        Property<String> serviceAccount,
        Property<String> impersonatedServiceAccount,
        Property<String> workloadIdentityToken,
        Property<String> workloadIdentityAudience,
        ProxyConfiguration proxy
    ) implements GcpInterface {
        @Override
        public Property<String> getProjectId() {
            return null;
        }

        @Override
        public Property<String> getServiceAccount() {
            return serviceAccount;
        }

        @Override
        public Property<String> getImpersonatedServiceAccount() {
            return impersonatedServiceAccount;
        }

        @Override
        public Property<String> getWorkloadIdentityToken() {
            return workloadIdentityToken;
        }

        @Override
        public Property<String> getWorkloadIdentityAudience() {
            return workloadIdentityAudience;
        }

        @Override
        public Property<List<String>> getScopes() {
            return Property.ofValue(List.of("https://www.googleapis.com/auth/cloud-platform"));
        }

        @Override
        public ProxyConfiguration getProxy() {
            return proxy;
        }
    }

    private TestProxy start(TestProxy proxy) {
        closeables.add(proxy);
        return proxy;
    }

    private static ProxyConfiguration config(TestProxy proxy, String username, String password) {
        var builder = ProxyConfiguration.builder()
            .address(Property.ofValue(proxy.host()))
            .port(Property.ofValue(proxy.port()));
        if (username != null) {
            builder.username(Property.ofValue(username));
        }
        if (password != null) {
            builder.password(Property.ofValue(password));
        }
        return builder.build();
    }

    private static TestInterface serviceAccount(ProxyConfiguration proxy) throws Exception {
        return new TestInterface(Property.ofValue(TestKeys.serviceAccountJson(TOKEN_URI)), null, null, null, proxy);
    }

    private static TestInterface applicationDefault(ProxyConfiguration proxy) {
        return new TestInterface(null, null, null, null, proxy);
    }

    private CredentialService.GcpConnection connect(RunContext runContext, GcpInterface gcpInterface) throws Exception {
        var connection = CredentialService.connection(runContext, gcpInterface);
        if (connection.transportFactory() != null) {
            closeables.add(connection.transportFactory());
        }
        return connection;
    }

    private RunContext newRunContext() {
        logs.clear();
        TestsUtils.receive(logQueue, either -> logs.add(either.getLeft()));
        var task = NoopTask.builder().id("proxy-test-" + IdUtils.create()).type(NoopTask.class.getName()).build();
        return TestsUtils.mockRunContext(runContextFactory, task, Map.of());
    }

    /**
     * Log entries travel through an asynchronous queue: wait for the expected warnings, then a little
     * longer so that an unexpected extra one would also show up.
     */
    private List<String> warnings(int expected) throws InterruptedException {
        var deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline && proxyWarnings().size() < expected) {
            Thread.sleep(50);
        }
        Thread.sleep(300);
        return proxyWarnings();
    }

    private List<String> proxyWarnings() {
        return logs.stream()
            .filter(entry -> entry.getLevel() == Level.WARN)
            .map(LogEntry::getMessage)
            .filter(message -> message.contains("proxy"))
            .toList();
    }

    @Test
    void shouldRefreshServiceAccountTokenThroughAuthenticatedProxy() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();

        var connection = connect(runContext, serviceAccount(config(proxy, "qa", PASSWORD)));
        connection.credentials().refresh();

        assertThat(connection.credentials().getAccessToken().getTokenValue(), is("test-token"));
        assertThat(proxy.attempts(), hasSize(1));
        var attempt = proxy.attempts().getFirst();
        assertThat(attempt.status(), is(200));
        assertThat(attempt.request(), startsWith("POST http://oauth2.invalid/token"));
        assertThat(attempt.authorization(), is(TestProxy.basic("qa", PASSWORD)));
        assertThat(connection.proxy().toString(), not(containsString(PASSWORD)));
        assertThat(connection.proxy().type(), is(Proxy.Type.HTTP));
    }

    @Test
    void shouldAcceptUsernameWithoutPassword() throws Exception {
        var proxy = start(TestProxy.http("user", ""));
        var runContext = newRunContext();

        var connection = connect(runContext, serviceAccount(config(proxy, "user", null)));
        connection.credentials().refresh();

        assertThat(proxy.attempts().getFirst().authorization(), is(TestProxy.basic("user", "")));
        assertThat(proxy.attempts().getFirst().status(), is(200));
    }

    @Test
    void shouldRenderEveryValueFromExpressions() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();
        var configuration = ProxyConfiguration.builder()
            .type(Property.ofExpression("{{ 'HTTP' }}"))
            .address(Property.ofExpression("{{ '" + proxy.host() + "' }}"))
            .port(Property.ofExpression("{{ " + proxy.port() + " }}"))
            .username(Property.ofExpression("{{ 'qa' }}"))
            .password(Property.ofExpression("{{ '" + PASSWORD + "' }}"))
            .build();

        var connection = connect(runContext, serviceAccount(configuration));
        connection.credentials().refresh();

        assertThat(proxy.attempts().getFirst().status(), is(200));
    }

    @Test
    void shouldRouteApplicationDefaultCredentialsThroughProxyWithoutTouchingTheCache() throws Exception {
        TestKeys.writeAdcKey();
        var cached = GoogleCredentials.getApplicationDefault();
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();

        var connection = connect(runContext, applicationDefault(config(proxy, "qa", PASSWORD)));
        assertThrows(IOException.class, () -> connection.credentials().refresh());

        assertThat(proxy.attempts(), hasSize(1));
        assertThat(proxy.attempts().getFirst().request(), startsWith("CONNECT oauth2.googleapis.com:443"));
        assertThat(proxy.attempts().getFirst().authorization(), is(TestProxy.basic("qa", PASSWORD)));
        assertThat(GoogleCredentials.getApplicationDefault() == cached, is(true));
        assertThat(connection.credentials() == cached, is(false));
    }

    @Test
    void shouldRouteImpersonationCallsThroughProxy() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();
        var gcpInterface = new TestInterface(
            Property.ofValue(TestKeys.serviceAccountJson(TOKEN_URI)),
            Property.ofValue("target@my-project.iam.gserviceaccount.com"),
            null,
            null,
            config(proxy, "qa", PASSWORD)
        );

        var connection = connect(runContext, gcpInterface);
        assertThrows(IOException.class, () -> connection.credentials().refresh());

        var last = proxy.attempts().getLast();
        assertThat(last.request(), startsWith("CONNECT iamcredentials.googleapis.com:443"));
        assertThat(last.authorization(), is(TestProxy.basic("qa", PASSWORD)));
    }

    @Test
    void shouldRouteWorkloadIdentityCallsThroughProxy() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();
        var gcpInterface = new TestInterface(
            null,
            null,
            Property.ofValue("oidc-token"),
            Property.ofValue(WIF_AUDIENCE),
            config(proxy, "qa", PASSWORD)
        );

        var connection = connect(runContext, gcpInterface);
        assertThrows(IOException.class, () -> connection.credentials().refresh());

        assertThat(proxy.attempts(), hasSize(1));
        assertThat(proxy.attempts().getFirst().request(), startsWith("CONNECT sts.googleapis.com:443"));
        assertThat(proxy.attempts().getFirst().authorization(), is(TestProxy.basic("qa", PASSWORD)));
    }

    @Test
    void shouldFailFastOnWrongPasswordOverPlainHttp() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();

        var connection = connect(runContext, serviceAccount(config(proxy, "qa", "wrong-pw")));
        var error = assertThrows(IOException.class, () -> connection.credentials().refresh());

        assertThat(error.getMessage(), containsString("407"));
        assertThat(proxy.attempts(), hasSize(1));
        assertThat(proxy.attempts().getFirst().status(), is(407));
        var warnings = warnings(1);
        assertThat(warnings, hasSize(1));
        assertThat(warnings.getFirst(), containsString("proxy.username"));
        assertThat(warnings.getFirst(), containsString("proxy.password"));
        assertThat(warnings.getFirst(), not(containsString("wrong-pw")));
        assertThat(logs.toString(), not(containsString("wrong-pw")));
    }

    @Test
    void shouldFailFastOnWrongPasswordOverConnect() throws Exception {
        TestKeys.writeAdcKey();
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();

        var connection = connect(runContext, applicationDefault(config(proxy, "qa", "wrong-pw")));
        assertThrows(IOException.class, () -> connection.credentials().refresh());

        assertThat(proxy.attempts(), hasSize(1));
        assertThat(proxy.attempts().getFirst().status(), is(407));
        assertThat(warnings(1), hasSize(1));

        var request = connection.transportFactory().create().createRequestFactory()
            .buildGetRequest(new GenericUrl("https://oauth2.googleapis.com/token"));
        var error = assertThrows(IOException.class, request::execute);
        assertThat(error.getMessage(), containsString("proxy.username"));
        assertThat(proxy.attempts(), hasSize(1));
        assertThat(warnings(1), hasSize(1));
    }

    @Test
    void shouldFailFastWhenProxyRequiresAuthenticationButNoUsernameIsSet() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();

        var connection = connect(runContext, serviceAccount(config(proxy, null, null)));
        assertThrows(IOException.class, () -> connection.credentials().refresh());

        assertThat(proxy.attempts(), hasSize(1));
        assertThat(proxy.attempts().getFirst().authorization(), is(nullValue()));
        assertThat(warnings(1), hasSize(1));

        var request = connection.transportFactory().create().createRequestFactory()
            .buildGetRequest(new GenericUrl(TOKEN_URI));
        assertThrows(IOException.class, request::execute);
        assertThat(proxy.attempts(), hasSize(1));
    }

    @Test
    void shouldStopAfterOneAttemptWhenProxyOnlyOffersNegotiate() throws Exception {
        var proxy = start(TestProxy.httpRequiringScheme("Negotiate"));
        var runContext = newRunContext();

        var connection = connect(runContext, serviceAccount(config(proxy, "qa", PASSWORD)));
        assertThrows(IOException.class, () -> connection.credentials().refresh());

        assertThat(proxy.attempts(), hasSize(1));
        var warnings = warnings(1);
        assertThat(warnings, hasSize(1));
        assertThat(warnings.getFirst(), containsString("authentication scheme other than Basic"));
    }

    @Test
    void shouldSendSocksTargetUnresolved() throws Exception {
        var proxy = start(TestProxy.socks());
        var runContext = newRunContext();
        var configuration = ProxyConfiguration.builder()
            .type(Property.ofValue(Proxy.Type.SOCKS))
            .address(Property.ofValue(proxy.host()))
            .port(Property.ofValue(proxy.port()))
            .build();

        var connection = connect(runContext, serviceAccount(configuration));
        var request = connection.transportFactory().create().createRequestFactory()
            .buildGetRequest(new GenericUrl(TOKEN_URI));
        assertThrows(IOException.class, request::execute);

        assertThat(proxy.socksTargets().getFirst(), is("oauth2.invalid:80"));
    }

    @Test
    void shouldRejectInvalidConfigurations() throws Exception {
        var runContext = newRunContext();

        var socks = ProxyConfiguration.builder()
            .type(Property.ofValue(Proxy.Type.SOCKS))
            .address(Property.ofValue("proxy.invalid"))
            .port(Property.ofValue(1080))
            .username(Property.ofValue("qa"))
            .build();
        assertThat(
            assertThrows(IllegalArgumentException.class, () -> GcpProxy.resolve(runContext, socks)).getMessage(),
            is("SOCKS proxy authentication is not supported: remove proxy.username and proxy.password, or use proxy.type HTTP (proxy.type).")
        );

        var noPort = ProxyConfiguration.builder().address(Property.ofValue("proxy.invalid")).build();
        assertThat(
            assertThrows(IllegalArgumentException.class, () -> GcpProxy.resolve(runContext, noPort)).getMessage(),
            is("A proxy port is required when a proxy address is set (proxy.port).")
        );

        for (var port : List.of(0, 65536)) {
            var outOfRange = ProxyConfiguration.builder().address(Property.ofValue("proxy.invalid")).port(Property.ofValue(port)).build();
            assertThat(
                assertThrows(IllegalArgumentException.class, () -> GcpProxy.resolve(runContext, outOfRange)).getMessage(),
                is("proxy.port must be between 1 and 65535.")
            );
        }
    }

    @Test
    void shouldTreatTypeDirectAsHttp() throws Exception {
        var runContext = newRunContext();
        var configuration = ProxyConfiguration.builder()
            .type(Property.ofValue(Proxy.Type.DIRECT))
            .address(Property.ofValue("proxy.invalid"))
            .port(Property.ofValue(3128))
            .build();

        assertThat(GcpProxy.resolve(runContext, configuration).orElseThrow().type(), is(Proxy.Type.HTTP));
    }

    @Test
    void shouldIgnorePasswordWithoutUsername() throws Exception {
        var runContext = newRunContext();
        var configuration = ProxyConfiguration.builder()
            .address(Property.ofValue("proxy.invalid"))
            .port(Property.ofValue(3128))
            .password(Property.ofValue(PASSWORD))
            .build();

        var resolved = GcpProxy.resolve(runContext, configuration).orElseThrow();

        assertThat(resolved.username(), is(nullValue()));
        assertThat(resolved.password(), is(nullValue()));
        var warnings = warnings(1);
        assertThat(warnings, hasSize(1));
        assertThat(warnings.getFirst(), not(containsString(PASSWORD)));
    }

    @Test
    void shouldIgnoreCredentialsWithoutAddress() throws Exception {
        var runContext = newRunContext();
        var configuration = ProxyConfiguration.builder()
            .username(Property.ofValue("qa"))
            .password(Property.ofValue(PASSWORD))
            .build();

        var connection = connect(runContext, serviceAccount(configuration));

        assertThat(connection.proxy(), is(nullValue()));
        assertThat(connection.transportFactory(), is(nullValue()));
        assertThat(connection.credentials(), is(notNullValue()));
        var warnings = warnings(1);
        assertThat(warnings, hasSize(1));
        assertThat(warnings.getFirst(), containsString("no proxy is configured"));
    }

    @Test
    @ResourceLock(Resources.SYSTEM_PROPERTIES)
    void shouldPreferExplicitProxyOverJvmSettings() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var runContext = newRunContext();
        var consulted = new CopyOnWriteArrayList<URI>();
        var previousSelector = ProxySelector.getDefault();
        var keys = List.of("https.proxyHost", "http.proxyHost", "socksProxyHost");
        var previous = keys.stream().map(System::getProperty).toList();
        try {
            keys.forEach(key -> System.setProperty(key, "bogus.invalid"));
            ProxySelector.setDefault(new ProxySelector() {
                @Override
                public List<Proxy> select(URI uri) {
                    consulted.add(uri);
                    return List.of(Proxy.NO_PROXY);
                }

                @Override
                public void connectFailed(URI uri, SocketAddress address, IOException failure) {
                }
            });

            var connection = connect(runContext, serviceAccount(config(proxy, "qa", PASSWORD)));
            connection.credentials().refresh();
        } finally {
            ProxySelector.setDefault(previousSelector);
            for (var i = 0; i < keys.size(); i++) {
                if (previous.get(i) == null) {
                    System.clearProperty(keys.get(i));
                } else {
                    System.setProperty(keys.get(i), previous.get(i));
                }
            }
        }

        assertThat(proxy.attempts().getFirst().status(), is(200));
        assertThat(consulted, is(empty()));
    }

    @Test
    void shouldBypassMetadataAndLocalHosts() {
        for (var host : List.of("metadata.google.internal", "169.254.169.254", "169.254.1.1", "fd00:ec2::254", "[fd00:ec2::254]", "127.0.0.1", "localhost", "::1")) {
            assertThat(host, GcpProxy.isBypassed(host, null), is(true));
        }
        assertThat(GcpProxy.isBypassed("oauth2.googleapis.com", null), is(false));
        assertThat(GcpProxy.isBypassed("169.255.0.1", null), is(false));
        assertThat(GcpProxy.isBypassed("custom-metadata", "custom-metadata:8080"), is(true));
        assertThat(GcpProxy.isBypassed("custom-metadata", null), is(false));
    }

    @Test
    void shouldBuildGrpcDetector() throws Exception {
        var resolved = new GcpProxy.Resolved(Proxy.Type.HTTP, "127.0.0.1", 3128, "qa", PASSWORD);
        var detector = GcpGrpcProxy.detector(resolved);

        var detected = detector.proxyFor(InetSocketAddress.createUnresolved("pubsub.googleapis.com", 443));

        assertThat(detected, instanceOf(HttpConnectProxiedSocketAddress.class));
        var address = (HttpConnectProxiedSocketAddress) detected;
        assertThat(((InetSocketAddress) address.getProxyAddress()).isUnresolved(), is(false));
        assertThat(((InetSocketAddress) address.getTargetAddress()).isUnresolved(), is(true));
        assertThat(address.getUsername(), is("qa"));
        assertThat(address.getPassword(), is(PASSWORD));
        assertThat(address.toString(), not(containsString(PASSWORD)));
        assertThat(detector.proxyFor(InetSocketAddress.createUnresolved("metadata.google.internal", 80)), is(nullValue()));
    }

    @Test
    void shouldNormalizeToCoreProxyConfigurationAndMaskToString() throws Exception {
        var runContext = newRunContext();
        var resolved = new GcpProxy.Resolved(Proxy.Type.HTTP, "proxy.invalid", 3128, "qa", PASSWORD);

        var configuration = resolved.toProxyConfiguration();

        assertThat(runContext.render(configuration.getType()).as(Proxy.Type.class).orElseThrow(), is(Proxy.Type.HTTP));
        assertThat(runContext.render(configuration.getAddress()).as(String.class).orElseThrow(), is("proxy.invalid"));
        assertThat(runContext.render(configuration.getPassword()).as(String.class).orElseThrow(), is(PASSWORD));
        assertThat(resolved.toString(), not(containsString(PASSWORD)));
    }

    @Test
    void shouldRejectSocksForCoreHttpClientAndGrpc() {
        var socks = new GcpProxy.Resolved(Proxy.Type.SOCKS, "127.0.0.1", 1080, null, null);

        assertThat(assertThrows(IllegalArgumentException.class, socks::toProxyConfiguration).getMessage(), containsString("proxy.type"));
        assertThat(assertThrows(IllegalArgumentException.class, () -> GcpGrpcProxy.detector(socks)).getMessage(), containsString("proxy.type"));
    }

    @Test
    void shouldRebindImpersonatedSourceCredentialsOnACopy() throws Exception {
        var runContext = newRunContext();
        HttpTransportFactory factory = NetHttpTransport::new;
        var source = ServiceAccountCredentials.fromStream(new ByteArrayInputStream(TestKeys.serviceAccountJson(TOKEN_URI).getBytes(StandardCharsets.UTF_8)));
        var original = ImpersonatedCredentials.create(source, "target@my-project.iam.gserviceaccount.com", null, List.of("https://www.googleapis.com/auth/cloud-platform"), 3600);

        var rebound = (ImpersonatedCredentials) CredentialService.withTransport(original, factory, runContext.logger());

        assertThat(rebound == original, is(false));
        assertThat(rebound.toBuilder().getHttpTransportFactory() == factory, is(true));
        assertThat(rebound.getSourceCredentials() == source, is(false));
        assertThat(original.getSourceCredentials() == source, is(true));
        assertThat(original.toBuilder().getHttpTransportFactory() == factory, is(false));
    }

    @Test
    void shouldKeepComputeEngineCredentialsWithoutWarning() throws Exception {
        var runContext = newRunContext();
        var credentials = ComputeEngineCredentials.create();

        var result = CredentialService.withTransport(credentials, NetHttpTransport::new, runContext.logger());

        assertThat(result == credentials, is(true));
        assertThat(warnings(0), is(empty()));
    }

    @Test
    void shouldKeepUnknownCredentialTypesWithOneWarning() throws Exception {
        var runContext = newRunContext();
        var credentials = new GoogleCredentials() {
        };

        var result = CredentialService.withTransport(credentials, NetHttpTransport::new, runContext.logger());

        assertThat(result == credentials, is(true));
        assertThat(warnings(1), hasSize(1));
    }

    private HttpResponse send(TestProxy proxy, String password, String method, String url, HttpContent content) throws Exception {
        var factory = GcpProxy.transportFactory(newRunContext(), new GcpProxy.Resolved(Proxy.Type.HTTP, proxy.host(), proxy.port(), "qa", password));
        closeables.add(factory);
        return factory.create().createRequestFactory()
            .buildRequest(method, new GenericUrl(url), content)
            .setThrowExceptionOnExecuteError(false)
            .execute();
    }

    @Test
    void shouldSendEmptyContentOnBodilessMethodsWithoutBody() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));

        for (var method : List.of("GET", "DELETE", "HEAD", "OPTIONS")) {
            assertThat(method, send(proxy, PASSWORD, method, "http://example.invalid/v1/items/1", new EmptyContent()).getStatusCode(), is(200));
        }

        assertThat(proxy.received(), hasSize(4));
        for (var received : proxy.received()) {
            assertThat(received.body().length, is(0));
            assertThat(received.headers().get("Content-Length"), is(nullValue()));
        }
    }

    @Test
    void shouldSendJsonBodyOnPost() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var json = "{\"name\":\"vm-1\"}".getBytes(StandardCharsets.UTF_8);

        var response = send(proxy, PASSWORD, "POST", "http://example.invalid/v1/items", new ByteArrayContent("application/json", json));

        assertThat(response.getStatusCode(), is(200));
        var received = proxy.received().getFirst();
        assertThat(received.request(), startsWith("POST http://example.invalid/v1/items"));
        assertThat(received.body(), equalTo(json));
        assertThat(received.headers().get("Content-Type"), is("application/json"));
    }

    @Test
    void shouldKeepEmptyEntityOnPostWithEmptyContent() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));

        send(proxy, PASSWORD, "POST", "http://example.invalid/v1/items:start", new EmptyContent());

        var received = proxy.received().getFirst();
        assertThat(received.headers().get("Content-Length"), is("0"));
        assertThat(received.body().length, is(0));
    }

    @Test
    void shouldNeverDropANonEmptyBody() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var payload = new byte[256 * 1024];
        for (var i = 0; i < payload.length; i++) {
            payload[i] = (byte) i;
        }

        for (var method : List.of("POST", "DELETE", "GET")) {
            assertThat(send(proxy, PASSWORD, method, "http://example.invalid/v1/items", new ByteArrayContent("application/octet-stream", payload)).getStatusCode(), is(200));
        }

        assertThat(proxy.received(), hasSize(3));
        for (var received : proxy.received()) {
            assertThat(received.body(), equalTo(payload));
        }
    }

    @Test
    void shouldStreamContentOfUnknownLengthAsChunkedEvenOnDelete() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));
        var payload = "unknown-length-body".getBytes(StandardCharsets.UTF_8);

        var response = send(proxy, PASSWORD, "DELETE", "http://example.invalid/v1/items/1",
            new InputStreamContent("text/plain", new ByteArrayInputStream(payload)));

        assertThat(response.getStatusCode(), is(200));
        var received = proxy.received().getFirst();
        assertThat(received.headers().get("Transfer-Encoding"), is("chunked"));
        assertThat(received.body(), equalTo(payload));
    }

    @Test
    void shouldNotNormalizeTheRequestUri() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));

        send(proxy, PASSWORD, "GET", "http://example.invalid/v1/projects/p/zones/z/instances/a%2Fb%20c//d?filter=x%3Dy", new EmptyContent());

        assertThat(proxy.received().getFirst().request(), startsWith("GET http://example.invalid/v1/projects/p/zones/z/instances/a%2Fb%20c//d?filter=x%3Dy "));
    }

    @Test
    void shouldStillFailFastOnProxyAuthenticationFailureWithEmptyContent() throws Exception {
        var proxy = start(TestProxy.http("qa", PASSWORD));

        var factory = GcpProxy.transportFactory(newRunContext(), new GcpProxy.Resolved(Proxy.Type.HTTP, proxy.host(), proxy.port(), "qa", "wrong"));
        closeables.add(factory);
        var requestFactory = factory.create().createRequestFactory();

        var first = requestFactory.buildRequest("GET", new GenericUrl("http://example.invalid/v1/items"), new EmptyContent())
            .setThrowExceptionOnExecuteError(false)
            .execute();
        assertThat(first.getStatusCode(), is(407));
        assertThat(proxy.attempts(), hasSize(1));

        var second = requestFactory.buildRequest("GET", new GenericUrl("http://example.invalid/v1/items"), new EmptyContent())
            .setThrowExceptionOnExecuteError(false);
        assertThat(assertThrows(IOException.class, second::execute).getMessage(), containsString(GcpProxy.REJECTED_MESSAGE));
        assertThat(proxy.attempts(), hasSize(1));
    }

    @Test
    void shouldRejectProxyAddressWithCredentialsSchemeOrPath() throws Exception {
        var runContext = newRunContext();

        for (var address : List.of("user:" + PASSWORD + "@proxy.invalid", "http://proxy.invalid", "proxy.invalid/path", "http://user:" + PASSWORD + "@proxy.invalid")) {
            var proxy = ProxyConfiguration.builder().address(Property.ofValue(address)).port(Property.ofValue(3128)).build();

            var message = assertThrows(IllegalArgumentException.class, () -> GcpProxy.resolve(runContext, proxy)).getMessage();

            assertThat(message, containsString("proxy.address"));
            assertThat(message, not(containsString(address)));
            assertThat(message, not(containsString(PASSWORD)));
            assertThat(message, not(containsString("proxy.invalid")));
        }
    }

    @Test
    void shouldStillAcceptIpv6LiteralAddress() throws Exception {
        var runContext = newRunContext();

        for (var address : List.of("fd00::1", "[::1]")) {
            var proxy = ProxyConfiguration.builder().address(Property.ofValue(address)).port(Property.ofValue(3128)).build();

            assertThat(GcpProxy.resolve(runContext, proxy).orElseThrow().host(), is(address));
        }
    }

    @Test
    void shouldNotExposeCredentialsInResolvedToString() {
        var resolved = new GcpProxy.Resolved(Proxy.Type.HTTP, "proxy.invalid", 3128, "qa-user", PASSWORD);

        assertThat(resolved.toString(), not(containsString("qa-user")));
        assertThat(resolved.toString(), not(containsString(PASSWORD)));
        assertThat(resolved.toString(), containsString("proxy.invalid"));
    }
}
