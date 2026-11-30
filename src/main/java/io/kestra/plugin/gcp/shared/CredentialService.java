package io.kestra.plugin.gcp.shared;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;

import com.fasterxml.jackson.core.type.TypeReference;
import com.google.auth.http.HttpTransportFactory;
import com.google.auth.oauth2.AwsCredentials;
import com.google.auth.oauth2.ComputeEngineCredentials;
import com.google.auth.oauth2.ExternalAccountAuthorizedUserCredentials;
import com.google.auth.oauth2.GdchCredentials;
import com.google.auth.oauth2.GoogleCredentials;
import com.google.auth.oauth2.IdentityPoolCredentials;
import com.google.auth.oauth2.ImpersonatedCredentials;
import com.google.auth.oauth2.PluggableAuthCredentials;
import com.google.auth.oauth2.ServiceAccountCredentials;
import com.google.auth.oauth2.UserCredentials;

import io.kestra.core.exceptions.IllegalVariableEvaluationException;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContext;
import io.kestra.core.serializers.JacksonMapper;

import org.slf4j.Logger;

public final class CredentialService {
    static final String WORKLOAD_IDENTITY_TOKEN_URL = "https://sts.googleapis.com/v1/token";
    static final String WORKLOAD_IDENTITY_SUBJECT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt";

    private CredentialService() {
    }

    /**
     * The resolved GCP connection for a {@link GcpInterface}: the credentials to authenticate with
     * (already impersonated when configured) together with the effective project id.
     * <p>
     * These two are resolved together on purpose. The project id must be read from the
     * pre-impersonation source credentials, since {@link ImpersonatedCredentials} carries none of its
     * own, so exposing a single call that returns both removes the recurring footgun of resolving the
     * project id against the already-impersonated result and silently getting {@code null}.
     * <p>
     * {@code transportFactory} and {@code proxy} are {@code null} without a configured proxy. The
     * caller owns the factory and closes it once the credentials are no longer used.
     */
    public record GcpConnection(
        GoogleCredentials credentials,
        Property<String> projectId,
        GcpProxy.ProxyTransportFactory transportFactory,
        GcpProxy.Resolved proxy
    ) {
        public GcpConnection(GoogleCredentials credentials, Property<String> projectId) {
            this(credentials, projectId, null, null);
        }
    }

    /**
     * Resolves the GCP connection for the given interface: builds the source credentials (service
     * account key or Application Default Credentials, with scopes applied), reads the effective
     * project id from them, then layers impersonation on top when configured. This is the only entry
     * point; the intermediate steps are intentionally not exposed so callers cannot recombine them
     * incorrectly.
     */
    public static GcpConnection connection(RunContext runContext, GcpInterface gcpInterface)
        throws IllegalVariableEvaluationException, IOException {
        return connection(runContext, gcpInterface, GcpProxy::transportFactory);
    }

    // The factory builder is a seam so tests can keep a handle on the factory of a failing call.
    static GcpConnection connection(
        RunContext runContext,
        GcpInterface gcpInterface,
        BiFunction<RunContext, GcpProxy.Resolved, GcpProxy.ProxyTransportFactory> transportFactoryBuilder
    ) throws IllegalVariableEvaluationException, IOException {
        List<String> scopes = runContext.render(gcpInterface.getScopes()).asList(String.class);
        var rProxy = GcpProxy.resolve(runContext, gcpInterface.getProxy());
        var transportFactory = rProxy.map(resolved -> transportFactoryBuilder.apply(runContext, resolved)).orElse(null);
        // The caller only gets the factory on success, so it must be closed here on any failure.
        try {
            Optional<String> serviceAccount = renderNonBlank(runContext, gcpInterface.getServiceAccount());
            var rWorkloadIdentityAudience = renderNonBlank(runContext, gcpInterface.getWorkloadIdentityAudience());
            GoogleCredentials sourceCredentials;
            if (gcpInterface.getWorkloadIdentityToken() != null || rWorkloadIdentityAudience.isPresent()) {
                sourceCredentials = workloadIdentityCredentials(runContext, gcpInterface, serviceAccount, rWorkloadIdentityAudience, scopes, transportFactory);
            } else {
                if (gcpInterface.getServiceAccount() != null && serviceAccount.isEmpty()) {
                    runContext.logger().warn("serviceAccount rendered to an empty value, using Application Default Credentials");
                }
                sourceCredentials = sourceCredentials(runContext, serviceAccount, scopes, transportFactory);
            }
            Property<String> projectId = resolveProjectId(gcpInterface, serviceAccount.isPresent(), sourceCredentials);
            var credentials = impersonate(runContext, gcpInterface, sourceCredentials, scopes, transportFactory);
            return new GcpConnection(credentials, projectId, transportFactory, rProxy.orElse(null));
        } catch (IOException | IllegalVariableEvaluationException | RuntimeException e) {
            if (transportFactory != null) {
                try {
                    transportFactory.close();
                } catch (IOException closeException) {
                    e.addSuppressed(closeException);
                }
            }
            throw e;
        }
    }

    /**
     * Treats a blank render as unset, since expressions like {@code "{{ outputs.x.key | default(null) }}"} renders
     * to {@code ""} rather than {@code null} when {@code key} is missing.
     */
    static Optional<String> renderNonBlank(RunContext runContext, Property<String> property)
        throws IllegalVariableEvaluationException {
        if (property == null) {
            return Optional.empty();
        }
        return runContext.render(property).as(String.class).filter(value -> !value.isBlank());
    }

    /**
     * Builds the credentials authenticating as the rendered service account key (or application default
     * credentials when it is absent), with {@code scopes} applied, before any impersonation is layered
     * on top.
     */
    static GoogleCredentials sourceCredentials(RunContext runContext, Optional<String> serviceAccount, List<String> scopes, HttpTransportFactory transportFactory)
        throws IOException {
        GoogleCredentials credentials;

        if (serviceAccount.isPresent()) {
            var byteArrayInputStream = new ByteArrayInputStream(serviceAccount.get().getBytes(StandardCharsets.UTF_8));
            credentials = transportFactory == null
                ? ServiceAccountCredentials.fromStream(byteArrayInputStream)
                : ServiceAccountCredentials.fromStream(byteArrayInputStream, transportFactory);
            var logger = runContext.logger();

            if (logger.isTraceEnabled()) {
                byteArrayInputStream.reset();
                Map<String, String> jsonKey = JacksonMapper.ofJson().readValue(
                    byteArrayInputStream,
                    new TypeReference<>() {
                    }
                );
                if (jsonKey.containsKey("client_email")) {
                    logger.trace(" • Using service account: {}", jsonKey.get("client_email"));
                }
            }
        } else {
            credentials = GoogleCredentials.getApplicationDefault();
            if (transportFactory != null) {
                credentials = withTransport(credentials, transportFactory, runContext.logger());
            }
        }

        if (!scopes.isEmpty()) {
            credentials = credentials.createScoped(scopes);
        }

        return credentials;
    }

    /**
     * Rebuilds a copy of the Application Default Credentials bound to {@code transportFactory}.
     * {@code GoogleCredentials.getApplicationDefault(HttpTransportFactory)} is deliberately not used:
     * it caches the first result for the whole JVM, so the first task to run would fix the transport
     * (and leak its proxy credentials) for every later task. The cached instance is never modified.
     */
    static GoogleCredentials withTransport(GoogleCredentials credentials, HttpTransportFactory transportFactory, Logger logger) {
        return switch (credentials) {
            case ServiceAccountCredentials c -> c.toBuilder().setHttpTransportFactory(transportFactory).build();
            case UserCredentials c -> c.toBuilder().setHttpTransportFactory(transportFactory).build();
            case IdentityPoolCredentials c -> c.toBuilder().setHttpTransportFactory(transportFactory).build();
            case AwsCredentials c -> c.toBuilder().setHttpTransportFactory(transportFactory).build();
            case PluggableAuthCredentials c -> c.toBuilder().setHttpTransportFactory(transportFactory).build();
            case ExternalAccountAuthorizedUserCredentials c -> c.toBuilder().setHttpTransportFactory(transportFactory).build();
            case ImpersonatedCredentials c -> c.toBuilder()
                .setSourceCredentials(withTransport(c.getSourceCredentials(), transportFactory, logger))
                .setHttpTransportFactory(transportFactory)
                .build();
            // The metadata server is never proxied.
            case ComputeEngineCredentials c -> c;
            // Keeps its own transport, which trusts the private CA of the GDC token server.
            case GdchCredentials c -> {
                logger.warn("The proxy is not applied to the token calls of {}.", c.getClass().getSimpleName());
                yield c;
            }
            default -> {
                logger.warn("The proxy is not applied to the token calls of {}.", credentials.getClass().getSimpleName());
                yield credentials;
            }
        };
    }

    /**
     * Builds federated credentials from an OIDC token, which Google STS exchanges for an access token.
     * The first exchange uses the token rendered here; later refreshes render it again, since an
     * {@code oidcToken()} token lives minutes while a task may run for hours.
     */
    static GoogleCredentials workloadIdentityCredentials(
        RunContext runContext,
        GcpInterface gcpInterface,
        Optional<String> serviceAccount,
        Optional<String> rWorkloadIdentityAudience,
        List<String> scopes,
        HttpTransportFactory transportFactory
    ) throws IllegalVariableEvaluationException {
        if (serviceAccount.isPresent()) {
            throw new IllegalArgumentException("Set either serviceAccount or workloadIdentityToken, not both: they are two different ways to obtain the source identity.");
        }
        // Fail rather than fall back to the worker's Application Default Credentials.
        var rToken = renderNonBlank(runContext, gcpInterface.getWorkloadIdentityToken())
            .orElseThrow(() -> new IllegalArgumentException(
                "workloadIdentityToken is not set or rendered to an empty value: check that the workloadIdentityToken expression, e.g. `oidcToken(...)`, returns a token on this instance."
            ));
        var rAudience = rWorkloadIdentityAudience
            .orElseThrow(() -> new IllegalArgumentException("workloadIdentityToken needs workloadIdentityAudience: the resource name of the workload identity pool provider the token was minted for."));

        var firstToken = new AtomicReference<>(rToken);
        var builder = IdentityPoolCredentials.newBuilder()
            .setAudience(rAudience)
            .setSubjectTokenType(WORKLOAD_IDENTITY_SUBJECT_TOKEN_TYPE)
            .setTokenUrl(WORKLOAD_IDENTITY_TOKEN_URL)
            .setSubjectTokenSupplier(context -> {
                var rFirstToken = firstToken.getAndSet(null);
                return rFirstToken != null ? rFirstToken : freshWorkloadIdentityToken(runContext, gcpInterface);
            });
        if (!scopes.isEmpty()) {
            builder.setScopes(scopes);
        }
        if (transportFactory != null) {
            builder.setHttpTransportFactory(transportFactory);
        }
        runContext.logger().trace(" • Using workload identity federation with audience: {}", rAudience);
        return builder.build();
    }

    static String freshWorkloadIdentityToken(RunContext runContext, GcpInterface gcpInterface) throws IOException {
        try {
            return runContext.render(gcpInterface.getWorkloadIdentityToken()).skipCache().as(String.class)
                .filter(value -> !value.isBlank())
                .orElseThrow(() -> new IOException(
                    "workloadIdentityToken rendered to an empty value while refreshing the federated credentials: check that the workloadIdentityToken expression, e.g. `oidcToken(...)`, returns a token on this instance."
                ));
        } catch (IllegalVariableEvaluationException e) {
            throw new IOException("Cannot render workloadIdentityToken while refreshing the federated credentials: " + e.getMessage(), e);
        }
    }

    /**
     * Wraps the source credentials with impersonation when {@code impersonatedServiceAccount} is set,
     * reusing the already-rendered {@code scopes}; returns them unchanged otherwise.
     */
    static GoogleCredentials impersonate(
        RunContext runContext,
        GcpInterface gcpInterface,
        GoogleCredentials sourceCredentials,
        List<String> scopes,
        HttpTransportFactory transportFactory
    ) throws IllegalVariableEvaluationException {
        if (gcpInterface.getImpersonatedServiceAccount() == null) {
            return sourceCredentials;
        }

        var rTargetPrincipal = renderNonBlank(runContext, gcpInterface.getImpersonatedServiceAccount())
            .orElseThrow(() -> new IllegalArgumentException("impersonatedServiceAccount rendered to an empty value"));
        var targetScopes = scopes.isEmpty() ? new ArrayList<String>() : scopes;

        if (transportFactory == null) {
            return ImpersonatedCredentials.create(sourceCredentials, rTargetPrincipal, null, targetScopes, 3600);
        }
        return ImpersonatedCredentials.create(sourceCredentials, rTargetPrincipal, null, targetScopes, 3600, transportFactory);
    }

    /**
     * Resolves the effective GCP project id: the explicitly configured one if present, otherwise the
     * project id carried by {@code credentials} when they are {@link ServiceAccountCredentials}. Pure:
     * never mutates {@code gcpInterface} or {@code credentials}. Callers must pass the
     * pre-impersonation source credentials to get a non-null result when impersonation is configured.
     * <p>
     * Inference from credentials that come from Application Default Credentials (no explicit
     * {@code serviceAccount}) is gated on {@link GcpInterface#inferProjectIdFromApplicationDefault()}:
     * plugin-gcp allows it (its historical behaviour), plugin-ee-gcp does not. An explicit
     * {@code serviceAccount} always allows it. {@code fromExplicitServiceAccount} must reflect the
     * rendered value, so a {@code serviceAccount} expression rendering to blank counts as ADC.
     */
    static Property<String> resolveProjectId(GcpInterface gcpInterface, boolean fromExplicitServiceAccount, GoogleCredentials credentials) {
        if (gcpInterface.getProjectId() != null) {
            return gcpInterface.getProjectId();
        }
        if ((fromExplicitServiceAccount || gcpInterface.inferProjectIdFromApplicationDefault())
            && credentials instanceof ServiceAccountCredentials serviceAccountCredentials
            && serviceAccountCredentials.getProjectId() != null) {
            return Property.ofValue(serviceAccountCredentials.getProjectId());
        }
        return null;
    }
}
