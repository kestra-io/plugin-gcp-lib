package io.kestra.plugin.gcp.shared;

import java.net.InetSocketAddress;

import io.grpc.HttpConnectProxiedSocketAddress;
import io.grpc.ProxyDetector;

/**
 * gRPC counterpart of {@link GcpProxy}. Kept in its own class because it references gRPC types:
 * loading {@link GcpProxy.Resolved} must not require grpc-api on the classpath.
 */
public final class GcpGrpcProxy {
    private GcpGrpcProxy() {
    }

    /**
     * A {@link ProxyDetector} sending every gRPC channel through the HTTP proxy, except the metadata
     * server. HTTP proxies only: callers must reject {@code SOCKS}.
     */
    public static ProxyDetector detector(GcpProxy.Resolved proxy) {
        var proxyAddress = new InetSocketAddress(proxy.host(), proxy.port());
        if (proxyAddress.isUnresolved()) {
            throw new IllegalArgumentException("The proxy host cannot be resolved (proxy.address): " + proxy.host());
        }

        return target -> {
            if (!(target instanceof InetSocketAddress targetAddress) || GcpProxy.isBypassed(targetAddress.getHostString())) {
                return null;
            }
            return HttpConnectProxiedSocketAddress.newBuilder()
                .setProxyAddress(proxyAddress)
                .setTargetAddress(targetAddress)
                .setUsername(proxy.username())
                .setPassword(proxy.password())
                .build();
        };
    }
}
