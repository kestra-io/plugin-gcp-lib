package io.kestra.plugin.gcp.shared;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import com.google.api.client.http.HttpTransport;
import com.google.api.client.http.LowLevelHttpRequest;
import com.google.api.client.http.LowLevelHttpResponse;
import com.google.api.client.http.apache.v2.ApacheHttpTransport;
import com.google.api.client.util.StreamingContent;

import org.apache.http.Header;
import org.apache.http.HttpEntity;
import org.apache.http.HttpResponse;
import org.apache.http.client.HttpClient;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.HttpEntityEnclosingRequestBase;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.entity.AbstractHttpEntity;

/** Drops the EmptyContent gax-httpjson attaches to GET/HEAD/DELETE/OPTIONS/TRACE, which ApacheHttpTransport rejects. */
final class BodySafeHttpTransport extends HttpTransport {
    private static final Set<String> BODILESS_METHODS = Set.of("GET", "HEAD", "DELETE", "OPTIONS", "TRACE");

    private final ApacheHttpTransport delegate;

    BodySafeHttpTransport(ApacheHttpTransport delegate) {
        this.delegate = delegate;
    }

    @Override
    protected LowLevelHttpRequest buildRequest(String method, String url) {
        return new Request(delegate.getHttpClient(), method, URI.create(url));
    }

    @Override
    public boolean supportsMethod(String method) {
        return true;
    }

    @Override
    public void shutdown() throws IOException {
        delegate.shutdown();
    }

    private static final class Request extends LowLevelHttpRequest {
        private final HttpClient client;
        private final String method;
        private final URI uri;
        private final List<String[]> headers = new ArrayList<>();
        private int connectTimeout = -1;
        private int readTimeout = -1;

        Request(HttpClient client, String method, URI uri) {
            this.client = client;
            this.method = method;
            this.uri = uri;
        }

        @Override
        public void addHeader(String name, String value) {
            headers.add(new String[]{name, value});
        }

        @Override
        public void setTimeout(int connectTimeout, int readTimeout) {
            this.connectTimeout = connectTimeout;
            this.readTimeout = readTimeout;
        }

        @Override
        public LowLevelHttpResponse execute() throws IOException {
            var content = getStreamingContent();
            var bodiless = BODILESS_METHODS.contains(method);
            var sendEntity = content != null && !(bodiless && getContentLength() == 0);

            HttpRequestBase request = sendEntity || !bodiless ? new HttpEntityEnclosingRequestBase() {
                @Override
                public String getMethod() {
                    return method;
                }
            } : new HttpRequestBase() {
                @Override
                public String getMethod() {
                    return method;
                }
            };
            request.setURI(uri);
            headers.forEach(header -> request.addHeader(header[0], header[1]));
            // Like the upstream request, the URI is sent as built: Google resource names carry encoded characters.
            request.setConfig(RequestConfig.custom()
                .setRedirectsEnabled(false)
                .setNormalizeUri(false)
                .setStaleConnectionCheckEnabled(false)
                .setConnectTimeout(connectTimeout)
                .setSocketTimeout(readTimeout)
                .build());

            if (sendEntity) {
                var entity = new StreamingEntity(getContentLength(), content);
                entity.setContentEncoding(getContentEncoding());
                entity.setContentType(getContentType());
                if (getContentLength() == -1) {
                    entity.setChunked(true);
                }
                ((HttpEntityEnclosingRequestBase) request).setEntity(entity);
            }
            return new Response(request, client.execute(request));
        }
    }

    // Not repeatable: a body is streamed once, so a challenged request cannot be replayed.
    private static final class StreamingEntity extends AbstractHttpEntity {
        private final long contentLength;
        private final StreamingContent content;

        StreamingEntity(long contentLength, StreamingContent content) {
            this.contentLength = contentLength;
            this.content = content;
        }

        @Override
        public InputStream getContent() {
            throw new UnsupportedOperationException();
        }

        @Override
        public long getContentLength() {
            return contentLength;
        }

        @Override
        public boolean isRepeatable() {
            return false;
        }

        @Override
        public boolean isStreaming() {
            return true;
        }

        @Override
        public void writeTo(OutputStream out) throws IOException {
            if (contentLength != 0) {
                content.writeTo(out);
            }
        }
    }

    private static final class Response extends LowLevelHttpResponse {
        private final HttpRequestBase request;
        private final HttpResponse response;
        private final HttpEntity entity;
        private final Header[] allHeaders;

        Response(HttpRequestBase request, HttpResponse response) {
            this.request = request;
            this.response = response;
            this.entity = response.getEntity();
            this.allHeaders = response.getAllHeaders();
        }

        @Override
        public InputStream getContent() throws IOException {
            return entity == null ? null : entity.getContent();
        }

        @Override
        public String getContentEncoding() {
            var header = entity == null ? null : entity.getContentEncoding();
            return header == null ? null : header.getValue();
        }

        @Override
        public long getContentLength() {
            return entity == null ? -1 : entity.getContentLength();
        }

        @Override
        public String getContentType() {
            var header = entity == null ? null : entity.getContentType();
            return header == null ? null : header.getValue();
        }

        @Override
        public String getStatusLine() {
            return response.getStatusLine().toString();
        }

        @Override
        public int getStatusCode() {
            return response.getStatusLine().getStatusCode();
        }

        @Override
        public String getReasonPhrase() {
            return response.getStatusLine().getReasonPhrase();
        }

        @Override
        public int getHeaderCount() {
            return allHeaders.length;
        }

        @Override
        public String getHeaderName(int index) {
            return allHeaders[index].getName();
        }

        @Override
        public String getHeaderValue(int index) {
            return allHeaders[index].getValue();
        }

        @Override
        public void disconnect() {
            request.abort();
        }
    }
}
