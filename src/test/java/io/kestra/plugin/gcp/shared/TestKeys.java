package io.kestra.plugin.gcp.shared;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import io.kestra.core.serializers.JacksonMapper;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

final class TestKeys {
    static final String ADC_PROJECT_ID = "adc-project";

    private TestKeys() {
    }

    /**
     * Writes a fake key where the Gradle test task points {@code GOOGLE_APPLICATION_CREDENTIALS}, so a
     * test does not depend on another one having written it. Skips outside Gradle.
     */
    static void writeAdcKey() throws Exception {
        var adcPath = System.getenv("GOOGLE_APPLICATION_CREDENTIALS");
        assumeTrue(adcPath != null && adcPath.endsWith("test-adc" + File.separator + "key.json"), "requires the Gradle test task's fake ADC");
        var keyFile = Path.of(adcPath);
        Files.createDirectories(keyFile.getParent());
        Files.writeString(keyFile, serviceAccountJson(ADC_PROJECT_ID, "adc@adc-project.iam.gserviceaccount.com", "https://oauth2.googleapis.com/token"));
    }

    static String serviceAccountJson(String tokenUri) throws Exception {
        return serviceAccountJson("my-project", "test@my-project.iam.gserviceaccount.com", tokenUri);
    }

    static String serviceAccountJson(String projectId, String clientEmail, String tokenUri) throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var encodedKey = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
            .encodeToString(generator.generateKeyPair().getPrivate().getEncoded());

        Map<String, Object> key = new LinkedHashMap<>();
        key.put("type", "service_account");
        key.put("project_id", projectId);
        key.put("private_key_id", "private-key-id");
        key.put("private_key", "-----BEGIN PRIVATE KEY-----\n" + encodedKey + "\n-----END PRIVATE KEY-----\n");
        key.put("client_email", clientEmail);
        key.put("client_id", "client-id");
        key.put("token_uri", tokenUri);
        return JacksonMapper.ofJson().writeValueAsString(key);
    }
}
