package io.quarkusdroneshop.yata.infrastructure.engine;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkusdroneshop.yata.model.EngineResult;
import io.quarkusdroneshop.yata.model.Status;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EngineTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static List<Status> statuses(EngineResult r) {
        return r.checks().stream().map(c -> c.status()).toList();
    }

    @Test
    void trivyKeepsNoSecretValues() throws IOException {
        var report = JSON.readTree("""
                {"ArtifactName":"x.tar","Metadata":{"OS":{"Family":"alpine","Name":"3.1","EOSL":true}},
                 "Results":[{"Target":"app/conf","Vulnerabilities":[
                   {"VulnerabilityID":"CVE-1","PkgName":"a","InstalledVersion":"1","Severity":"CRITICAL"}],
                  "Secrets":[{"RuleID":"private-key","Severity":"HIGH","StartLine":3,"Match":"SECRETVALUE",
                   "Code":{"Lines":[{"Content":"SECRETVALUE"}]}}]}]}""");
        EngineResult r = Trivy.parse(report, "app", "local", "2026-12-30T00:00:00Z", "1", null);
        assertEquals(List.of(Status.FAILED, Status.FAILED, Status.FAILED), statuses(r));
        assertEquals(3, r.findings().size());
        assertTrue(!JSON.writeValueAsString(r).contains("SECRETVALUE"));
    }

    @Test
    void trivyUnexpectedOutputIsError() throws IOException {
        EngineResult r = Trivy.parse(JSON.readTree("{}"), "app", "local", "2026-12-30T00:00:00Z", "1", null);
        assertEquals(List.of(Status.ERROR, Status.ERROR, Status.ERROR), statuses(r));
    }

    /** 形は stackrox の roxctl/image/scan/testdata に合わせた。 */
    @Test
    void rhacsImport() throws IOException {
        var scan = JSON.readTree("""
                {"result":{"summary":{"LOW":0,"MODERATE":0,"IMPORTANT":1,"CRITICAL":0,"TOTAL-VULNERABILITIES":1,
                 "TOTAL-COMPONENTS":1},"vulnerabilities":[{"cveId":"CVE-1","cveSeverity":"IMPORTANT",
                 "componentName":"apt","componentVersion":"1.0","componentFixedVersion":"1.1"}]}}""");
        EngineResult r = Rhacs.parse(scan, "app", "sha256:aa", "official", "2026-12-30T00:00:00Z", null);
        assertEquals(List.of(Status.FAILED, Status.NOT_RUN, Status.NOT_RUN), statuses(r));
        assertEquals("HIGH", r.findings().get(0).severity());
        assertThrows(IllegalArgumentException.class, () -> Rhacs.parse(JSON.readTree("{}"), "app", null, "local",
                "2026-12-30T00:00:00Z", null));
    }

    @Test
    void cosignDistinguishesUnsignedFromFailure(@TempDir Path dir) throws IOException {
        String image = "registry.example/app@sha256:aa";
        Path key = dir.resolve("cosign.pub");
        assertEquals(List.of(Status.PASSED), statuses(Cosign.verify(fake(dir, "exit 0"), "app", image, key, true, "local")));
        assertEquals(List.of(Status.FAILED), statuses(Cosign.verify(
                fake(dir, "echo 'Error: no signatures found' >&2; exit 1"), "app", image, key, true, "local")));
        assertEquals(List.of(Status.FAILED), statuses(Cosign.verify(fake(dir,
                "echo 'Error: no matching attestations: failed to verify signature' >&2; exit 1"), "app", image, key,
                true, "local")));
        assertThrows(IllegalArgumentException.class,
                () -> Cosign.verify("cosign", "app", image, key, false, "official"));
        assertEquals(List.of(Status.ERROR),
                statuses(Cosign.verify(fake(dir, "echo timeout >&2; exit 1"), "app", image, key, true, "local")));
        assertEquals(List.of(Status.ERROR),
                statuses(Cosign.verify(dir.resolve("none").toString(), "app", image, key, true, "local")));
        assertThrows(IllegalArgumentException.class,
                () -> Cosign.verify("cosign", "app", "registry.example/app:latest", key, true, "local"));
    }

    private static String fake(Path dir, String body) throws IOException {
        Path script = Files.createTempFile(dir, "cosign", ".sh");
        Files.writeString(script, "#!/bin/sh\n" + body + "\n");
        Files.setPosixFilePermissions(script, PosixFilePermissions.fromString("rwx------"));
        return script.toString();
    }
}
