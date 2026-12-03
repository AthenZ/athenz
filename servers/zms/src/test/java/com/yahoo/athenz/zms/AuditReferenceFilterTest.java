/*
 * Copyright The Athenz Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.yahoo.athenz.zms;

import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.glassfish.jersey.internal.MapPropertiesDelegate;
import org.glassfish.jersey.server.ApplicationHandler;
import org.glassfish.jersey.server.ContainerRequest;
import org.glassfish.jersey.server.ContainerResponse;
import org.glassfish.jersey.server.ResourceConfig;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import static org.testng.Assert.*;

public class AuditReferenceFilterTest {

    private ContainerRequest request() {
        return new ContainerRequest(URI.create("http://localhost/"), URI.create("http://localhost/audit"),
                "POST", null, new MapPropertiesDelegate());
    }

    private String encode(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    @DataProvider(name = "references")
    public Object[][] references() {
        return new Object[][] {
            {"承認テスト"}, {"권한 승인"}, {"权限审批"}, {"révision"},
            {"承認 + 100% %E6%89%BF"}, {"𠮷田さんの申請"}, {"re\u0301vision"}, {"test"}, {""}
        };
    }

    @Test(dataProvider = "references")
    public void testDecode(String reference) {
        ContainerRequest request = request();
        request.header(AuditReferenceFilter.AUDIT_REF, encode(reference));
        request.header(AuditReferenceFilter.AUDIT_REF_ENCODING, "BASE64");
        new AuditReferenceFilter().filter(request);
        assertNull(request.getAbortResponse());
        assertEquals(request.getHeaderString(AuditReferenceFilter.AUDIT_REF), reference);
        assertNull(request.getHeaderString(AuditReferenceFilter.AUDIT_REF_ENCODING));
    }

    @DataProvider(name = "legacyReferences")
    public Object[][] legacyReferences() {
        return new Object[][] {{"test"}, {"révision"}, {"100% approved + OK"}, {"%E6%89%BF"}, {"dGVzdA=="}, {""}, {null}};
    }

    @Test(dataProvider = "legacyReferences")
    public void testPreserveLegacyReference(String reference) {
        ContainerRequest request = request();
        if (reference != null) {
            request.header(AuditReferenceFilter.AUDIT_REF, reference);
        }
        new AuditReferenceFilter().filter(request);
        assertNull(request.getAbortResponse());
        assertEquals(request.getHeaderString(AuditReferenceFilter.AUDIT_REF), reference);
    }

    @DataProvider(name = "invalidReferences")
    public Object[][] invalidReferences() {
        return new Object[][] {
            {null, "base64"}, {"test", "unknown"}, {"test", ""},
            {"%%%", "base64"}, {"Y Q==", "base64"}, {"A", "base64"},
            {"/w==", "base64"}, {"wK8=", "base64"}, {"7aCA", "base64"},
            {encode("承認\r\nforged"), "base64"}, {encode("nul\u0000"), "base64"},
            {encode("tab\t"), "base64"}, {encode("del\u007f"), "base64"},
            {encode("control\u0085"), "base64"}
        };
    }

    @Test(dataProvider = "invalidReferences")
    public void testRejectInvalidEncoding(String reference, String encoding) {
        ContainerRequest request = request();
        if (reference != null) {
            request.header(AuditReferenceFilter.AUDIT_REF, reference);
        }
        request.header(AuditReferenceFilter.AUDIT_REF_ENCODING, encoding);
        new AuditReferenceFilter().filter(request);
        assertRejected(request.getAbortResponse());
    }

    @Test
    public void testRejectDuplicateReferences() {
        ContainerRequest request = request();
        request.header(AuditReferenceFilter.AUDIT_REF, encode("承認"));
        request.header(AuditReferenceFilter.AUDIT_REF, encode("other"));
        request.header(AuditReferenceFilter.AUDIT_REF_ENCODING, "base64");
        new AuditReferenceFilter().filter(request);
        assertRejected(request.getAbortResponse());
    }

    @Test
    public void testRejectDuplicateEncodings() {
        ContainerRequest request = request();
        request.header(AuditReferenceFilter.AUDIT_REF, encode("承認"));
        request.header(AuditReferenceFilter.AUDIT_REF_ENCODING, "base64");
        request.header(AuditReferenceFilter.AUDIT_REF_ENCODING, "base64");
        new AuditReferenceFilter().filter(request);
        assertRejected(request.getAbortResponse());
    }

    @Test
    public void testImmutableConnectorHeaderList() {
        ContainerRequest request = request();
        request.getHeaders().put(AuditReferenceFilter.AUDIT_REF, List.of(encode("承認")));
        request.getHeaders().put(AuditReferenceFilter.AUDIT_REF_ENCODING, List.of("base64"));
        new AuditReferenceFilter().filter(request);
        assertNull(request.getAbortResponse());
        assertEquals(request.getHeaderString(AuditReferenceFilter.AUDIT_REF), "承認");
    }

    private void assertRejected(Response response) {
        assertNotNull(response);
        assertEquals(response.getStatus(), 400);
        assertEquals(response.getMediaType(), MediaType.APPLICATION_JSON_TYPE);
        ResourceError error = (ResourceError) response.getEntity();
        assertEquals(error.code, 400);
        assertEquals(error.message, "Invalid encoded audit reference");
    }

    @Path("/audit")
    public static class AuditResource {
        @POST
        public String audit(@HeaderParam("Y-Audit-Ref") String reference) {
            return reference;
        }
    }

    @Test
    public void testDecodeBeforeResourceInjection() throws Exception {
        ApplicationHandler application = new ApplicationHandler(
                new ResourceConfig(AuditReferenceFilter.class, AuditResource.class));
        ContainerRequest request = request();
        request.header("y-audit-ref", encode("承認テスト + 100%"));
        request.header("y-audit-ref-encoding", "base64");
        ContainerResponse response = application.apply(request).get();
        assertEquals(response.getStatus(), 200);
        assertEquals(response.getEntity(), "承認テスト + 100%");
    }

    @Test
    public void testInvalidEncodingDoesNotReachResource() throws Exception {
        ApplicationHandler application = new ApplicationHandler(
                new ResourceConfig(AuditReferenceFilter.class, AuditResource.class));
        ContainerRequest request = request();
        request.header("y-audit-ref", "%%%");
        request.header("y-audit-ref-encoding", "base64");
        ContainerResponse response = application.apply(request).get();
        assertEquals(response.getStatus(), 400);
        assertEquals(((ResourceError) response.getEntity()).message, "Invalid encoded audit reference");
    }
}
