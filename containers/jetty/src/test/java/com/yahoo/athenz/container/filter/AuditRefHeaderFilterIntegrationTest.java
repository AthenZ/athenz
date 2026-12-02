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
package com.yahoo.athenz.container.filter;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.ee10.webapp.WebAppContext;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.glassfish.jersey.server.ResourceConfig;
import org.glassfish.jersey.servlet.ServletContainer;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.stream.Collectors;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertTrue;

/*
 * Sends encoded Y-Audit-Ref values through a real Jetty/EE10 servlet chain and a
 * JAX-RS resource, using the container's webdefault.xml descriptor for the filter
 * mapping, to confirm the decoded justification is what the application receives
 * and that plain header values are still delivered unchanged.
 */

public class AuditRefHeaderFilterIntegrationTest {

    private static final String WEB_DEFAULT_DESCRIPTOR = "conf/etc/webdefault.xml";
    private static final String ENCODED = "UTF-8''justification%20%28%E3%83%86%E3%82%B9%E3%83%88%29";

    private Server server;
    private int port;

    @BeforeClass
    public void startServer() throws Exception {
        assertTrue(new java.io.File(WEB_DEFAULT_DESCRIPTOR).exists(),
                "webdefault.xml must be resolved from the module directory");

        server = new Server(0);

        // the container's descriptor is applied as the webapp default descriptor, so the
        // AuditRefHeaderFilter mapping declared there is the one protecting this context
        java.io.File webappBase = new java.io.File("target/audit-ref-webapp");
        assertTrue(webappBase.isDirectory() || webappBase.mkdirs());
        WebAppContext context = new WebAppContext();
        context.setContextPath("/");
        context.setBaseResourceAsPath(webappBase.toPath());
        context.setDefaultsDescriptor(new java.io.File(WEB_DEFAULT_DESCRIPTOR).getAbsolutePath());

        ResourceConfig config = new ResourceConfig();
        config.register(new AuditRefResource());
        context.addServlet(new ServletHolder(new ServletContainer(config)), "/v1/*");

        ServletHolder rawServlet = new ServletHolder(new RawHeaderServlet());
        context.addServlet(rawServlet, "/raw/*");

        ServletHolder encodingServlet = new ServletHolder(new EncodingHeaderServlet());
        context.addServlet(encodingServlet, "/raw-encoding/*");

        server.setHandler(context);        server.start();
        port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
    }

    @AfterClass
    public void stopServer() throws Exception {
        if (server != null) {
            server.stop();
        }
    }

    @Test
    public void testJaxRsResourceReceivesDecodedAuditRef() throws Exception {
        String body = httpGet("/v1/audit", ENCODED, true);
        assertEquals(body, "justification (テスト)");
    }

    @Test
    public void testJaxRsResourceReceivesPlainAuditRefUnchanged() throws Exception {
        String body = httpGet("/v1/audit", "added using Athenz UI 100% + ok", false);
        assertEquals(body, "added using Athenz UI 100% + ok");
    }

    @Test
    public void testMissingAuditRefPassesThrough() throws Exception {
        String body = httpGet("/v1/audit", null, false);
        assertEquals(body, "missing");
    }

    @Test
    public void testServletReceivesDecodedAuditRef() throws Exception {
        String body = httpGet("/raw", ENCODED, true);
        assertEquals(body, "justification (テスト)");
    }

    @Test
    public void testLegacyLiteralPrefixIsPreservedForJaxRsResource() throws Exception {
        // a legacy client does not opt in, so a value that looks encoded is a
        // literal audit reference and must arrive exactly as sent

        String body = httpGet("/v1/audit", "UTF-8''ticket%2D123", false);
        assertEquals(body, "UTF-8''ticket%2D123");
    }

    @Test
    public void testLegacyLiteralPrefixIsPreservedForServlet() throws Exception {
        String body = httpGet("/raw", "UTF-8''%41", false);
        assertEquals(body, "UTF-8''%41");
    }

    @Test
    public void testEncodingMarkerIsNotVisibleToApplication() throws Exception {
        String body = httpGet("/raw-encoding", ENCODED, true);
        assertEquals(body, "absent");
    }

    private String httpGet(String path, String auditRef, boolean encoded) throws Exception {
        HttpURLConnection connection = (HttpURLConnection) URI
                .create("http://127.0.0.1:" + port + path).toURL().openConnection();
        if (auditRef != null) {
            connection.setRequestProperty(AuditRefHeaderFilter.AUDIT_REF_HEADER, auditRef);
        }
        if (encoded) {
            connection.setRequestProperty(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER,
                    AuditRefHeaderFilter.ENCODING_UTF8);
        }
        try (InputStream in = connection.getInputStream();
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(in, StandardCharsets.UTF_8))) {
            return reader.lines().collect(Collectors.joining("\n"));
        } finally {
            connection.disconnect();
        }
    }

    @Path("/audit")
    public static class AuditRefResource {

        @GET
        @Produces(MediaType.TEXT_PLAIN)
        public Response getAuditRef(@HeaderParam("Y-Audit-Ref") String auditRef) {
            return Response.ok(auditRef == null ? "missing" : auditRef).build();
        }
    }

    public static class RawHeaderServlet extends HttpServlet {

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws java.io.IOException {
            String value = req.getHeader(AuditRefHeaderFilter.AUDIT_REF_HEADER);
            resp.setContentType("text/plain");
            resp.setCharacterEncoding(StandardCharsets.UTF_8.name());
            resp.getWriter().write(value == null ? "missing" : value);
        }
    }

    public static class EncodingHeaderServlet extends HttpServlet {

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws java.io.IOException {
            String value = req.getHeader(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER);
            resp.setContentType("text/plain");
            resp.setCharacterEncoding(StandardCharsets.UTF_8.name());
            resp.getWriter().write(value == null ? "absent" : value);
        }
    }
}
