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

import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.testng.annotations.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertSame;
import static org.testng.Assert.assertTrue;

public class AuditRefHeaderFilterTest {

    private static final String ENCODED_JAPANESE = "UTF-8''%E3%83%86%E3%82%B9%E3%83%88";

    /*
     * A request that opted in: the encoding marker plus whatever audit ref value.
     */

    private static HttpServletRequest optedInRequest(final String auditRefValue) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(anyString())).thenAnswer(invocation -> {
            String name = invocation.getArgument(0);
            if (AuditRefHeaderFilter.isAuditRefHeader(name)) {
                return auditRefValue;
            }
            if (AuditRefHeaderFilter.isAuditRefEncodingHeader(name)) {
                return AuditRefHeaderFilter.ENCODING_UTF8;
            }
            return "Authorization".equals(name) ? "Bearer token" : null;
        });
        return request;
    }

    /*
     * A legacy request: no encoding marker, so nothing may be decoded.
     */

    private static HttpServletRequest legacyRequest(final String auditRefValue) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(anyString())).thenAnswer(invocation -> {
            String name = invocation.getArgument(0);
            if (AuditRefHeaderFilter.isAuditRefHeader(name)) {
                return auditRefValue;
            }
            return "Authorization".equals(name) ? "Bearer token" : null;
        });
        return request;
    }

    @Test
    public void testDecodeAuditRefUnchangedValues() {
        assertNull(AuditRefHeaderFilter.decodeAuditRef(null));
        assertEquals(AuditRefHeaderFilter.decodeAuditRef(""), "");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8"), "UTF-8");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("added using Athenz UI"),
                "added using Athenz UI");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("100% done + ok"),
                "100% done + ok");
    }

    @Test
    public void testDecodeAuditRefUtf8Values() {
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef(
                        "UTF-8''justification%20%28%E3%83%86%E3%82%B9%E3%83%88%29%20%E5%AE%9F%E8%A1%8C"),
                "justification (テスト) 実行");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef(ENCODED_JAPANESE), "テスト");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''%E5%AE%A1%E6%89%B9%E9%80%9A%E8%BF%87"),
                "审批通过");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''caf%C3%A9"), "café");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''%F0%9F%91%8D"), "👍");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("utf-8''%E3%83%86%E3%82%B9%E3%83%88"),
                "テスト");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''UTF-8%27%27hello"), "UTF-8''hello");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''a+b"), "a+b");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''a%2Bb"), "a+b");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''"), "");
        assertEquals(AuditRefHeaderFilter.decodeAuditRef("UTF-8''a%09b"), "a\tb");
    }

    @Test
    public void testDecodeAuditRefInvalidInputsFallBack() {
        String[] invalidValues = new String[] {
                "UTF-8''abc%",
                "UTF-8''abc%2",
                "UTF-8''abc%ZZ",
                "UTF-8''abc%2Z",
                "UTF-8''\u00e9",
                "UTF-8''%FF%FE",
                "UTF-8''foo%0D%0Abar",
                "UTF-8''foo%00bar",
                "UTF-8''foo%7Fbar"
        };
        for (String invalid : invalidValues) {
            assertEquals(AuditRefHeaderFilter.decodeAuditRef(invalid), invalid);
        }
    }

    @Test
    public void testIsAuditRefHeader() {
        assertTrue(AuditRefHeaderFilter.isAuditRefHeader("Y-Audit-Ref"));
        assertTrue(AuditRefHeaderFilter.isAuditRefHeader("y-audit-ref"));
        assertTrue(AuditRefHeaderFilter.isAuditRefHeader("Y-AUDIT-REF"));
        assertFalse(AuditRefHeaderFilter.isAuditRefHeader("Y-Audit-Ref-Other"));
        assertFalse(AuditRefHeaderFilter.isAuditRefHeader("Authorization"));
        assertFalse(AuditRefHeaderFilter.isAuditRefHeader(null));
    }

    @Test
    public void testIsAuditRefEncodingHeader() {
        assertTrue(AuditRefHeaderFilter.isAuditRefEncodingHeader("Y-Audit-Ref-Encoding"));
        assertTrue(AuditRefHeaderFilter.isAuditRefEncodingHeader("y-audit-ref-encoding"));
        assertFalse(AuditRefHeaderFilter.isAuditRefEncodingHeader("Y-Audit-Ref"));
        assertFalse(AuditRefHeaderFilter.isAuditRefEncodingHeader(null));
    }

    @Test
    public void testOptedInRequestIsDecoded() throws Exception {
        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(optedInRequest(ENCODED_JAPANESE),
                mock(ServletResponse.class), chain);

        assertTrue(chain.invoked);
        HttpServletRequest wrapped = (HttpServletRequest) chain.request;
        assertEquals(wrapped.getHeader("y-audit-ref"), "テスト");
        assertEquals(wrapped.getHeader("Y-Audit-Ref"), "テスト");
        assertEquals(wrapped.getHeader("Authorization"), "Bearer token");
        assertNull(wrapped.getHeader("Y-Audit-Ref-Missing"));
    }

    @Test
    public void testLegacyLiteralPrefixIsNotDecoded() throws Exception {
        // clients that never opted in keep sending the exact value, even when it
        // looks like an encoded one and contains valid percent escapes

        String[] literalValues = new String[] {
                "UTF-8''ticket%2D123",
                "UTF-8''%41",
                "UTF-8''literal",
                "UTF-8''",
                ENCODED_JAPANESE
        };
        for (String literal : literalValues) {
            HttpServletRequest request = legacyRequest(literal);
            FilterTestChain chain = new FilterTestChain();
            new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);

            // not opted in, so the request is handed over untouched
            assertSame(chain.request, request);
            assertEquals(((HttpServletRequest) chain.request)
                    .getHeader(AuditRefHeaderFilter.AUDIT_REF_HEADER), literal);
        }
    }

    @Test
    public void testLegacyRequestIsNotWrapped() throws Exception {
        HttpServletRequest request = legacyRequest("UTF-8''%41");

        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);

        assertSame(chain.request, request);
    }

    @Test
    public void testMarkerWithoutAuditRefIsNotWrapped() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER))
                .thenReturn(AuditRefHeaderFilter.ENCODING_UTF8);
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_HEADER)).thenReturn(null);

        assertFalse(AuditRefHeaderFilter.isEncoded(request));

        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);
        assertSame(chain.request, request);
    }

    @Test
    public void testUnsupportedEncodingMarkerIsIgnored() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER)).thenReturn("base64");
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_HEADER)).thenReturn(ENCODED_JAPANESE);

        assertFalse(AuditRefHeaderFilter.isEncoded(request));

        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);
        assertSame(chain.request, request);
    }

    @Test
    public void testEncodingMarkerIsCaseInsensitiveAndTrimmed() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER)).thenReturn("  UTF-8 ");
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_HEADER)).thenReturn(ENCODED_JAPANESE);

        assertTrue(AuditRefHeaderFilter.isEncoded(request));
    }

    @Test
    public void testFilterDecodesAllAuditRefHeaderValues() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER))
                .thenReturn(AuditRefHeaderFilter.ENCODING_UTF8);
        when(request.getHeader(AuditRefHeaderFilter.AUDIT_REF_HEADER)).thenReturn(ENCODED_JAPANESE);
        when(request.getHeaders(AuditRefHeaderFilter.AUDIT_REF_HEADER)).thenReturn(
                Collections.enumeration(List.of(ENCODED_JAPANESE, "plain ascii")));
        when(request.getHeaders("Authorization")).thenReturn(Collections.enumeration(List.of("a")));

        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);

        HttpServletRequest wrapped = (HttpServletRequest) chain.request;
        List<String> auditRefValues = new ArrayList<>();
        wrapped.getHeaders("Y-Audit-Ref").asIterator().forEachRemaining(auditRefValues::add);
        assertEquals(auditRefValues, List.of("テスト", "plain ascii"));

        List<String> authValues = new ArrayList<>();
        wrapped.getHeaders("Authorization").asIterator().forEachRemaining(authValues::add);
        assertEquals(authValues, List.of("a"));

        assertNull(wrapped.getHeaders("X-Missing"));
    }

    @Test
    public void testEncodingMarkerIsHiddenFromApplication() throws Exception {
        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(optedInRequest(ENCODED_JAPANESE),
                mock(ServletResponse.class), chain);

        HttpServletRequest wrapped = (HttpServletRequest) chain.request;
        assertNull(wrapped.getHeader(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER));
        List<String> encodingValues = new ArrayList<>();
        wrapped.getHeaders(AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER)
                .asIterator().forEachRemaining(encodingValues::add);
        assertTrue(encodingValues.isEmpty());
    }

    @Test
    public void testEncodingMarkerRemovedFromHeaderNames() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader(anyString())).thenAnswer(invocation -> {
            String name = invocation.getArgument(0);
            if (AuditRefHeaderFilter.isAuditRefHeader(name)) {
                return ENCODED_JAPANESE;
            }
            if (AuditRefHeaderFilter.isAuditRefEncodingHeader(name)) {
                return AuditRefHeaderFilter.ENCODING_UTF8;
            }
            return null;
        });
        when(request.getHeaderNames()).thenReturn(Collections.enumeration(List.of(
                AuditRefHeaderFilter.AUDIT_REF_HEADER,
                AuditRefHeaderFilter.AUDIT_REF_ENCODING_HEADER,
                "Authorization")));

        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);

        HttpServletRequest wrapped = (HttpServletRequest) chain.request;
        List<String> names = new ArrayList<>();
        wrapped.getHeaderNames().asIterator().forEachRemaining(names::add);
        assertEquals(names, List.of(AuditRefHeaderFilter.AUDIT_REF_HEADER, "Authorization"));
    }

    @Test
    public void testFilterPassesThroughNonHttpRequest() throws Exception {
        ServletRequest request = mock(ServletRequest.class);

        FilterTestChain chain = new FilterTestChain();
        new AuditRefHeaderFilter().doFilter(request, mock(ServletResponse.class), chain);

        assertSame(chain.request, request);
    }

    @Test
    public void testFilterNullHeadersEnumeration() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeaders("/audit")).thenReturn(null);

        AuditRefHeaderFilter.AuditRefRequest wrapper = new AuditRefHeaderFilter.AuditRefRequest(request);
        assertNull(wrapper.getHeaders("/audit"));
    }

    @Test
    public void testNullHeaderNames() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeaderNames()).thenReturn(null);

        AuditRefHeaderFilter.AuditRefRequest wrapper = new AuditRefHeaderFilter.AuditRefRequest(request);
        assertNull(wrapper.getHeaderNames());
    }

    @Test
    public void testLifecycleMethods() throws Exception {
        AuditRefHeaderFilter filter = new AuditRefHeaderFilter();
        filter.init(mock(FilterConfig.class));
        filter.destroy();
    }

    @Test
    public void testRegisteredInWebDefaultDescriptor() throws Exception {
        String descriptor = new String(
                java.nio.file.Files.readAllBytes(java.nio.file.Path.of("conf/etc/webdefault.xml")),
                java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(descriptor.contains(
                "<filter-class>com.yahoo.athenz.container.filter.AuditRefHeaderFilter</filter-class>"));
    }

    private static class FilterTestChain implements jakarta.servlet.FilterChain {

        private boolean invoked;
        private ServletRequest request;

        @Override
        public void doFilter(ServletRequest request, ServletResponse response) {
            this.invoked = true;
            this.request = request;
        }
    }
}
