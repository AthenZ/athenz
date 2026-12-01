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

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/*
 * The Y-Audit-Ref (style) header carries the audit justification supplied by the
 * caller. HTTP header values are restricted to US-ASCII, and some clients - the
 * Athenz UI in particular - strip characters above U+00FF from them. Such clients
 * send the justification encoded per RFC 8187 (UTF-8''<percent-encoded value>).
 *
 * This filter decodes the encoded form before the request reaches the JAX-RS
 * resource, so the justification is available to the application in its original
 * UTF-8 form. Values without the encoding prefix, and values that fail strict
 * decoding, are passed through unchanged, so existing plain ASCII clients keep
 * sending and reading the literal header value.
 */

public class AuditRefHeaderFilter implements Filter {

    static final String AUDIT_REF_HEADER = "Y-Audit-Ref";
    static final String UTF8_PREFIX = "UTF-8''";
    private static final int UTF8_PREFIX_LEN = UTF8_PREFIX.length();

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        // no configuration required
    }

    @Override
    public void destroy() {
        // no resources to release
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        if (request instanceof HttpServletRequest) {
            HttpServletRequest httpRequest = (HttpServletRequest) request;
            if (httpRequest.getHeader(AUDIT_REF_HEADER) == null) {
                chain.doFilter(request, response);
            } else {
                chain.doFilter(new AuditRefRequest(httpRequest), response);
            }
            return;
        }

        chain.doFilter(request, response);
    }

    static boolean isAuditRefHeader(final String name) {
        return name != null && AUDIT_REF_HEADER.equalsIgnoreCase(name);
    }

    static String decodeAuditRef(final String value) {
        if (value == null || value.length() < UTF8_PREFIX_LEN
                || !value.regionMatches(true, 0, UTF8_PREFIX, 0, UTF8_PREFIX_LEN)) {
            return value;
        }
        // only values that actually carry percent escapes are treated as encoded, so a
        // literal justification that happens to start with "UTF-8''" keeps its meaning

        byte[] bytes = percentDecodeToBytes(value.substring(UTF8_PREFIX_LEN));
        if (bytes == null) {
            return value;
        }
        try {
            String decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
            return containsDisallowedControlChar(decoded) ? value : decoded;
        } catch (CharacterCodingException ex) {
            return value;
        }
    }

    private static byte[] percentDecodeToBytes(final String encoded) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(encoded.length());
        boolean escaped = false;
        for (int i = 0; i < encoded.length(); i++) {
            char ch = encoded.charAt(i);
            if (ch == '%') {
                if (i + 2 >= encoded.length()) {
                    return null;
                }
                int hi = Character.digit(encoded.charAt(i + 1), 16);
                int lo = Character.digit(encoded.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) {
                    return null;
                }
                out.write((hi << 4) | lo);
                escaped = true;
                i += 2;
            } else if (ch > 0x7F) {
                return null;
            } else {
                out.write(ch);
            }
        }
        return escaped ? out.toByteArray() : null;
    }

    private static boolean containsDisallowedControlChar(final String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if ((ch < 0x20 && ch != '\t') || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }

    /*
     * Exposes the decoded audit justification to the application while every
     * other header is served exactly as received.
     */

    static class AuditRefRequest extends HttpServletRequestWrapper {

        AuditRefRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getHeader(String name) {
            String value = super.getHeader(name);
            return isAuditRefHeader(name) ? decodeAuditRef(value) : value;
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            Enumeration<String> values = super.getHeaders(name);
            if (!isAuditRefHeader(name) || values == null) {
                return values;
            }
            List<String> decoded = new ArrayList<>();
            while (values.hasMoreElements()) {
                decoded.add(decodeAuditRef(values.nextElement()));
            }
            return Collections.enumeration(decoded);
        }
    }
}
