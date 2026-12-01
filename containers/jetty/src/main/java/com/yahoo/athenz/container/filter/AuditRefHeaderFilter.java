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
 * The Y-Audit-Ref header carries the audit justification supplied by the caller.
 * HTTP header values are restricted to US-ASCII, and some clients - the Athenz UI
 * in particular - strip characters above U+00FF from them. Such clients can send
 * the justification as RFC 8187 UTF-8''<percent-encoded value> and say so with the
 * Y-Audit-Ref-Encoding header set to utf-8, so the server knows the value is
 * encoded rather than looking for a prefix.
 *
 * This filter decodes an opted-in value before the request reaches the JAX-RS
 * resource, so the justification is available to the application in its original
 * UTF-8 form. Requests that do not opt in are left completely alone, so a literal
 * justification of any shape - including one that happens to look like an encoded
 * value - keeps its exact meaning for existing clients. Values that opt in but
 * fail strict decoding are also passed through unchanged.
 */

public class AuditRefHeaderFilter implements Filter {

    static final String AUDIT_REF_HEADER = "Y-Audit-Ref";
    static final String AUDIT_REF_ENCODING_HEADER = "Y-Audit-Ref-Encoding";
    static final String UTF8_PREFIX = "UTF-8''";
    static final String ENCODING_UTF8 = "utf-8";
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
            if (!isEncoded(httpRequest)) {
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

    static boolean isAuditRefEncodingHeader(final String name) {
        return name != null && AUDIT_REF_ENCODING_HEADER.equalsIgnoreCase(name);
    }

    /*
     * The value is only treated as encoded when the caller opted in, i.e. sent the
     * encoding marker with a value we implement.
     */

    static boolean isEncoded(final HttpServletRequest request) {
        String encoding = request.getHeader(AUDIT_REF_ENCODING_HEADER);
        return encoding != null && ENCODING_UTF8.equalsIgnoreCase(encoding.trim())
                && request.getHeader(AUDIT_REF_HEADER) != null;
    }

    static String decodeAuditRef(final String value) {
        if (value == null || value.length() < UTF8_PREFIX_LEN
                || !value.regionMatches(true, 0, UTF8_PREFIX, 0, UTF8_PREFIX_LEN)) {
            return value;
        }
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
                i += 2;
            } else if (ch > 0x7F) {
                return null;
            } else {
                out.write(ch);
            }
        }
        return out.toByteArray();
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
     * Exposes the decoded audit justification to the application, hides the
     * encoding marker it was transported with, and serves every other header
     * exactly as received.
     */

    static class AuditRefRequest extends HttpServletRequestWrapper {

        AuditRefRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getHeader(String name) {
            if (isAuditRefEncodingHeader(name)) {
                return null;
            }
            String value = super.getHeader(name);
            return isAuditRefHeader(name) ? decodeAuditRef(value) : value;
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if (isAuditRefEncodingHeader(name)) {
                return Collections.emptyEnumeration();
            }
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

        @Override
        public Enumeration<String> getHeaderNames() {
            Enumeration<String> names = super.getHeaderNames();
            if (names == null) {
                return null;
            }
            List<String> visible = new ArrayList<>();
            while (names.hasMoreElements()) {
                String name = names.nextElement();
                if (!isAuditRefEncodingHeader(name)) {
                    visible.add(name);
                }
            }
            return Collections.enumeration(visible);
        }
    }
}
