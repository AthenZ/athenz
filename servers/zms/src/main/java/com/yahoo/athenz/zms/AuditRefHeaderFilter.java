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

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.ext.Provider;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

@Provider
@PreMatching
public class AuditRefHeaderFilter implements ContainerRequestFilter {

    static final String AUDIT_REF_HEADER = "Y-Audit-Ref";
    static final String UTF8_PREFIX = "UTF-8''";
    private static final int UTF8_PREFIX_LEN = UTF8_PREFIX.length();

    @Override
    public void filter(ContainerRequestContext requestContext) {
        for (Map.Entry<String, List<String>> entry : requestContext.getHeaders().entrySet()) {
            if (!AUDIT_REF_HEADER.equalsIgnoreCase(entry.getKey())) {
                continue;
            }
            List<String> values = entry.getValue();
            if (values == null) {
                continue;
            }
            for (int i = 0; i < values.size(); i++) {
                String raw = values.get(i);
                String decoded = decodeAuditRef(raw);
                if (decoded != null && !decoded.equals(raw)) {
                    values.set(i, decoded);
                }
            }
        }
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
}
