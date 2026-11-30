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
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.mockito.Mockito;
import org.testng.annotations.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.testng.Assert.*;

public class AuditRefHeaderFilterTest {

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
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''%E3%83%86%E3%82%B9%E3%83%88"),
                "テスト");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''%E5%AE%A1%E6%89%B9%E9%80%9A%E8%BF%87"),
                "审批通过");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''caf%C3%A9"),
                "café");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''%F0%9F%91%8D"),
                "👍");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("utf-8''%E3%83%86%E3%82%B9%E3%83%88"),
                "テスト");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''UTF-8%27%27hello"),
                "UTF-8''hello");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''a+b"),
                "a+b");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''"),
                "");
        assertEquals(
                AuditRefHeaderFilter.decodeAuditRef("UTF-8''a%09b"),
                "a\tb");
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
    public void testFilterDecodesHeaderCaseInsensitively() {
        AuditRefHeaderFilter filter = new AuditRefHeaderFilter();
        MultivaluedMap<String, String> headers = new MultivaluedHashMap<>();
        headers.add("X-Other", "UTF-8''%E3%83%86%E3%82%B9%E3%83%88");
        headers.add("y-audit-ref", "UTF-8''%E3%83%86%E3%82%B9%E3%83%88");

        ContainerRequestContext ctx = Mockito.mock(ContainerRequestContext.class);
        Mockito.when(ctx.getHeaders()).thenReturn(headers);

        filter.filter(ctx);

        assertEquals(headers.getFirst("X-Other"), "UTF-8''%E3%83%86%E3%82%B9%E3%83%88");
        assertEquals(headers.getFirst("y-audit-ref"), "テスト");
    }

    @Test
    public void testFilterHandlesNullAndMixedValues() {
        AuditRefHeaderFilter filter = new AuditRefHeaderFilter();
        MultivaluedMap<String, String> headers = Mockito.mock(MultivaluedMap.class);
        Map<String, List<String>> entries = new LinkedHashMap<>();
        entries.put("X-Unrelated", Collections.singletonList("val"));
        entries.put("Y-Audit-Ref-Null", null);
        entries.put("Y-Audit-Ref", null);

        List<String> mixedValues = new ArrayList<>();
        mixedValues.add(null);
        mixedValues.add("plain ascii");
        mixedValues.add("UTF-8''%E3%83%86%E3%82%B9%E3%83%88");

        MultivaluedMap<String, String> mixedHeaders = new MultivaluedHashMap<>();
        mixedHeaders.put("Y-Audit-Ref", mixedValues);

        ContainerRequestContext nullListCtx = Mockito.mock(ContainerRequestContext.class);
        Mockito.when(headers.entrySet()).thenReturn(entries.entrySet());
        Mockito.when(nullListCtx.getHeaders()).thenReturn(headers);
        filter.filter(nullListCtx);

        ContainerRequestContext mixedCtx = Mockito.mock(ContainerRequestContext.class);
        Mockito.when(mixedCtx.getHeaders()).thenReturn(mixedHeaders);
        filter.filter(mixedCtx);

        assertNull(mixedValues.get(0));
        assertEquals(mixedValues.get(1), "plain ascii");
        assertEquals(mixedValues.get(2), "テスト");
    }
}
