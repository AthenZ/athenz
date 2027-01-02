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

import org.mockito.Mockito;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.mockito.Mockito.when;
import static org.testng.Assert.*;

/**
 * Verifies the user token and domain apis with the LDAP authority configured
 * against a directory server that accepts unauthenticated binds
 */
public class ZMSLDAPAuthorityTest {

    private static final String LDAP_PROP_HOSTNAME = "athenz.auth.ldap.hostname";
    private static final String LDAP_PROP_PORT = "athenz.auth.ldap.port";
    private static final String LDAP_PROP_BASE_DN = "athenz.auth.ldap.base_dn";

    private static final String BASE_DN = "dc=example,dc=com";
    private static final String ADMIN_USER = "testadminuser";
    private static final String ADMIN_PASSWORD = "admin-secret";
    private static final String ADMIN_DN = "cn=" + ADMIN_USER + "," + BASE_DN;

    private final ZMSTestInitializer zmsTestInitializer = new ZMSTestInitializer();
    private String savedAuthorityClasses;
    private LdapServer ldapServer;
    private ZMSImpl zms;

    @BeforeClass
    public void startMemoryMySQL() {
        zmsTestInitializer.startMemoryMySQL();
    }

    @AfterClass
    public void stopMemoryMySQL() {
        zmsTestInitializer.stopMemoryMySQL();
    }

    @BeforeMethod
    public void setUp() throws Exception {
        zmsTestInitializer.setUp();
        zms = zmsTestInitializer.getZms();
        zmsTestInitializer.loadServerPublicKeys(zms);

        ldapServer = new LdapServer(Map.of(ADMIN_DN, ADMIN_PASSWORD));
        System.setProperty(LDAP_PROP_HOSTNAME, "127.0.0.1");
        System.setProperty(LDAP_PROP_PORT, Integer.toString(ldapServer.getPort()));
        System.setProperty(LDAP_PROP_BASE_DN, BASE_DN);

        savedAuthorityClasses = System.setProperty(ZMSConsts.ZMS_PROP_AUTHORITY_CLASSES,
                "com.yahoo.athenz.auth.impl.PrincipalAuthority,com.yahoo.athenz.auth.impl.LDAPAuthority");
        zms.loadAuthorities();
        zms.setAuthorityKeyStore();
    }

    @AfterMethod(alwaysRun = true)
    public void shutDown() throws Exception {
        if (savedAuthorityClasses == null) {
            System.clearProperty(ZMSConsts.ZMS_PROP_AUTHORITY_CLASSES);
        } else {
            System.setProperty(ZMSConsts.ZMS_PROP_AUTHORITY_CLASSES, savedAuthorityClasses);
        }
        System.clearProperty(LDAP_PROP_HOSTNAME);
        System.clearProperty(LDAP_PROP_PORT);
        System.clearProperty(LDAP_PROP_BASE_DN);
        if (ldapServer != null) {
            ldapServer.close();
        }
        zmsTestInitializer.shutDown();
    }

    private ResourceContext newContext(final String headerName, final String headerValue, final String method,
            final String apiName) {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn(ZMSTestInitializer.MOCKCLIENTADDR);
        when(request.isSecure()).thenReturn(true);
        when(request.getRequestURI()).thenReturn("/zms/v1/request");
        when(request.getMethod()).thenReturn(method);
        when(request.getHeader(headerName)).thenReturn(headerValue);
        return zms.newResourceContext(Mockito.mock(ServletContext.class), request,
                Mockito.mock(HttpServletResponse.class), apiName);
    }

    // same steps as the GET /user/{userName}/token resource

    private String getUserToken(final String username, final String password) {
        final String creds = "Basic " + Base64.getEncoder().encodeToString(
                (username + ":" + password).getBytes(StandardCharsets.UTF_8));
        ResourceContext ctx = newContext("Authorization", creds, "GET", "getUserToken");
        ctx.authenticate();
        return zms.getUserToken(ctx, username, null, null).getToken();
    }

    // same steps as the POST /domain resource

    private Domain createTopLevelDomain(final String userToken, final String domainName) {
        ResourceContext ctx = newContext("Athenz-Principal-Auth", userToken, "POST", "postTopLevelDomain");
        ctx.authorize("create", "sys.auth:domain", null);
        TopLevelDomain domain = zmsTestInitializer.createTopLevelDomainObject(domainName,
                "ldap test domain", "testOrg", "user.user1");
        return zms.postTopLevelDomain(ctx, zmsTestInitializer.getAuditRef(), null, domain);
    }

    @Test
    public void testValidPassword() {
        final String userToken = getUserToken(ADMIN_USER, ADMIN_PASSWORD);
        assertNotNull(userToken);
        assertEquals(ldapServer.getBindNames(), List.of(ADMIN_DN));

        final String domainName = "ldap-valid-password";
        assertEquals(createTopLevelDomain(userToken, domainName).getName(), domainName);
        zms.dbService.executeDeleteDomain(newContext("none", null, "DELETE", "deleteTopLevelDomain"),
                domainName, zmsTestInitializer.getAuditRef(), "unittest");
    }

    @Test
    public void testInvalidPassword() {
        ResourceException ex = expectThrows(ResourceException.class, () -> getUserToken(ADMIN_USER, "wrong"));
        assertEquals(ex.getCode(), ResourceException.UNAUTHORIZED);
        assertEquals(ldapServer.getBindNames(), List.of(ADMIN_DN));
    }

    @DataProvider
    public Object[][] emptyPasswordUsers() {
        return new Object[][] {{ADMIN_USER}, {"unknown-user"}};
    }

    @Test(dataProvider = "emptyPasswordUsers")
    public void testEmptyPassword(final String username) {
        ResourceException ex = expectThrows(ResourceException.class, () -> getUserToken(username, ""));
        assertEquals(ex.getCode(), ResourceException.UNAUTHORIZED);

        // the request must be rejected without asking the directory server

        assertTrue(ldapServer.getBindNames().isEmpty());
    }

    /**
     * Minimal directory server that only supports simple binds. As allowed by
     * RFC 4513, section 5.1.2, a bind with an empty password returns success.
     */
    private static class LdapServer implements Closeable {

        private static final int TAG_BIND_REQUEST = 0x60;
        private static final byte RESULT_SUCCESS = 0;
        private static final byte RESULT_INVALID_CREDENTIALS = 49;

        private final Map<String, String> users;
        private final List<String> bindNames = new CopyOnWriteArrayList<>();
        private final ServerSocket serverSocket;

        LdapServer(Map<String, String> users) throws IOException {
            this.users = users;
            serverSocket = new ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"));
            Thread thread = new Thread(this::run, "test-ldap-server");
            thread.setDaemon(true);
            thread.start();
        }

        int getPort() {
            return serverSocket.getLocalPort();
        }

        List<String> getBindNames() {
            return bindNames;
        }

        @Override
        public void close() throws IOException {
            serverSocket.close();
        }

        private void run() {
            while (!serverSocket.isClosed()) {
                try (Socket socket = serverSocket.accept()) {
                    socket.setSoTimeout(10000);
                    handleConnection(socket);
                } catch (IOException ignored) {
                    // client disconnected or the server was closed
                }
            }
        }

        private void handleConnection(Socket socket) throws IOException {
            DataInputStream input = new DataInputStream(socket.getInputStream());
            while (input.read() != -1) {
                int length = input.readUnsignedByte();
                if (length > 127) {
                    int lengthBytes = length & 0x7f;
                    length = 0;
                    for (int i = 0; i < lengthBytes; i++) {
                        length = (length << 8) | input.readUnsignedByte();
                    }
                }
                byte[] data = new byte[length];
                input.readFully(data);

                ByteBuffer message = ByteBuffer.wrap(data);
                byte[] messageId = readElement(message);
                if ((message.get(message.position()) & 0xff) != TAG_BIND_REQUEST) {
                    return;
                }
                ByteBuffer bindRequest = ByteBuffer.wrap(readElement(message));
                readElement(bindRequest); // protocol version
                final String name = new String(readElement(bindRequest), StandardCharsets.UTF_8);
                final String password = new String(readElement(bindRequest), StandardCharsets.UTF_8);
                bindNames.add(name);

                boolean success = password.isEmpty() || password.equals(users.get(name));
                socket.getOutputStream().write(bindResponse(messageId,
                        success ? RESULT_SUCCESS : RESULT_INVALID_CREDENTIALS));
            }
        }

        private static byte[] readElement(ByteBuffer buffer) {
            buffer.get(); // tag
            int length = buffer.get() & 0xff;
            if (length > 127) {
                int lengthBytes = length & 0x7f;
                length = 0;
                for (int i = 0; i < lengthBytes; i++) {
                    length = (length << 8) | (buffer.get() & 0xff);
                }
            }
            byte[] value = new byte[length];
            buffer.get(value);
            return value;
        }

        private static byte[] bindResponse(byte[] messageId, byte resultCode) {
            return ByteBuffer.allocate(13 + messageId.length)
                    .put((byte) 0x30).put((byte) (11 + messageId.length))
                    .put((byte) 0x02).put((byte) messageId.length).put(messageId)
                    .put((byte) 0x61).put((byte) 7)
                    .put(new byte[] {0x0a, 1, resultCode, 0x04, 0, 0x04, 0})
                    .array();
        }
    }
}
