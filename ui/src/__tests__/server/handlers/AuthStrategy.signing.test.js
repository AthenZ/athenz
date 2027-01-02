/** @jest-environment node */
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
'use strict';

/* These tests drive the real express/passport middleware over http with the
 * real auth-core library, so every signature is generated and verified. */
jest.unmock('@athenz/auth-core');

const crypto = require('crypto');
const fs = require('fs');
const express = require('express');
const cookieParser = require('cookie-parser');
const cookieSession = require('cookie-session');
const request = require('supertest');
const auth_core = require('@athenz/auth-core');
const config = require('../../../config/config')();

const COOKIE = config.cookieName;
const UI_SERVICE = config.athenzDomainService;
const [UI_DOMAIN, UI_NAME] = UI_SERVICE.split('.');

const newKeyPair = () =>
    crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    });

const uiKeys = newKeyPair();
const zmsKeys = newKeyPair();
const otherKeys = newKeyPair();

const athenzConf = JSON.stringify({
    zmsPublicKeys: [
        {
            id: '0',
            key: auth_core.YBase64.ybase64Encode(
                Buffer.from(zmsKeys.publicKey)
            ),
        },
    ],
});

const now = () => Math.floor(Date.now() / 1000);

function userToken(options = {}, privateKey = zmsKeys.privateKey) {
    const token = new auth_core.PrincipalToken({
        version: 'U1',
        domain: 'user',
        name: 'john',
        keyId: '0',
        authorizedServices: UI_SERVICE,
        ...options,
    });
    token.sign(privateKey);
    return token.getSignedToken();
}

function unsignedServiceToken() {
    return (
        `v=S1;d=${UI_DOMAIN};n=${UI_NAME};h=attacker.example;a=salt` +
        `;t=${now()};e=${now() + 3600};k=${config.authKeyVersion}`
    );
}

// the same checks ZMS runs on the principal token it receives
function zmsAuthenticate(token) {
    const authority = new auth_core.PrincipalAuthority();
    authority.setKeyStore({
        getPublicKey: (domain, service) =>
            ({
                [UI_SERVICE]: uiKeys.publicKey,
                'sys.auth.zms': zmsKeys.publicKey,
            }[domain + '.' + service] || null),
    });
    return authority.authenticate(token, '127.0.0.1', 'GET');
}

function getAuthCookie(res) {
    const prefix = COOKIE + '=';
    const cookie = (res.headers['set-cookie'] || [])
        .filter((value) => value.startsWith(prefix))
        .map((value) => value.substring(prefix.length).split(';')[0])
        .find((value) => value !== '');
    return cookie ? decodeURIComponent(cookie) : null;
}

describe('AuthStrategy token header signing', () => {
    const servers = [];
    let app;

    // one server per app, supertest otherwise opens a new one per request
    const listen = (expressApp) =>
        new Promise((resolve) => {
            const server = expressApp.listen(0, '127.0.0.1', () =>
                resolve(server)
            );
            servers.push(server);
        });

    beforeAll(async () => {
        const files = {
            [`keys/${UI_SERVICE}.pem`]: uiKeys.privateKey,
            [`keys/${UI_SERVICE}_pub.pem`]: uiKeys.publicKey,
        };
        const readFileSync = fs.readFileSync;
        jest.spyOn(fs, 'readFileSync').mockImplementation((path, ...args) => {
            if (files[path]) {
                return files[path];
            }
            if (String(path).endsWith('athenz.conf')) {
                return athenzConf;
            }
            return readFileSync(path, ...args);
        });
        jest.spyOn(console, 'error').mockImplementation(() => {});

        const expressApp = express();
        expressApp.use(cookieParser());
        expressApp.use(cookieSession({ name: 'session', secret: 'unit-test' }));
        require('../../../server/handlers/passportAuth').auth(
            expressApp,
            config,
            {}
        );
        expressApp.get('*', (req, res) =>
            res.status(200).send(req.username || '')
        );
        app = await listen(expressApp);
    });

    afterAll(async () => {
        await Promise.all(
            servers.map((server) => new Promise((done) => server.close(done)))
        );
        jest.restoreAllMocks();
    });

    test('should log the user in with a token issued by ZMS', async () => {
        const token = userToken();
        const login = await request(app).get('/login').set('token', token);
        expect(login.status).toBe(200);

        const signed = getAuthCookie(login);
        expect(signed.startsWith(token + ';bk=' + config.authKeyVersion)).toBe(
            true
        );
        const principal = zmsAuthenticate(signed);
        expect(principal.getDomain()).toBe('user');
        expect(principal.getName()).toBe('john');
        expect(principal.getAuthorizedService()).toBe(UI_SERVICE);

        const home = await request(app)
            .get('/')
            .set('Cookie', `${COOKIE}=${encodeURIComponent(signed)}`);
        expect(home.status).toBe(200);
        expect(home.text).toBe('john');
    });

    test('should ignore case when checking the user domain', async () => {
        const mixedCaseApp = express();
        mixedCaseApp.use(cookieParser());
        require('../../../server/handlers/passportAuth').auth(
            mixedCaseApp,
            { ...config, userDomain: 'User' },
            {}
        );
        mixedCaseApp.get('*', (req, res) => res.sendStatus(200));
        const mixedCaseServer = await listen(mixedCaseApp);

        for (const domain of ['user', 'USER']) {
            const res = await request(mixedCaseServer)
                .get('/login')
                .set('token', userToken({ domain }));
            const principal = zmsAuthenticate(getAuthCookie(res));
            expect(principal.getDomain()).toBe('user');
        }
    });

    test('should name the signing service if token lists several', async () => {
        const res = await request(app)
            .get('/')
            .set(
                'token',
                userToken({ authorizedServices: `${UI_SERVICE},sports.api` })
            );
        expect(res.status).toBe(200);
        const principal = zmsAuthenticate(getAuthCookie(res));
        expect(principal.getAuthorizedService()).toBe(UI_SERVICE);
    });

    test.each(['/login', '/login/any', '/_next/any', '/static/any'])(
        'should not forge a ui service token through %s',
        async (path) => {
            const res = await request(app)
                .get(path)
                .set('token', unsignedServiceToken());
            expect(res.status).toBe(200);

            // the attack: turn the ui signature into the token signature
            const cookie = getAuthCookie(res);
            const forged = (cookie || '').replace(';bs=', ';s=');
            expect(zmsAuthenticate(forged)).toBeNull();
            expect(cookie).toBeNull();
        }
    );

    test.each([
        ['arbitrary data', () => 'any-data'],
        ['a token without signature', () => userToken().split(';s=')[0]],
        [
            'a token with an empty signature',
            () => userToken().split(';s=')[0] + ';s=',
        ],
        [
            'a token not signed by ZMS',
            () => userToken({}, otherKeys.privateKey),
        ],
        ['a token with an unknown key id', () => userToken({ keyId: '9' })],
        [
            'an expired token',
            () =>
                userToken({ issueTime: now() - 7200, expirationWindow: 3600 }),
        ],
        [
            'a service token signed by its own key',
            () =>
                userToken(
                    { version: 'S1', domain: UI_DOMAIN, name: UI_NAME },
                    uiKeys.privateKey
                ),
        ],
        [
            'a token outside of the user domain',
            () => userToken({ domain: 'sports', name: 'api' }),
        ],
        [
            'a token without authorized services',
            () => userToken({ authorizedServices: undefined }),
        ],
        [
            'a token for another service',
            () => userToken({ authorizedServices: 'sports.api' }),
        ],
        [
            'a token with fields appended to its signature',
            () => userToken() + ';n=admin',
        ],
        [
            'a token with authorized services appended to its signature',
            () =>
                userToken({ authorizedServices: undefined }) +
                `;b=${UI_SERVICE}`,
        ],
    ])('should not sign %s', async (name, token) => {
        const login = await request(app).get('/login').set('token', token());
        expect(login.status).toBe(200);
        expect(getAuthCookie(login)).toBeNull();

        const home = await request(app).get('/').set('token', token());
        expect(home.status).toBe(302);
        expect(home.headers.location).toBe(config.loginPath);
        expect(getAuthCookie(home)).toBeNull();
    });
});
