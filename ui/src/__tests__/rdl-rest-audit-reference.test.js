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
jest.mock('axios');
const axios = require('axios');
const { validateHeaderValue } = require('http');
const rdlRest = require('../rdl-rest');

describe('audit reference headers', () => {
    const client = rdlRest({
        apiHost: 'http://localhost/zms/v1',
        rdl: require('../config/zms.json'),
    })({ headers: {}, originalUrl: '/', query: {} });

    afterEach(() => jest.resetAllMocks());

    const request = async (api, method, params) => {
        axios.request.mockResolvedValue({ status: 200, data: {} });
        await new Promise((resolve, reject) =>
            api[method](params, (err) => (err ? reject(err) : resolve()))
        );
        return axios.request.mock.calls[0][0];
    };

    const send = (
        auditRef,
        method = 'putMembership',
        collection = { roleName: 'readers' }
    ) =>
        request(client, method, {
            domainName: 'example',
            ...collection,
            memberName: 'user.reader',
            auditRef,
            membership: { memberName: 'user.reader' },
        });

    it.each([
        '承認テスト',
        '권한 승인',
        '权限审批',
        'révision',
        '承認 + 100% 🚀',
    ])(
        'sends %s as an ASCII-safe, explicitly encoded header',
        async (reference) => {
            const { headers, data } = await send(reference);
            expect(headers['y-audit-ref-encoding']).toBe('base64');
            expect(() =>
                validateHeaderValue('Y-Audit-Ref', headers['y-audit-ref'])
            ).not.toThrow();
            expect(
                Buffer.from(headers['y-audit-ref'], 'base64').toString('utf8')
            ).toBe(reference);
            expect(data).toEqual({ memberName: 'user.reader' });
        }
    );

    it.each(['test', '100% approved + OK', '%E6%89%BF', 'dGVzdA=='])(
        'preserves the legacy ASCII reference %s',
        async (reference) => {
            const { headers } = await send(reference);
            expect(headers['y-audit-ref']).toBe(reference);
            expect(headers['y-audit-ref-encoding']).toBeUndefined();
        }
    );

    it.each([
        ['putMembershipDecision', { roleName: 'readers' }],
        ['putGroupMembershipDecision', { groupName: 'readers' }],
    ])(
        'encodes the reference for %s approval requests',
        async (method, collection) => {
            const { headers, url } = await send(
                '承認テスト',
                method,
                collection
            );
            expect(headers['y-audit-ref-encoding']).toBe('base64');
            expect(
                Buffer.from(headers['y-audit-ref'], 'base64').toString('utf8')
            ).toBe('承認テスト');
            expect(url).toMatch(/\/decision$/);
        }
    );

    it.each(['', undefined])(
        'keeps an absent or empty reference optional',
        async (reference) => {
            const { headers } = await send(reference);
            expect(headers['y-audit-ref']).toBeUndefined();
            expect(headers['y-audit-ref-encoding']).toBeUndefined();
        }
    );

    it('does not encode resource owner or other headers', async () => {
        const parts = client._normalizeParts(
            {
                method: 'PUT',
                path: '/domain/example',
                inputs: [{ name: 'owner', header: 'Athenz-Resource-Owner' }],
            },
            { owner: '日本語' }
        );
        expect(parts.headers['athenz-resource-owner']).toBe('日本語');
        expect(parts.headers['y-audit-ref-encoding']).toBeUndefined();
    });

    it.each([
        ['ums', 'deleteProfile', { profileName: 'profile' }],
        ['msd', 'deleteTransportPolicy', { serviceName: 'api', id: '123' }],
    ])(
        'keeps the existing %s audit header format',
        async (name, method, params) => {
            const api = rdlRest({
                apiHost: 'http://localhost',
                rdl: require(`../config/${name}.json`),
            })();
            const { headers } = await request(api, method, {
                domainName: 'example',
                auditRef: 'révision',
                ...params,
            });
            expect(headers['y-audit-ref']).toBe('révision');
            expect(headers['y-audit-ref-encoding']).toBeUndefined();
        }
    );
});
