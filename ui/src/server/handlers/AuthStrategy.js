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
const passport = require('passport-strategy');
const util = require('util');
const auth_core = require('@athenz/auth-core');
const PublicKeyStore = require('./PublicKeyStore');
const authority = new auth_core.PrincipalAuthority();
authority.setKeyStore(PublicKeyStore);
const q = require('querystring');
const fs = require('fs');
const debug = require('debug')('AthenzUI:server:strategies:AuthStrategy');

const ZMS_DOMAIN = 'sys.auth';
const ZMS_SERVICE = 'zms';
const TOKEN_ALLOWED_OFFSET = 300;

// Nothing is allowed to follow the ZMS signature. Fields after it are not
// covered by that signature, so they can't be trusted.
const SIGNED_TOKEN_REGEX = /^(?:(?!;s=).)+;s=[A-Za-z0-9._-]+$/;

/**
 * Sign the user token as its authorized service. The token header is supplied
 * by the client and our signature on it is made with the UI service key. The
 * token must be a valid user token that ZMS has issued for the UI service,
 * otherwise anyone could get their own data signed by that key.
 *
 * @param {String} signedToken user token as returned by ZMS
 * @param {Object} options userDomain, service, authKey and keyVersion
 * @returns {String|undefined} signed token, undefined if token is not valid
 */
function signUserToken(signedToken, options) {
    if (!SIGNED_TOKEN_REGEX.test(signedToken)) {
        console.error('Failed to sign user token, invalid token format');
        return undefined;
    }

    try {
        const token = new auth_core.PrincipalToken(signedToken);
        if (
            token.getDomain().toLowerCase() !== options.userDomain.toLowerCase()
        ) {
            console.error('Failed to sign user token, not a user token');
            return undefined;
        }

        // always the ZMS key, regardless of what the token asks for
        const zmsPublicKey = PublicKeyStore.getPublicKey(
            ZMS_DOMAIN,
            ZMS_SERVICE,
            token.getKeyId()
        );
        if (!token.validate(zmsPublicKey, TOKEN_ALLOWED_OFFSET, false)) {
            console.error('Failed to sign user token, validation failure');
            return undefined;
        }

        // throws if the token was not issued for our service
        token.signForAuthorizedService(
            options.service,
            options.keyVersion,
            options.authKey
        );
        return token.getSignedToken();
    } catch (err) {
        console.error('Failed to sign user token, %s', err.message);
        return undefined;
    }
}

/**
 * `Strategy` constructor.
 *
 * @param expressApp
 * @param config
 * @param secrets
 * @param timeout
 * @api public
 */
function Strategy(expressApp, config, secrets) {
    // initial set up with config
    passport.Strategy.call(this);
    this.name = 'ui-auth';

    // Typically key is serviceFQN (ex: athenz.ui)
    const key = 'keys/' + config.athenzDomainService + '.pem';
    this.service = config.athenzDomainService;
    this.keyVersion = config.authKeyVersion;
    this.authKey = fs.readFileSync(key, 'utf8');
    this.cookieName = config.cookieName;
    this.loginPath = config.loginPath;
    this.userDomain = config.userDomain;
    this.user = config.user;
    this.cookieMaxAge = config.cookieMaxAge;
    this.authHeader = config.authHeader;

    debug('[Startup] done configuring AuthStrategy');
}

/**
 * Inherit from `passport.Strategy`.
 */
util.inherits(Strategy, passport.Strategy);

/**
 * Authenticate request after coming back from Okta Validator
 *
 * @param {Object} req
 * @param {Object} options
 * @api protected
 */
Strategy.prototype.authenticate = function (req, options) {
    // check for the cookie first for auth secure cookie, if found set the
    // auth service token
    if (req.cookies[this.cookieName]) {
        req.authSvcToken = req.cookies[this.cookieName];
    } else if (req.headers.token && req.headers.token !== 'undefined') {
        if (this.authKey) {
            req.authSvcToken = signUserToken(req.headers.token, {
                userDomain: this.userDomain,
                service: this.service,
                authKey: this.authKey,
                keyVersion: this.keyVersion,
            });
        } else {
            console.error('Failed to sign user token, authKey not found');
        }
    }

    if (req.originalUrl.startsWith(this.loginPath)) {
        req.clearCookie = true;
    } else if (
        !req.originalUrl.startsWith('/_next') &&
        !req.originalUrl.startsWith('/static')
    ) {
        // Authenticate user with auth_core
        const principal = authority.authenticate(
            req.authSvcToken,
            req.ip,
            req.method
        );
        if (!principal) {
            debug('Principal not found. Redirecting to login');
            return this.redirect && this.redirect(this.loginPath);
        }

        req.username =
            principal.getName() && principal.getName() !== 'undefined'
                ? principal.getName()
                : this.user;
        req.user = {
            userDomain: this.userDomain + '.' + req.username,
            login: req.username,
        };
        req.session.shortId = req.username;
    }

    req.authHeader = this.authHeader;

    this.success && this.success();
};

/**
 * Register a function used to configure the strategy.
 * not being used
 *
 * @api public
 * @param identifier
 * @param done
 */
Strategy.prototype.configure = function (identifier, done) {
    done();
};

module.exports = Strategy;
