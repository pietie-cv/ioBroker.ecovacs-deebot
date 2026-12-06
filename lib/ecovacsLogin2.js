'use strict';

/**
 * Adds the Ecovacs app's current ("login2") login flow to the EcovacsAPI class
 * of the ecovacs-deebot library.
 *
 * Background: since ~2026-11-28 the Ecovacs cloud answers the legacy
 * `v1 user/login` (MD5 password) with code 1013 ("Please update to the latest
 * version"), and the device verification that used to follow
 * (`user/sendEmailVerifyCode` with `EMAIL_VERIFY_DEVICE`) is refused with
 * `0003 Parameter error`. The current app logs in like this instead:
 *
 *   1. `v2 user/login2` with the account and the plain password, both
 *      RSA-encrypted with the key from `common/getConfig`.
 *      → `loginResult: 'SUCCESS'` with `uid` + `accessToken`, or
 *      → `loginResult: 'HIGH_RISK'` with a `riskTicket` (unknown client device).
 *   2. On HIGH_RISK: `v1 user/sendEmailVerifyCode` with
 *      `verifyType: 'EMAIL_LOGIN_RISK_CHECK'` → returns a `verifyId`.
 *   3. `v2 user/loginByRiskVerify` with `riskTicket`, `verifyId` and the e-mailed
 *      code → `uid` + `accessToken`.
 *
 * Steps after that (getAuthCode, loginByItToken) are unchanged. Ported from
 * DeebotUniverse/client.py PR #1920. China (`user/loginCheckMobile`) and the
 * yeedi auth domain keep using the legacy login of the library.
 *
 * The library is unmaintained, so the flow is patched onto its prototype
 * instead of waiting for an upstream release.
 */

const url = require('url');
const axios = require('axios').default;
const libConstants = require('ecovacs-deebot/library/constants');

// App version the login2 endpoints are known to work with (current Ecovacs Home app).
const LOGIN2_APP_VERSION = '3.16.1';
const LOGIN2_PATH = 'user/login2';
const LOGIN_BY_RISK_VERIFY_PATH = 'user/loginByRiskVerify';
const SEND_EMAIL_PATH = 'user/sendEmailVerifyCode';

/**
 * @param {Function} EcovacsAPI - the EcovacsAPI class of the ecovacs-deebot library
 * @param {{DeviceVerificationRequired: Function, AuthError: Function}} errors - the library's error classes
 * @returns {boolean} whether the class was patched
 */
function applyLogin2(EcovacsAPI, errors) {
    const proto = EcovacsAPI && EcovacsAPI.prototype;
    if (!proto || proto.connectWithPassword) {
        return false; // nothing to patch or already applied
    }
    // Only patch the real library class (relies on these internals of
    // ecovacs-deebot >= 1.0.0-alpha.24), not a stand-in (e.g. a test mock).
    const required = ['connect', 'requestDeviceVerificationCode', 'verifyDevice', 'loginWithAccountToken',
        'encryptAccount', 'getMetaObject', 'getRequestMetadata', 'buildQueryList', 'getPortalPath', 'handleAuthResponse'];
    if (!required.every((name) => typeof proto[name] === 'function') || typeof EcovacsAPI.md5 !== 'function') {
        return false;
    }
    const { DeviceVerificationRequired, AuthError } = errors;
    const originalConnect = proto.connect;
    const originalRequestCode = proto.requestDeviceVerificationCode;
    const originalVerifyDevice = proto.verifyDevice;

    /**
     * Whether this instance can use login2 (not for China / yeedi).
     * @returns {boolean}
     */
    proto.supportsLogin2 = function () {
        return this.country !== 'CN' && this.authDomain !== libConstants.AUTH_DOMAIN_YD;
    };

    /**
     * Log in with the plain password. Uses login2 where supported, otherwise the
     * library's legacy MD5 login.
     * @param {string} accountId - e-mail or Ecovacs ID
     * @param {string} password - the plain password
     * @returns {Promise<string>} `'ready'`
     * @throws {DeviceVerificationRequired} when Ecovacs wants an e-mailed code (HIGH_RISK)
     */
    proto.connectWithPassword = async function (accountId, password) {
        if (!accountId) {
            throw new Error('No account ID provided');
        }
        if (!this.supportsLogin2()) {
            return originalConnect.call(this, accountId, EcovacsAPI.md5(password));
        }
        this.account = accountId;
        // Kept (in memory only) so a token-refresh fallback can log in again.
        this._login2Password = password;
        this._riskTicket = null;
        this._riskVerifyId = null;

        const data = await this.callPrivateApi(LOGIN2_PATH, {
            'encryptAccount': await this.encryptAccount(accountId),
            'encryptPwd': await this.encryptAccount(password)
        }, 'v2');
        if (!data || typeof data !== 'object') {
            throw new AuthError('Invalid login2 response');
        }
        if (data.loginResult === 'HIGH_RISK' && typeof data.riskTicket === 'string') {
            this._riskTicket = data.riskTicket;
            throw new DeviceVerificationRequired(`Login verification required (${data.loginRiskScene || 'HIGH_RISK'})`);
        }
        if (data.loginResult !== 'SUCCESS' || !data.uid || !data.accessToken) {
            throw new AuthError(`Login rejected (${data.loginResult})`);
        }
        return this.loginWithAccountToken(data.uid, data.accessToken);
    };

    /**
     * Remember the plain password (in memory only) without logging in, e.g.
     * before `restoreAccountSession()`, so that the token-refresh fallback can
     * still use login2 if the cloud later rejects the session.
     * @param {string} password - the plain password
     */
    proto.setLogin2Password = function (password) {
        this._login2Password = password || null;
    };

    /**
     * The library's token refresh falls back to `connect(accountId, passwordHash)`
     * when the account session is rejected. After a login2 login that legacy
     * login no longer works, so route it to login2 with the remembered password.
     */
    proto.connect = function (accountId, passwordHash) {
        if (this._login2Password && this.supportsLogin2()) {
            return this.connectWithPassword(accountId, this._login2Password);
        }
        return originalConnect.call(this, accountId, passwordHash);
    };

    proto.requestDeviceVerificationCode = async function () {
        if (!this._riskTicket) {
            return originalRequestCode.call(this);
        }
        const data = await this.callPrivateApi(SEND_EMAIL_PATH, {
            'encryptEmail': await this.encryptAccount(this.account),
            'verifyType': 'EMAIL_LOGIN_RISK_CHECK',
            'supportChar': 'N',
            'isForce': 'N'
        }, 'v1');
        if (!data || typeof data.verifyId !== 'string') {
            throw new AuthError('Unexpected sendEmailVerifyCode response (missing verifyId)');
        }
        this._riskVerifyId = data.verifyId;
    };

    proto.verifyDevice = async function (code) {
        if (!this._riskTicket) {
            return originalVerifyDevice.call(this, code);
        }
        if (!this._riskVerifyId) {
            throw new Error('No verification code requested yet - call requestDeviceVerificationCode() first');
        }
        const data = await this.callPrivateApi(LOGIN_BY_RISK_VERIFY_PATH, {
            'riskTicket': this._riskTicket,
            'encryptEmail': await this.encryptAccount(this.account),
            'verifyId': this._riskVerifyId,
            'verifyCode': String(code).trim()
        }, 'v2');
        if (!data || !data.uid || !data.accessToken) {
            throw new AuthError('Unexpected loginByRiskVerify response (missing uid or accessToken)');
        }
        this._riskTicket = null;
        this._riskVerifyId = null;
        return this.loginWithAccountToken(data.uid, data.accessToken);
    };

    /**
     * Meta object (URL path segments) for the login2-related endpoints.
     * @returns {Object}
     */
    proto.getLogin2MetaObject = function () {
        return {
            ...this.getMetaObject(),
            'country': this.country.toLowerCase(),
            'appVersion': LOGIN2_APP_VERSION
        };
    };

    /**
     * Call a signed private auth API endpoint (`/{apiVersion}/private/...`).
     * Also used for `common/getConfig`, so the public key is fetched with the
     * same meta as the login itself.
     * @param {string} endpoint - e.g. `user/login2`
     * @param {Object} params - endpoint parameters (before signing)
     * @param {'v1'|'v2'} apiVersion
     * @returns {Promise<any>} the response `data`
     */
    proto.callPrivateApi = async function (endpoint, params, apiVersion) {
        const meta = this.getLogin2MetaObject();
        const requestParams = { ...params, ...this.getRequestMetadata() };
        const authSignParams = { ...meta, ...requestParams };
        const authAppkey = libConstants.AUTH_USERLOGIN_AUTH_APPKEY;
        const authSecret = libConstants.AUTH_USERLOGIN_SECRET;
        const query = this.buildQueryList(requestParams, authSignParams, authAppkey, authSecret);

        let portalPath = this.getPortalPath(endpoint);
        if (apiVersion !== 'v1') {
            portalPath = portalPath.replace('/v1/private/', `/${apiVersion}/private/`);
        }
        const portalUrl = new url.URL(formatString(portalPath + '/' + endpoint, meta));
        const res = await axios.get(portalUrl.href, { params: new url.URLSearchParams(query) });
        return this.handleAuthResponse(res.data);
    };
    return true;
}

function formatString(str, values) {
    return str.replace(/{(\w+)}/g, (match, key) => (key in values ? values[key] : match));
}

module.exports = { applyLogin2, LOGIN2_APP_VERSION };
