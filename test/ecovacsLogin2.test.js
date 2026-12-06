'use strict';

const { expect } = require('chai');
const { describe, it, beforeEach, afterEach } = require('mocha');
const sinon = require('sinon');
const crypto = require('crypto');
const axios = require('axios').default;
const ecovacsDeebot = require('ecovacs-deebot');
const { applyLogin2, LOGIN2_APP_VERSION } = require('../lib/ecovacsLogin2');

const { EcovacsAPI, DeviceVerificationRequired, AuthError } = /** @type {any} */ (ecovacsDeebot);
applyLogin2(EcovacsAPI, /** @type {any} */ (ecovacsDeebot));

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');
const KEY = '1520391301804';
const SECRET = '6c319b2a5cd3e66e39159c2e28f2fce9';
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
const publicKeyB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const decrypt = (b64) => crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(b64, 'base64')).toString();

/** Parse a captured axios.get call into its URL parts and query params. */
function parseCall(call) {
    const href = call.args[0];
    const params = Object.fromEntries(call.args[1].params);
    const path = new URL(href).pathname.split('/');
    // /{v}/private/{country}/{lang}/{deviceId}/{appCode}/{appVersion}/{channel}/{deviceType}/{endpoint...}
    const meta = {
        country: path[3], lang: path[4], deviceId: path[5], appCode: path[6],
        appVersion: path[7], channel: path[8], deviceType: path[9]
    };
    return { href, host: new URL(href).host, apiVersion: path[1], endpoint: path.slice(10).join('/'), meta, params };
}

/** Independent re-implementation of the signature (as deebot-client does it). */
function expectedSign(meta, params) {
    const signData = { ...meta, ...params };
    delete signData.authSign;
    delete signData.authAppkey;
    return md5(KEY + Object.keys(signData).sort().map((k) => k + '=' + signData[k]).join('') + SECRET);
}

const ok = (data) => ({ data: { code: '0000', msg: 'ok', data } });

describe('lib/ecovacsLogin2', () => {
    let api;
    let get;

    beforeEach(() => {
        api = new EcovacsAPI('0123456789abcdef0123456789abcdef', 'be', 'eu');
        api.verificationPublicKey = publicKeyB64; // skip common/getConfig
        api.completeLogin = sinon.stub().resolves('ready');
        get = sinon.stub(axios, 'get');
    });

    afterEach(() => {
        sinon.restore();
    });

    it('logs in via v2 user/login2 with encrypted account/password and a valid signature', async () => {
        get.resolves(ok({ loginResult: 'SUCCESS', uid: 'uid-1', accessToken: 'token-1' }));

        const result = await api.connectWithPassword('me@example.com', 'secret pw');

        expect(result).to.equal('ready');
        expect(get.calledOnce).to.be.true;
        const c = parseCall(get.firstCall);
        expect(c.host).to.equal('gl-be-api.ecovacs.com');
        expect(c.apiVersion).to.equal('v2');
        expect(c.endpoint).to.equal('user/login2');
        expect(c.meta).to.include({ country: 'be', appCode: 'global_e', appVersion: LOGIN2_APP_VERSION, deviceType: '1' });
        expect(decrypt(c.params.encryptAccount)).to.equal('me@example.com');
        expect(decrypt(c.params.encryptPwd)).to.equal('secret pw');
        expect(c.params).to.not.have.property('password');
        expect(c.params.authAppkey).to.equal(KEY);
        expect(c.params.authSign).to.equal(expectedSign(c.meta, c.params));
        expect(api.accountUid).to.equal('uid-1');
        expect(api.completeLogin.calledOnceWith('token-1')).to.be.true;
    });

    it('handles HIGH_RISK with an e-mailed code via EMAIL_LOGIN_RISK_CHECK and loginByRiskVerify', async () => {
        get.onCall(0).resolves(ok({ loginResult: 'HIGH_RISK', riskTicket: 'ticket-1', loginRiskScene: 'NEW_DEVICE' }));
        get.onCall(1).resolves(ok({ verifyId: 'verify-1' }));
        get.onCall(2).resolves(ok({ uid: 'uid-2', accessToken: 'token-2' }));

        let error;
        try {
            await api.connectWithPassword('me@example.com', 'pw');
        } catch (e) {
            error = e;
        }
        expect(error).to.be.instanceOf(DeviceVerificationRequired);

        await api.requestDeviceVerificationCode();
        const send = parseCall(get.secondCall);
        expect(send.apiVersion).to.equal('v1');
        expect(send.endpoint).to.equal('user/sendEmailVerifyCode');
        expect(send.params.verifyType).to.equal('EMAIL_LOGIN_RISK_CHECK');
        expect(decrypt(send.params.encryptEmail)).to.equal('me@example.com');
        expect(send.params.authSign).to.equal(expectedSign(send.meta, send.params));

        const result = await api.verifyDevice(' 123456 ');
        expect(result).to.equal('ready');
        const verify = parseCall(get.thirdCall);
        expect(verify.apiVersion).to.equal('v2');
        expect(verify.endpoint).to.equal('user/loginByRiskVerify');
        expect(verify.params).to.include({ riskTicket: 'ticket-1', verifyId: 'verify-1', verifyCode: '123456' });
        expect(verify.params.authSign).to.equal(expectedSign(verify.meta, verify.params));
        expect(api.completeLogin.calledOnceWith('token-2')).to.be.true;
    });

    it('reports a wrong password as an auth error', async () => {
        get.resolves({ data: { code: '1010', msg: 'Incorrect account or password', data: null } });
        let error;
        try {
            await api.connectWithPassword('me@example.com', 'wrong');
        } catch (e) {
            error = e;
        }
        expect(error).to.be.instanceOf(AuthError);
        expect(error.message).to.match(/incorrect account id or password/i);
    });

    it('rejects an unexpected loginResult', async () => {
        get.resolves(ok({ loginResult: 'LOCKED' }));
        let error;
        try {
            await api.connectWithPassword('me@example.com', 'pw');
        } catch (e) {
            error = e;
        }
        expect(error).to.be.instanceOf(AuthError);
        expect(error.message).to.contain('LOCKED');
    });

    it('routes the token-refresh fallback connect(account, hash) to login2', async () => {
        get.resolves(ok({ loginResult: 'SUCCESS', uid: 'uid-1', accessToken: 'token-1' }));
        await api.connectWithPassword('me@example.com', 'pw');
        await api.connect('me@example.com', md5('pw'));
        expect(get.callCount).to.equal(2);
        expect(parseCall(get.secondCall).endpoint).to.equal('user/login2');
    });

    it('uses login2 for the refresh fallback after a session restore (setLogin2Password)', async () => {
        get.resolves(ok({ loginResult: 'SUCCESS', uid: 'uid-1', accessToken: 'token-1' }));
        api.setLogin2Password('pw');
        await api.connect('me@example.com', md5('pw'));
        const c = parseCall(get.firstCall);
        expect(c.endpoint).to.equal('user/login2');
        expect(decrypt(c.params.encryptPwd)).to.equal('pw');
    });

    it('keeps the legacy MD5 login for China', async () => {
        const cn = new EcovacsAPI('0123456789abcdef0123456789abcdef', 'cn', 'ww');
        cn.callUserAuthApi = sinon.stub().resolves({ uid: 'u', accessToken: 't' });
        cn.completeLogin = sinon.stub().resolves('ready');
        await cn.connectWithPassword('me@example.com', 'pw');
        expect(get.called).to.be.false;
        expect(cn.callUserAuthApi.firstCall.args[1]).to.deep.include({ account: 'me@example.com', password: md5('pw') });
    });

    it('does not patch a class that is not the ecovacs-deebot EcovacsAPI', () => {
        function Mock() { }
        Mock.prototype.connect = () => { };
        expect(applyLogin2(Mock, /** @type {any} */ (ecovacsDeebot))).to.be.false;
        expect(Mock.prototype).to.not.have.property('connectWithPassword');
    });
});
