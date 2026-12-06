'use strict';

const { expect } = require('chai');
const { describe, it, beforeEach } = require('mocha');
const proxyquire = require('proxyquire').noCallThru();
const sinon = require('sinon');
const { EventEmitter } = require('events');

class DeviceVerificationRequired extends Error { }
class InvalidVerificationCode extends Error { }
class AccountSessionRejected extends Error { }

const SESSION = {
    version: 1, uid: 'account-uid', accessToken: 'secret-token',
    deviceId: 'generated-device-id', country: 'DE', authDomain: 'ecovacs.com'
};

describe('main.js - stored account session', () => {
    let instance;
    let apiInstance;
    let stateStore;

    function mockEcoVacsAPI() {
        return apiInstance;
    }
    mockEcoVacsAPI.md5 = (s) => 'md5:' + s;
    mockEcoVacsAPI.getDeviceId = sinon.stub().returns('generated-device-id');
    mockEcoVacsAPI.REALM = 'mocked-realm';

    const mockAdapterCore = {
        Adapter: class {
            constructor(options) {
                Object.assign(this, options || {});
                this.namespace = 'ecovacs-deebot.0';
                this.log = { info: sinon.stub(), warn: sinon.stub(), error: sinon.stub(), debug: sinon.stub(), silly: sinon.stub() };
                this.config = { pollingInterval: 120000, countrycode: 'DE', email: 'me@example.com', password: 'pw' };
                this.password = 'pw';
                this.deviceContexts = new Map();
                this.on = sinon.stub();
                this.setStateConditional = sinon.stub();
                this.setStateAsync = sinon.stub().callsFake(async (id, st) => { stateStore[id] = st.val; });
                this.getStateAsync = sinon.stub().callsFake(async (id) => (id in stateStore ? { val: stateStore[id] } : null));
                this.setObjectNotExistsAsync = sinon.stub().resolves();
                this.subscribeStates = sinon.stub();
                // js-controller encryption with the system secret (reversible stand-in)
                this.encrypt = (v) => 'enc:' + Buffer.from(v).toString('base64');
                this.decrypt = (v) => Buffer.from(v.replace(/^enc:/, ''), 'base64').toString();
            }
        }
    };

    beforeEach(() => {
        stateStore = {};
        apiInstance = Object.assign(new EventEmitter(), {
            connect: sinon.stub().resolves('ready'),
            connectWithPassword: sinon.stub().callsFake(async () => {
                apiInstance.emit('accountSessionUpdated', SESSION);
                return 'ready';
            }),
            setLogin2Password: sinon.stub(),
            restoreAccountSession: sinon.stub().resolves('ready'),
            devices: sinon.stub().resolves([]),
            requestDeviceVerificationCode: sinon.stub().resolves(),
            verifyDevice: sinon.stub().resolves('ready')
        });
        const factory = proxyquire('../main', {
            '@iobroker/adapter-core': mockAdapterCore,
            'ecovacs-deebot': {
                EcoVacsAPI: mockEcoVacsAPI,
                countries: { DE: { continent: 'EU' } },
                DeviceVerificationRequired, InvalidVerificationCode, AccountSessionRejected
            },
            'node-machine-id': { machineIdSync: sinon.stub().returns('machine') },
            './lib/adapterObjects': { createInitialInfoObjects: sinon.stub().resolves(), createInitialObjects: sinon.stub().resolves() },
            './lib/adapterCommands': { handleStateChange: sinon.stub().resolves() },
            './lib/constants': { MIN_POLLING_INTERVAL_MS: 10000, CONNECT_COOLDOWN_MS: 0, REQUEST_THROTTLE_MAX_PER_DEVICE: 10 },
            './lib/adapterHelper': { isIdValid: sinon.stub().returns(true), getUnixTimestamp: sinon.stub().returns(0) },
            './lib/models': class { },
            './lib/device': class { },
            './lib/deviceContext': class { },
            './lib/requestThrottle': class { },
            './lib/mapObjects': {},
            './lib/eventHandlers': {},
            './lib/mapHelper': {}
        });
        instance = factory({});
        instance.requestThrottle = { maxRequests: 0 };
        instance.setupDevices = sinon.stub().resolves();
    });

    it('logs in with the password when no session is stored and stores the new session encrypted', async () => {
        await instance.loginToAccount(apiInstance, 'me@example.com', 'pw');

        expect(apiInstance.restoreAccountSession.called).to.be.false;
        expect(apiInstance.connectWithPassword.calledOnceWith('me@example.com', 'pw')).to.be.true;
        expect(apiInstance.setLogin2Password.calledWith('pw')).to.be.true;
        await new Promise(setImmediate);
        const stored = stateStore['info.accountSession'];
        expect(stored).to.be.a('string').and.not.contain('secret-token');
        expect(await instance.loadAccountSession('me@example.com')).to.deep.equal(SESSION);
    });

    it('restores a stored session without a password login', async () => {
        await instance.saveAccountSession('me@example.com', SESSION);

        await instance.loginToAccount(apiInstance, 'me@example.com', 'pw');

        expect(apiInstance.restoreAccountSession.calledOnceWith(SESSION)).to.be.true;
        expect(apiInstance.connectWithPassword.called).to.be.false;
        // the password is still remembered for the token-refresh fallback
        expect(apiInstance.setLogin2Password.calledWith('pw')).to.be.true;
    });

    it('matches the account case-insensitively', async () => {
        await instance.saveAccountSession('Me@Example.com ', SESSION);
        expect(await instance.loadAccountSession('me@example.com')).to.deep.equal(SESSION);
    });

    it('falls back to the password when Ecovacs rejects the stored session', async () => {
        await instance.saveAccountSession('me@example.com', SESSION);
        apiInstance.restoreAccountSession = sinon.stub().rejects(new AccountSessionRejected('expired'));
        apiInstance.connectWithPassword = sinon.stub().resolves('ready');

        await instance.loginToAccount(apiInstance, 'me@example.com', 'pw');

        expect(apiInstance.connectWithPassword.calledOnce).to.be.true;
        expect(stateStore['info.accountSession']).to.equal('');
    });

    it('does not fall back to the password on a network error', async () => {
        await instance.saveAccountSession('me@example.com', SESSION);
        apiInstance.restoreAccountSession = sinon.stub().rejects(new Error('ECONNRESET'));

        let error;
        try {
            await instance.loginToAccount(apiInstance, 'me@example.com', 'pw');
        } catch (e) {
            error = e;
        }
        expect(error && error.message).to.equal('ECONNRESET');
        expect(apiInstance.connectWithPassword.called).to.be.false;
        expect(await instance.loadAccountSession('me@example.com')).to.deep.equal(SESSION);
    });

    it('ignores a session stored for another account', async () => {
        await instance.saveAccountSession('other@example.com', SESSION);

        await instance.loginToAccount(apiInstance, 'me@example.com', 'pw');

        expect(apiInstance.restoreAccountSession.called).to.be.false;
        expect(apiInstance.connectWithPassword.calledOnce).to.be.true;
    });

    it('neither uses nor replaces the session for other credentials (admin device discovery)', async () => {
        await instance.saveAccountSession('me@example.com', SESSION);
        const before = stateStore['info.accountSession'];

        await instance.loginToAccount(apiInstance, 'someone-else@example.com', 'pw2');

        expect(apiInstance.restoreAccountSession.called).to.be.false;
        expect(apiInstance.connectWithPassword.calledOnceWith('someone-else@example.com', 'pw2')).to.be.true;
        await new Promise(setImmediate);
        expect(stateStore['info.accountSession']).to.equal(before);
    });

    it('never stores the session without encryption', async () => {
        instance.encrypt = undefined;

        await instance.loginToAccount(apiInstance, 'me@example.com', 'pw');
        await new Promise(setImmediate);

        expect(stateStore).to.not.have.property('info.accountSession');
    });

    it('stores the session obtained by device verification in connect()', async () => {
        apiInstance.connectWithPassword = sinon.stub().rejects(new DeviceVerificationRequired());
        apiInstance.verifyDevice = sinon.stub().callsFake(async () => {
            apiInstance.emit('accountSessionUpdated', SESSION);
            return 'ready';
        });

        await instance.connect();
        expect(instance._awaitingVerification).to.equal(true);

        stateStore['verification.code'] = '123456';
        await instance.submitVerificationCode();
        await new Promise(setImmediate);

        expect(instance.setupDevices.calledOnce).to.be.true;
        expect(await instance.loadAccountSession('me@example.com')).to.deep.equal(SESSION);
    });
});
