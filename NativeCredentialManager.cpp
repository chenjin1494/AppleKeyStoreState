// SPDX-License-Identifier: BSD-2-Clause-Patent
// Clean-room IOKit software AppleCredentialManager + AppleCredentialManagerUserClient for UniXNU.
//
// Compiled & registered ONLY on !XNU_TARGET_OS_OSX (iPadOS 27 / 24C101), where stock
// AppleSEPCredentialManager has no software KE[0] engine. Never compiled on macOS 27.3 so
// stock AppleCredentialManager (acm_fastsim=1) remains 100% untouched.
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#if defined(KERNEL) && !defined(NATIVE_AKS_HOST_TEST)
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <sys/random.h>
#endif
#include "NativeCredentialManager.h"

extern "C" int32_t native_aks_verify_passcode_kernel(const uint8_t *passcode, size_t len) __attribute__((weak_import));
extern "C" void native_aks_query_keybag_state(bool *hasPasscodeOut, bool *lockedOut,
                                              uint32_t *failedOut, uint32_t *blockedSecOut) __attribute__((weak_import));
extern "C" uint64_t native_aks_keybag_secret_epoch(void) __attribute__((weak_import));
extern "C" volatile uint32_t native_acm_opens __attribute__((weak_import));
extern "C" volatile uint32_t native_acm_calls __attribute__((weak_import));
extern "C" volatile uint32_t native_acm_contexts __attribute__((weak_import));
extern "C" volatile uint32_t native_acm_last_op __attribute__((weak_import));
extern "C" volatile int32_t native_acm_last_rc __attribute__((weak_import));
extern "C" volatile uint32_t native_acm_note_verified __attribute__((weak_import));
extern "C" volatile uint32_t native_acm_clear_verified __attribute__((weak_import));

namespace {

volatile uint32_t gAcmActive = 0u;
unixnu::acm::CredentialManagerEngine *volatile gAcmEngine = nullptr;

#if defined(KERNEL) && !defined(NATIVE_AKS_HOST_TEST)
IOLock *volatile gAcmLock = nullptr;

IOLock *acmLockGet() {
    IOLock *lk = __atomic_load_n(&gAcmLock, __ATOMIC_ACQUIRE);
    if (!lk) {
        IOLock *created = IOLockAlloc();
        if (!created) return nullptr;
        IOLock *expected = nullptr;
        if (__atomic_compare_exchange_n(&gAcmLock, &expected, created, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            lk = created;
        } else {
            IOLockFree(created);
            lk = expected;
        }
    }
    return lk;
}

void acmLock() {
    if (IOLock *lk = acmLockGet()) IOLockLock(lk);
}
void acmUnlock() {
    if (IOLock *lk = __atomic_load_n(&gAcmLock, __ATOMIC_ACQUIRE)) IOLockUnlock(lk);
}
void *acmAlloc(size_t bytes) { return IOMallocData(bytes); }
void acmFree(void *ptr, size_t bytes) {
    if (!ptr) return;
    unixnu::aks_crypto::wipeMemory(ptr, bytes);
    IOFreeData(ptr, bytes);
}
bool acmRandomBytes(void *, uint8_t *dst, size_t len) {
    read_random(dst, static_cast<unsigned int>(len));
    return true;
}
uint64_t acmNowSeconds(void *) {
    clock_sec_t sec = 0;
    clock_nsec_t nsec = 0;
    clock_get_system_nanotime(&sec, &nsec);
    return static_cast<uint64_t>(sec);
}
uint64_t acmNowMilliseconds(void *) {
    clock_sec_t sec = 0;
    clock_nsec_t nsec = 0;
    clock_get_system_nanotime(&sec, &nsec);
    const uint64_t ms = static_cast<uint64_t>(sec) * 1000ULL +
                        static_cast<uint64_t>(nsec) / 1000000ULL;
    return (ms == 0u) ? 1ULL : ms;
}
#else
extern "C" void native_acm_host_lock(void) __attribute__((weak_import));
extern "C" void native_acm_host_unlock(void) __attribute__((weak_import));
extern "C" bool native_acm_host_random(uint8_t *dst, size_t len) __attribute__((weak_import));
extern "C" uint64_t native_acm_host_now_seconds(void) __attribute__((weak_import));
void acmLock() {
    if (&native_acm_host_lock) native_acm_host_lock();
}
void acmUnlock() {
    if (&native_acm_host_unlock) native_acm_host_unlock();
}
void *acmAlloc(size_t bytes) { return ::operator new(bytes); }
void acmFree(void *ptr, size_t bytes) {
    if (!ptr) return;
    unixnu::aks_crypto::wipeMemory(ptr, bytes);
    ::operator delete(ptr);
}
bool acmRandomBytes(void *, uint8_t *dst, size_t len) {
    if (&native_acm_host_random) return native_acm_host_random(dst, len);
    static volatile uint64_t seq = 1u;
    for (size_t off = 0u; off < len; off += 32u) {
        uint8_t in[8];
        unixnu::aks_crypto::storeLe64(in, __atomic_fetch_add(&seq, 1u, __ATOMIC_RELAXED));
        uint8_t d[32];
        unixnu::aks_crypto::sha256(in, sizeof in, d);
        size_t take = (len - off < 32u) ? (len - off) : 32u;
        memcpy(dst + off, d, take);
    }
    return true;
}
uint64_t acmNowSeconds(void *) {
    return (&native_acm_host_now_seconds) ? native_acm_host_now_seconds() : 0u;
}
uint64_t acmNowMilliseconds(void *) {
    const uint64_t sec = acmNowSeconds(nullptr);
    constexpr uint64_t kMaxSec = (0xffffffffffffffffULL - 1ULL) / 1000ULL;
    return (sec >= kMaxSec) ? 0xffffffffffffffffULL : (sec * 1000ULL + 1ULL);
}
#endif

struct AcmLockGuard {
    AcmLockGuard() { acmLock(); }
    ~AcmLockGuard() { acmUnlock(); }
    AcmLockGuard(const AcmLockGuard &) = delete;
    AcmLockGuard &operator=(const AcmLockGuard &) = delete;
};

unixnu::acm::Callbacks makeAcmCallbacks() {
    unixnu::acm::Callbacks cb;
    cb.ctx = nullptr;
    cb.randomBytes = acmRandomBytes;
    cb.nowSeconds = acmNowSeconds;
    cb.nowMilliseconds = acmNowMilliseconds;
    return cb;
}

unixnu::acm::CredentialManagerEngine *ensureEngine() {
    auto *e = __atomic_load_n(&gAcmEngine, __ATOMIC_ACQUIRE);
    if (e) return e;
    void *mem = acmAlloc(sizeof(unixnu::acm::CredentialManagerEngine));
    if (!mem) return nullptr;
    memset(mem, 0, sizeof(unixnu::acm::CredentialManagerEngine));
    auto *created = static_cast<unixnu::acm::CredentialManagerEngine *>(mem);
    created->init();
    unixnu::acm::CredentialManagerEngine *expected = nullptr;
    if (__atomic_compare_exchange_n(&gAcmEngine, &expected, created, false,
                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return created;
    }
    acmFree(created, sizeof(unixnu::acm::CredentialManagerEngine));
    return expected;
}

void recordDiag(uint32_t op, int32_t rc, uint32_t contexts) {
    if (&native_acm_calls) __atomic_add_fetch(&native_acm_calls, 1u, __ATOMIC_RELAXED);
    if (&native_acm_contexts) __atomic_store_n(&native_acm_contexts, contexts, __ATOMIC_RELAXED);
    if (&native_acm_last_op) __atomic_store_n(&native_acm_last_op, op, __ATOMIC_RELAXED);
    if (&native_acm_last_rc) __atomic_store_n(&native_acm_last_rc, rc, __ATOMIC_RELAXED);
}

IOReturn readInputArgs(IOExternalMethodArguments *args, uint8_t *&inBufOut, size_t &inLenOut,
                       bool &allocatedOut) {
    inBufOut = nullptr;
    inLenOut = 0u;
    allocatedOut = false;
    if (args->structureInputDescriptor) {
        IOMemoryDescriptor *desc = args->structureInputDescriptor;
        const size_t len = static_cast<size_t>(desc->getLength());
        if (len < unixnu::acm::kCmdHeaderBytes || len > unixnu::acm::kMaxCommandIoBytes) {
            return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
        }
        uint8_t *buf = static_cast<uint8_t *>(acmAlloc(len));
        if (!buf) return static_cast<IOReturn>(unixnu::acm::kErrOutOfMemory);
        IOReturn prep = desc->prepare();
        if (prep != kIOReturnSuccess) {
            acmFree(buf, len);
            return static_cast<IOReturn>(unixnu::acm::kErrTransport);
        }
        const size_t got = static_cast<size_t>(desc->readBytes(0, buf, len));
        desc->complete();
        if (got != len) {
            acmFree(buf, len);
            return static_cast<IOReturn>(unixnu::acm::kErrTransport);
        }
        inBufOut = buf;
        inLenOut = len;
        allocatedOut = true;
        return kIOReturnSuccess;
    }
    if (!args->structureInput || args->structureInputSize < unixnu::acm::kCmdHeaderBytes ||
        args->structureInputSize > unixnu::acm::kMaxCommandIoBytes) {
        return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
    }
    inBufOut = const_cast<uint8_t *>(static_cast<const uint8_t *>(args->structureInput));
    inLenOut = args->structureInputSize;
    return kIOReturnSuccess;
}

size_t outputCapacity(const IOExternalMethodArguments *args) {
    size_t cap = 0u;
    if (args->structureOutputDescriptor) {
        cap = static_cast<size_t>(args->structureOutputDescriptor->getLength());
    } else if (args->structureOutput) {
        cap = args->structureOutputSize;
    }
    return (cap > unixnu::acm::kMaxCommandIoBytes) ? unixnu::acm::kMaxCommandIoBytes : cap;
}

IOReturn writeOutputArgs(IOExternalMethodArguments *args, const uint8_t *data, size_t len) {
    if (args->structureOutputDescriptor) {
        IOMemoryDescriptor *desc = args->structureOutputDescriptor;
        if (len > static_cast<size_t>(desc->getLength())) {
            return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
        }
        if (len > 0u) {
            IOReturn prep = desc->prepare();
            if (prep != kIOReturnSuccess) return static_cast<IOReturn>(unixnu::acm::kErrTransport);
            const size_t wrote = static_cast<size_t>(desc->writeBytes(0, data, len));
            desc->complete();
            if (wrote != len) return static_cast<IOReturn>(unixnu::acm::kErrTransport);
        }
        args->structureOutputDescriptorSize = static_cast<uint32_t>(len);
        return kIOReturnSuccess;
    }
    if (len == 0u) {
        args->structureOutputSize = 0u;
        return kIOReturnSuccess;
    }
    if (!args->structureOutput || len > args->structureOutputSize) {
        return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
    }
    memcpy(args->structureOutput, data, len);
    args->structureOutputSize = static_cast<uint32_t>(len);
    return kIOReturnSuccess;
}

int32_t performCommand(IOExternalMethodArguments *args) {
    auto *engine = ensureEngine();
    if (!engine) return unixnu::acm::kErrOutOfMemory;

    uint8_t *inBuf = nullptr;
    size_t inLen = 0u;
    bool inAllocated = false;
    IOReturn readRc = readInputArgs(args, inBuf, inLen, inAllocated);
    if (readRc != kIOReturnSuccess) return static_cast<int32_t>(readRc);

    const size_t outCap = outputCapacity(args);
    uint8_t *outBuf = outCap ? static_cast<uint8_t *>(acmAlloc(outCap)) : nullptr;
    if (outCap && !outBuf) {
        if (inAllocated) acmFree(inBuf, inLen);
        return unixnu::acm::kErrOutOfMemory;
    }

    const uint32_t magic = unixnu::aks_crypto::loadLe32(inBuf);
    const uint8_t op = inBuf[4];
    const uint8_t version = inBuf[7];
    const auto cb = makeAcmCallbacks();

    int32_t rc = unixnu::acm::kErrBadParameter;
    size_t outLen = 0u;
    uint32_t ctxCount = 0u;

    if (magic == unixnu::acm::kCmdMagic && version == unixnu::acm::kCmdVersion &&
        (op == unixnu::acm::kOpVerifyPolicy ||
         op == unixnu::acm::kOpVerifyAclConstraint ||
         op == unixnu::acm::kOpVerifyAclConstraintForOperation)) {
        // Two-phase lock-free VerifyPolicy / VerifyAclConstraint: never hold ACM lock across Argon2id/PBKDF2 or AKS lock.
        const uint64_t epochBefore = (&native_aks_keybag_secret_epoch) ? native_aks_keybag_secret_epoch() : 0u;
        unixnu::acm::VerifyPolicyPlan plan;
        {
            AcmLockGuard guard;
            if (op == unixnu::acm::kOpVerifyPolicy) {
                engine->prepareVerifyPolicy(inBuf + unixnu::acm::kCmdHeaderBytes,
                                            inLen - unixnu::acm::kCmdHeaderBytes,
                                            outBuf, outCap, cb, plan, epochBefore);
            } else {
                engine->prepareVerifyAclConstraint(op, inBuf + unixnu::acm::kCmdHeaderBytes,
                                                   inLen - unixnu::acm::kCmdHeaderBytes,
                                                   outBuf, outCap, cb, plan, epochBefore);
            }
            ctxCount = engine->activeContexts();
        }
        bool hasPasscode = false;
        bool verifyAttempted = false;
        bool verifyPassed = false;
        bool cacheResult = false;
        if (!plan.handledImmediately && plan.needKeybagState) {
            if (&native_aks_query_keybag_state) {
                native_aks_query_keybag_state(&hasPasscode, nullptr, nullptr, nullptr);
            }
            if (hasPasscode && plan.needVerifyPasscode && plan.candidateLen > 0u &&
                &native_aks_verify_passcode_kernel) {
                verifyAttempted = true;
                const int32_t vrc = native_aks_verify_passcode_kernel(plan.candidate, plan.candidateLen);
                verifyPassed = (vrc == 0);
                // Cache only definite pass or definite wrong-passcode (0xe00002ce); never poison the
                // cache on transient backoff (0xe007c008) or uninitialized/transport errors.
                constexpr int32_t kAksWrongPasscode = static_cast<int32_t>(0xe00002ce);
                cacheResult = (vrc == 0 || vrc == kAksWrongPasscode);
            }
        }
        plan.wipe();
        const uint64_t epochAfter = (&native_aks_keybag_secret_epoch) ? native_aks_keybag_secret_epoch() : 0u;
        if (epochAfter != epochBefore) cacheResult = false;
        {
            AcmLockGuard guard;
            rc = engine->finishVerifyPolicy(plan, hasPasscode, verifyAttempted, verifyPassed,
                                            outBuf, outCap, outLen, cacheResult, epochAfter);
            ctxCount = engine->activeContexts();
        }
    } else {
        AcmLockGuard guard;
        rc = engine->dispatchSimpleCommand(inBuf, inLen, outBuf, outCap, outLen, cb);
        ctxCount = engine->activeContexts();
    }

    if (rc == unixnu::acm::kErrSuccess) {
        IOReturn writeRc = writeOutputArgs(args, outBuf, outLen);
        if (writeRc != kIOReturnSuccess) rc = static_cast<int32_t>(writeRc);
    }

    recordDiag(op, rc, ctxCount);
    if (outBuf) acmFree(outBuf, outCap);
    if (inAllocated) acmFree(inBuf, inLen);
    return rc;
}

}  // namespace

extern "C" int native_acm_is_active(void) {
    return __atomic_load_n(&gAcmActive, __ATOMIC_ACQUIRE) != 0u ? 1 : 0;
}

extern "C" int32_t native_acm_copy_passcode(const uint8_t handle[16], uint8_t *out, size_t *ioLen) {
    if (!native_acm_is_active()) {
        if (ioLen) *ioLen = 0u;
        return unixnu::acm::kErrNotSupported;
    }
    auto *engine = ensureEngine();
    if (!engine) {
        if (ioLen) *ioLen = 0u;
        return unixnu::acm::kErrOutOfMemory;
    }
    const auto cb = makeAcmCallbacks();
    AcmLockGuard guard;
    return engine->copyPasscode(handle, out, ioLen, cb);
}

extern "C" int native_acm_context_exists(const uint8_t handle[16]) {
    if (!native_acm_is_active() || !handle) return 0;
    auto *engine = ensureEngine();
    if (!engine) return 0;
    const auto cb = makeAcmCallbacks();
    AcmLockGuard guard;
    return engine->contextExists(handle, cb) ? 1 : 0;
}

extern "C" void native_acm_note_passcode_verified(const uint8_t *optHandle16, uint64_t secretEpoch) {
    if (!native_acm_is_active()) return;
    auto *engine = ensureEngine();
    if (!engine) return;
    const auto cb = makeAcmCallbacks();
    AcmLockGuard guard;
    if (engine->notePasscodeVerified(optHandle16, secretEpoch, cb) == unixnu::acm::kErrSuccess) {
        if (&native_acm_note_verified) __atomic_add_fetch(&native_acm_note_verified, 1u, __ATOMIC_RELAXED);
    }
}

extern "C" void native_acm_clear_passcode_verified(void) {
    if (!native_acm_is_active()) return;
    auto *engine = ensureEngine();
    if (!engine) return;
    AcmLockGuard guard;
    engine->clearPasscodeVerified();
    if (&native_acm_clear_verified) __atomic_add_fetch(&native_acm_clear_verified, 1u, __ATOMIC_RELAXED);
}

extern "C" void native_acm_set_biometry_present(int present) {
    auto *engine = ensureEngine();
    if (!engine) return;
    AcmLockGuard guard;
    engine->setBiometryPresent(present != 0);
}

extern "C" int32_t native_acm_note_biometry_matched(const uint8_t handle[16],
                                                    const uint8_t identityUuid[16],
                                                    const uint8_t catacombUuid[16],
                                                    const uint8_t dbHash[32],
                                                    const uint8_t keybagUuid[16],
                                                    uint32_t userId,
                                                    uint32_t scope) {
    if (!native_acm_is_active()) return unixnu::acm::kErrNotSupported;
    auto *engine = ensureEngine();
    if (!engine) return unixnu::acm::kErrOutOfMemory;
    const auto cb = makeAcmCallbacks();
    AcmLockGuard guard;
    return engine->noteBiometryMatched(handle, userId, scope, identityUuid, catacombUuid, dbHash, keybagUuid, cb);
}

extern "C" void native_acm_clear_biometry_matched(void) {
    if (!native_acm_is_active()) return;
    auto *engine = ensureEngine();
    if (!engine) return;
    AcmLockGuard guard;
    engine->clearBiometryMatched();
}

class AppleCredentialManagerUserClient final : public IOUserClient {
    OSDeclareDefaultStructors(AppleCredentialManagerUserClient)
public:
    bool initWithTask(task_t owningTask, void *securityToken, UInt32 type, OSDictionary *properties) override {
        return IOUserClient::initWithTask(owningTask, securityToken, type, properties);
    }
    IOReturn clientClose() override {
        terminate();
        return kIOReturnSuccess;
    }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *, OSObject *, void *) override {
        if (!args) return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
        switch (selector) {
        case 0u:  // extPerformCommand
            args->scalarOutputCount = 0u;
            return static_cast<IOReturn>(performCommand(args));
        case 1u:  // extDoubleClick
            if (!args->scalarOutput || args->scalarOutputCount < 1u) {
                return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
            }
            args->scalarOutput[0] = 0u;
            args->scalarOutputCount = 1u;
            return kIOReturnSuccess;
        case 2u: {  // extGetLoggingLevel
            if (!args->scalarOutput || args->scalarOutputCount < 1u) {
                return static_cast<IOReturn>(unixnu::acm::kErrBadParameter);
            }
            uint32_t level = 0x28u;
            if (auto *engine = ensureEngine()) {
                AcmLockGuard guard;
                level = engine->loggingLevel();
            }
            args->scalarOutput[0] = level;
            args->scalarOutputCount = 1u;
            return kIOReturnSuccess;
        }
        default:
            return static_cast<IOReturn>(unixnu::acm::kErrNotSupported);
        }
    }
};
OSDefineMetaClassAndStructors(AppleCredentialManagerUserClient, IOUserClient)

class AppleCredentialManager final : public IOService {
    OSDeclareDefaultStructors(AppleCredentialManager)
    IOReturn openClient(task_t task, void *security, UInt32 type, OSDictionary *properties, IOUserClient **out) {
        if (out) *out = nullptr;
        if (!out) return kIOReturnBadArgument;
        auto *client = new AppleCredentialManagerUserClient;
        if (!client) return kIOReturnNoMemory;
        if (!client->initWithTask(task, security, type, properties) || !client->attach(this)) {
            client->release();
            return kIOReturnError;
        }
        if (!client->start(this)) {
            client->detach(this);
            client->release();
            return kIOReturnError;
        }
        if (&native_acm_opens) __atomic_add_fetch(&native_acm_opens, 1u, __ATOMIC_RELAXED);
        *out = client;
        return kIOReturnSuccess;
    }
public:
    bool start(IOService *provider) override {
        if (!IOService::start(provider)) return false;
        if (!ensureEngine()) {
            IOService::stop(provider);
            return false;
        }
        setName("AppleCredentialManager");
        if (!setProperty("IOUserClientClass", "AppleCredentialManagerUserClient") ||
            !setProperty("NativeCredentialManager", true)) {
            IOService::stop(provider);
            return false;
        }
        __atomic_store_n(&gAcmActive, 1u, __ATOMIC_RELEASE);
        registerService();
        return true;
    }
    void stop(IOService *provider) override {
        __atomic_store_n(&gAcmActive, 0u, __ATOMIC_RELEASE);
        IOService::stop(provider);
    }
    IOReturn newUserClient(task_t t, void *s, UInt32 type, OSDictionary *p, IOUserClient **out) override {
        return openClient(t, s, type, p, out);
    }
    IOReturn newUserClient(task_t t, void *s, UInt32 type, IOUserClient **out) override {
        return openClient(t, s, type, nullptr, out);
    }
};
OSDefineMetaClassAndStructors(AppleCredentialManager, IOService)

extern "C" IOService *native_acm_allocate(void) { return new AppleCredentialManager; }
