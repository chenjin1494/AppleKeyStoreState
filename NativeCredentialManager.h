// SPDX-License-Identifier: BSD-2-Clause-Patent
// Clean-room software AppleCredentialManager ("DRCS" v2 wire protocol) engine for UniXNU.
//
// Designed for iPadOS 27 (24C101) boards without Apple Secure Enclave hardware where stock
// AppleSEPCredentialManager has no software KE[0] engine. Pure-integer freestanding C++17
// (no STL, no exceptions, no dynamic allocation, no FP/NEON), shared between the kernel
// IOKit driver (NativeCredentialManager.cpp) and host unit tests.
//
// Security & semantic boundary:
//   - Context handles, per-context data slots (including dataType=7 extractable UTF-8
//     passcodes and dataType=5 secure passcodes), and credentials live in kernel RAM only
//     and are explicitly zeroized on overwrite, removal, deletion, or eviction.
//   - Hardware biometry / SEP remain disabled by default; when a board enables Mesa (setBiometryPresent),
//     root-only kernel match notifications record short-TTL kCredTypeBiometryMatched (3) credentials
//     without touching any software keybag or caching master keys.
//   - Passcode verification delegates to AppleKeyStoreState's keybag verifier (lock-free
//     two-phase VerifyPolicy so the ACM lock is never held during Argon2id/PBKDF2).
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "NativeKeyStoreCrypto.h"

namespace unixnu::acm {

// Wire header magic ("DRCS" LE) and version.
constexpr uint32_t kCmdMagic = 0x53435244u;
constexpr uint8_t kCmdVersion = 2u;
constexpr size_t kCmdHeaderBytes = 8u;

// ACMError return codes (returned directly as extPerformCommand's kern_return_t).
constexpr int32_t kErrSuccess = 0;
constexpr int32_t kErrInternal = -1;
constexpr int32_t kErrNotAllowed = -2;
constexpr int32_t kErrBadParameter = -3;
constexpr int32_t kErrOutOfMemory = -4;
constexpr int32_t kErrTransport = -5;
constexpr int32_t kErrNotSupported = -6;
constexpr int32_t kErrNotFound = -7;
constexpr int32_t kErrInfoInvalid = -15;

// Command opcodes (24C101 LibCall.c / LibSerialization.c).
constexpr uint8_t kOpContextCreateLegacy = 0x01u;
constexpr uint8_t kOpContextDelete = 0x02u;
constexpr uint8_t kOpVerifyPolicy = 0x03u;
constexpr uint8_t kOpContainsCredType = 0x04u;
constexpr uint8_t kOpAddCredential = 0x05u;
constexpr uint8_t kOpRemoveCredByValue = 0x06u;
constexpr uint8_t kOpCopyCredentials = 0x07u;
constexpr uint8_t kOpRemoveCredByType = 0x09u;
constexpr uint8_t kOpSetLoggingLevel = 0x0au;
constexpr uint8_t kOpVerifyAclConstraint = 0x0bu;
constexpr uint8_t kOpContainsPassphrasePurpose = 0x0du;
constexpr uint8_t kOpEnrollmentStateChanged = 0x0eu;
constexpr uint8_t kOpReplacePassphrase = 0x0fu;
constexpr uint8_t kOpRemovePassphrasePurpose = 0x10u;
constexpr uint8_t kOpAclRequiresPasscode = 0x11u;
constexpr uint8_t kOpCreateWithExtFormV1 = 0x12u;
constexpr uint8_t kOpContextActivate = 0x13u;
constexpr uint8_t kOpFeatureProbe = 0x16u;
constexpr uint8_t kOpGetEnvVar = 0x19u;
constexpr uint8_t kOpKernelControl = 0x1au;
constexpr uint8_t kOpGlobalCredGetProp = 0x1bu;
constexpr uint8_t kOpDoubleClickNotify = 0x1cu;
constexpr uint8_t kOpPing = 0x1du;
constexpr uint8_t kOpProcessAclCmd = 0x1eu;
constexpr uint8_t kOpVerifyAclConstraintForOperation = 0x20u;
constexpr uint8_t kOpContextCreateTracking = 0x24u;
constexpr uint8_t kOpCreateWithExtFormV2 = 0x25u;
constexpr uint8_t kOpContextSetData = 0x28u;
constexpr uint8_t kOpContextGetData = 0x29u;
constexpr uint8_t kOpSetEnvVarExt = 0x2cu;
constexpr uint8_t kOpContextGetInfo = 0x2eu;
constexpr uint8_t kOpPingOnDoubleClick = 0x2fu;
constexpr uint8_t kOpGetUnlockSecret = 0x32u;
constexpr uint8_t kOpSepControl = 0x33u;
constexpr uint8_t kOpContextCreateNonAuto = 0x34u;
constexpr uint8_t kOpContextCopyData = 0x35u;
constexpr uint8_t kOpContextCredGetProp = 0x36u;

// Credential types, scopes, data types, and requirement types.
constexpr uint32_t kCredTypePasscodeValidated = 1u;
constexpr uint32_t kCredTypePassphrase = 2u;
constexpr uint32_t kCredTypeBiometryMatched = 3u;
constexpr uint32_t kScopeContext = 1u;
constexpr uint32_t kScopeGlobal = 2u;
constexpr uint64_t kPasscodeValidatedTtlMs = 5000ULL;
constexpr uint64_t kBiometryMatchedTtlMs = 30000ULL;
constexpr uint32_t kBioFlagTouchId = 0x04u;
constexpr size_t kBiometryCredDataBytes = 4u + 16u + 16u + 32u + 16u + 4u;  // flags+id+catacomb+hash+bag+uid

constexpr uint32_t kDataTypeSecurePasscode = 5u;
constexpr uint32_t kDataTypeExtractablePasscode = 7u;
constexpr uint32_t kDataTypeTransportSeed = 0x0du;

constexpr size_t kTransportSeedBytes = 32u;
constexpr uint32_t kParamTransportEncoding = 0x0eu;
constexpr uint32_t kDataPropCreationTime = 1u;
constexpr size_t kTransportIvBytes = 16u;
constexpr size_t kTransportTagBytes = 16u;
constexpr size_t kTransportV1Overhead = kTransportIvBytes + kTransportTagBytes;        // 32 B
constexpr size_t kTransportV2Overhead = 1u + kTransportIvBytes + kTransportTagBytes;   // 33 B

constexpr uint32_t kReqTypePasscodeValidated = 1u;
constexpr uint32_t kReqTypePassphraseEntered = 2u;
constexpr uint32_t kReqTypeBiometryMatched = 3u;
constexpr uint32_t kReqTypeRatchet = 26u;
constexpr uint32_t kReqStateNotSatisfied = 1u;
constexpr uint32_t kReqStateSatisfied = 2u;

// Environment variable IDs (24C101 CoreEnv._envTable).
constexpr uint32_t kEnvBiometryPresent = 6u;
constexpr uint32_t kEnvBuiltinBiometry = 30u;
constexpr uint32_t kEnvDoaOrNoPasscode = 41u;
constexpr uint32_t kEnvDtoState = 42u;
constexpr uint32_t kEnvDtoEnabled = 43u;
constexpr uint32_t kEnvRatchetConfig = 45u;
constexpr uint32_t kEnvPoolInfo = 69u;
constexpr uint32_t kEnvMonotonicTimeMs = 0x47u;

// Bounded capacities (heap-allocated engine in kernel; zero dynamic allocation inside engine).
constexpr size_t kHandleBytes = 16u;
constexpr size_t kMaxContexts = 64u;
constexpr size_t kMaxNonDisposableContexts = 16u;
constexpr size_t kMaxDataEntries = 64u;
constexpr size_t kMaxDataBytes = 0xe00u;        // 3584 B (exact 24C101 0x28 max)
constexpr size_t kMaxCredentials = 64u;
constexpr size_t kMaxCredDataBytes = 256u;
constexpr size_t kMaxEnvEntries = 32u;
constexpr size_t kMaxEnvValueBytes = 128u;
constexpr size_t kMaxPasscodeBytes = 256u;
constexpr size_t kMaxPolicyNameBytes = 128u;
constexpr size_t kMaxCommandIoBytes = 4096u;
constexpr uint32_t kGlobalContextIdx = 0xffffffffu;
constexpr uint64_t kDefaultContextTtlSec = 3600u;

struct Callbacks {
    void *ctx = nullptr;
    bool (*randomBytes)(void *ctx, uint8_t *dst, size_t len) = nullptr;
    uint64_t (*nowSeconds)(void *ctx) = nullptr;
    uint64_t (*nowMilliseconds)(void *ctx) = nullptr;
};

// Lock-free two-phase VerifyPolicy plan returned by prepareVerifyPolicy().
struct VerifyPolicyPlan {
    bool handledImmediately = false;
    bool needKeybagState = false;
    bool needVerifyPasscode = false;
    bool allowNoPasscode = false;
    bool biometryOnly = false;
    bool isRatchetPolicy = false;
    bool preflight = false;
    bool cachedValid = false;
    bool cachedPassed = false;
    uint32_t credIndex = 0xffffffffu;
    uint64_t credSerial = 0u;
    uint64_t verifyEpoch = 0u;
    uint8_t candidate[kMaxPasscodeBytes] = {};
    size_t candidateLen = 0u;
    int32_t immediateRc = kErrSuccess;
    size_t immediateOutLen = 0u;

    void wipe() {
        aks_crypto::wipeMemory(candidate, sizeof candidate);
        candidateLen = 0u;
    }
};

inline bool isAllZero(const uint8_t *p, size_t n) {
    uint8_t acc = 0u;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0u;
}

inline void storeLe16(uint8_t *dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>(v & 0xffu);
    dst[1] = static_cast<uint8_t>((v >> 8u) & 0xffu);
}

inline char toLowerAscii(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

inline bool containsIgnoreCase(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) return false;
    for (size_t i = 0; haystack[i] != '\0'; ++i) {
        size_t j = 0;
        while (needle[j] != '\0' && haystack[i + j] != '\0' &&
               toLowerAscii(haystack[i + j]) == toLowerAscii(needle[j])) {
            ++j;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

inline bool bytesContainIgnoreCase(const uint8_t *buf, size_t len, const char *needle) {
    if (!buf || !needle || !needle[0]) return false;
    size_t nlen = 0u;
    while (needle[nlen] != '\0') ++nlen;
    if (nlen > len) return false;
    for (size_t i = 0u; i + nlen <= len; ++i) {
        size_t j = 0u;
        while (j < nlen && toLowerAscii(static_cast<char>(buf[i + j])) == toLowerAscii(needle[j])) {
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

class CredentialManagerEngine {
    enum class VerifyCache : uint8_t {
        Unchecked = 0,
        Passed = 1,
        Failed = 2,
    };

    struct ContextSlot {
        bool active = false;
        bool nonAutoDisposable = false;
        uint8_t handle[kHandleBytes] = {};
        uint8_t transportSeed[kTransportSeedBytes] = {};
        uint8_t flags = 0u;
        uint32_t trackingId = 0u;
        uint64_t createdAtSec = 0u;
        uint64_t lastUseSeq = 0u;

        void wipe() { aks_crypto::wipeMemory(this, sizeof *this); }
    };

    struct DataSlot {
        bool active = false;
        uint32_t contextIdx = 0u;
        uint32_t dataType = 0u;
        uint32_t len = 0u;
        uint64_t createdAtMs = 0u;
        uint8_t data[kMaxDataBytes] = {};

        void wipe() { aks_crypto::wipeMemory(this, sizeof *this); }
    };

    struct CredentialSlot {
        bool active = false;
        uint32_t scope = 0u;
        uint32_t contextIdx = 0u;
        uint32_t credType = 0u;
        uint32_t field04 = 0u;
        uint32_t field08 = 0u;
        uint32_t prop5 = 0u;
        uint32_t purpose = 0u;
        uint32_t dataLen = 0u;
        uint64_t serial = 0u;
        uint64_t verifyEpoch = 0u;
        uint64_t expiresAtMs = 0u;
        VerifyCache verifyCache = VerifyCache::Unchecked;
        bool fromKeybagVerify = false;
        uint8_t data[kMaxCredDataBytes] = {};

        void wipe() { aks_crypto::wipeMemory(this, sizeof *this); }
    };

    struct EnvSlot {
        bool active = false;
        uint32_t varId = 0u;
        uint32_t len = 0u;
        uint8_t val[kMaxEnvValueBytes] = {};

        void wipe() { aks_crypto::wipeMemory(this, sizeof *this); }
    };

    ContextSlot contexts_[kMaxContexts];
    DataSlot dataSlots_[kMaxDataEntries];
    CredentialSlot creds_[kMaxCredentials];
    EnvSlot env_[kMaxEnvEntries];
    uint8_t transportScratch_[kMaxDataBytes] = {};
    uint32_t activeContexts_ = 0u;
    uint32_t loggingLevel_ = 0x28u;
    uint32_t nextTrackingId_ = 1u;
    uint64_t useSeq_ = 1u;
    uint64_t credSerial_ = 1u;
    bool biometryPresent_ = false;

    static uint64_t nowMs(const Callbacks &cb) {
        if (cb.nowMilliseconds) {
            const uint64_t ms = cb.nowMilliseconds(cb.ctx);
            return (ms == 0u) ? 1ULL : ms;
        }
        if (cb.nowSeconds) {
            const uint64_t sec = cb.nowSeconds(cb.ctx);
            constexpr uint64_t kMaxSec = (0xffffffffffffffffULL - 1ULL) / 1000ULL;
            if (sec >= kMaxSec) return 0xffffffffffffffffULL;
            return sec * 1000ULL + 1ULL;
        }
        return 1ULL;
    }

    bool ensureTransportSeed(uint32_t ctxIdx, const Callbacks &cb) {
        if (ctxIdx >= kMaxContexts || !contexts_[ctxIdx].active) return false;
        if (!isAllZero(contexts_[ctxIdx].transportSeed, kTransportSeedBytes)) return true;
        if (!cb.randomBytes) return false;
        if (!cb.randomBytes(cb.ctx, contexts_[ctxIdx].transportSeed, kTransportSeedBytes)) {
            aks_crypto::wipeMemory(contexts_[ctxIdx].transportSeed, kTransportSeedBytes);
            return false;
        }
        if (isAllZero(contexts_[ctxIdx].transportSeed, kTransportSeedBytes)) {
            contexts_[ctxIdx].transportSeed[0] = 1u;
        }
        return true;
    }

    bool deriveTransportKey(uint32_t ctxIdx, uint8_t encVer, uint8_t keyOut[32]) const {
        static constexpr uint8_t kV2Info[13] = {
            'a', 'c', 'm', '_', 't', 'r', 'a', 'n', 's', 'p', 'o', 'r', 't'
        };
        if (encVer == 2u) {
            return aks_crypto::hkdfSha256(contexts_[ctxIdx].transportSeed, kTransportSeedBytes,
                                          contexts_[ctxIdx].handle, kHandleBytes,
                                          kV2Info, sizeof kV2Info, keyOut);
        }
        if (encVer == 1u) {
            return aks_crypto::hkdfSha256(contexts_[ctxIdx].transportSeed, kTransportSeedBytes,
                                          nullptr, 0u,
                                          contexts_[ctxIdx].handle, kHandleBytes, keyOut);
        }
        return false;
    }

    static bool parseTransportEncVersion(const uint8_t *params, size_t paramsLen, uint8_t &encVerOut) {
        encVerOut = 0u;
        if (paramsLen == 0u) return true;
        if (!params || paramsLen < 4u) return false;
        const uint32_t paramCount = aks_crypto::loadLe32(params);
        if (paramCount > (paramsLen - 4u) / 8u) return false;
        size_t pos = 4u;
        for (uint32_t i = 0u; i < paramCount; ++i) {
            if (paramsLen - pos < 8u) return false;
            const uint32_t pType = aks_crypto::loadLe32(params + pos);
            const uint32_t pSize = aks_crypto::loadLe32(params + pos + 4u);
            pos += 8u;
            if (static_cast<size_t>(pSize) > paramsLen - pos) return false;
            if (pType == kParamTransportEncoding) {
                if (pSize != 1u) return false;
                encVerOut = params[pos];
            }
            pos += static_cast<size_t>(pSize);
        }
        return true;
    }

    void purgeContextChildren(uint32_t ctxIdx) {
        for (size_t i = 0; i < kMaxDataEntries; ++i) {
            if (dataSlots_[i].active && dataSlots_[i].contextIdx == ctxIdx) {
                dataSlots_[i].wipe();
            }
        }
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx) {
                creds_[i].wipe();
            }
        }
    }

    void deleteContextByIndex(uint32_t idx) {
        if (idx >= kMaxContexts || !contexts_[idx].active) return;
        purgeContextChildren(idx);
        contexts_[idx].wipe();
        if (activeContexts_ > 0u) --activeContexts_;
    }

    void reclaimExpired(const Callbacks &cb) {
        if (!cb.nowSeconds) return;
        const uint64_t now = cb.nowSeconds(cb.ctx);
        for (uint32_t i = 0; i < kMaxContexts; ++i) {
            if (contexts_[i].active && contexts_[i].createdAtSec > 0u &&
                now >= contexts_[i].createdAtSec + kDefaultContextTtlSec) {
                deleteContextByIndex(i);
            }
        }
    }

    void reclaimExpiredCredentials(const Callbacks &cb) {
        const uint64_t now = nowMs(cb);
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].expiresAtMs != 0u && now >= creds_[i].expiresAtMs) {
                creds_[i].wipe();
            }
        }
    }

    void locatePasscodeCredentialOrCandidate(uint32_t ctxIdx, bool hasCtx,
                                             VerifyPolicyPlan &plan, uint64_t secretEpoch,
                                             const Callbacks &cb) {
        reclaimExpiredCredentials(cb);
        const uint64_t now = nowMs(cb);
        // Priority 1: recently validated kCredTypePasscodeValidated (context scope first, then global).
        for (uint32_t pass = 0u; pass < 2u; ++pass) {
            if (pass == 0u && !hasCtx) continue;
            const uint32_t wantScope = (pass == 0u) ? kScopeContext : kScopeGlobal;
            const uint32_t wantIdx = (pass == 0u) ? ctxIdx : kGlobalContextIdx;
            for (uint32_t i = 0u; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].scope != wantScope ||
                    creds_[i].contextIdx != wantIdx ||
                    creds_[i].credType != kCredTypePasscodeValidated) {
                    continue;
                }
                if (creds_[i].verifyCache == VerifyCache::Passed &&
                    creds_[i].verifyEpoch == secretEpoch &&
                    (creds_[i].expiresAtMs == 0u || now < creds_[i].expiresAtMs)) {
                    plan.cachedValid = true;
                    plan.cachedPassed = true;
                    plan.needVerifyPasscode = false;
                    return;
                }
            }
        }
        // Priority 2: candidate passphrase in context credentials, then global credentials.
        for (uint32_t pass = 0u; pass < 2u; ++pass) {
            if (pass == 0u && !hasCtx) continue;
            const uint32_t wantScope = (pass == 0u) ? kScopeContext : kScopeGlobal;
            const uint32_t wantIdx = (pass == 0u) ? ctxIdx : kGlobalContextIdx;
            for (uint32_t i = 0u; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].scope != wantScope ||
                    creds_[i].contextIdx != wantIdx || creds_[i].credType != kCredTypePassphrase) {
                    continue;
                }
                const uint8_t *pw = nullptr;
                size_t pwLen = 0u;
                if (extractPassphraseFromCred(creds_[i], pw, pwLen) && pwLen <= kMaxPasscodeBytes) {
                    plan.credIndex = i;
                    plan.credSerial = creds_[i].serial;
                    if (creds_[i].verifyCache != VerifyCache::Unchecked &&
                        creds_[i].verifyEpoch == secretEpoch) {
                        plan.cachedValid = true;
                        plan.cachedPassed = (creds_[i].verifyCache == VerifyCache::Passed);
                    } else {
                        memcpy(plan.candidate, pw, pwLen);
                        plan.candidateLen = pwLen;
                        plan.needVerifyPasscode = true;
                    }
                    return;
                }
            }
        }
        // Fallback: dataType=7 or dataType=5 stored directly on the context.
        if (hasCtx) {
            const DataSlot *ds = findDataSlot(ctxIdx, kDataTypeExtractablePasscode);
            if (!ds) ds = findDataSlot(ctxIdx, kDataTypeSecurePasscode);
            if (ds && ds->len > 0u && ds->len <= kMaxPasscodeBytes) {
                memcpy(plan.candidate, ds->data, ds->len);
                plan.candidateLen = ds->len;
                plan.needVerifyPasscode = true;
            }
        }
    }

    int32_t storePasscodeValidatedSlot(uint32_t scope, uint32_t ctxIdx,
                                       uint64_t secretEpoch, uint64_t expiresAtMs) {
        CredentialSlot *existing = nullptr;
        CredentialSlot *freeSlot = nullptr;
        CredentialSlot *oldestVerify = nullptr;
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].scope == scope && creds_[i].contextIdx == ctxIdx &&
                creds_[i].credType == kCredTypePasscodeValidated && creds_[i].purpose == 0u) {
                existing = &creds_[i];
                break;
            }
            if (!creds_[i].active && !freeSlot) {
                freeSlot = &creds_[i];
            } else if (creds_[i].active && creds_[i].fromKeybagVerify &&
                       !(creds_[i].scope == kScopeGlobal && scope == kScopeContext)) {
                if (!oldestVerify || creds_[i].serial < oldestVerify->serial) {
                    oldestVerify = &creds_[i];
                }
            }
        }
        CredentialSlot *target = existing ? existing : (freeSlot ? freeSlot : oldestVerify);
        if (!target) return kErrOutOfMemory;
        target->wipe();
        target->active = true;
        target->scope = scope;
        target->contextIdx = ctxIdx;
        target->credType = kCredTypePasscodeValidated;
        target->purpose = 0u;
        target->serial = ++credSerial_;
        target->verifyEpoch = secretEpoch;
        target->expiresAtMs = expiresAtMs;
        target->verifyCache = VerifyCache::Passed;
        target->fromKeybagVerify = true;
        return kErrSuccess;
    }

    bool findContext(const uint8_t handle[kHandleBytes], const Callbacks &cb, uint32_t &idxOut) {
        idxOut = kGlobalContextIdx;
        if (!handle || isAllZero(handle, kHandleBytes)) return false;
        reclaimExpired(cb);
        for (uint32_t i = 0; i < kMaxContexts; ++i) {
            if (contexts_[i].active && aks_crypto::ctEqual(contexts_[i].handle, handle, kHandleBytes)) {
                contexts_[i].lastUseSeq = ++useSeq_;
                idxOut = i;
                return true;
            }
        }
        return false;
    }

    int32_t allocateContext(const Callbacks &cb, uint8_t flags, bool nonAutoDisposable, uint32_t &idxOut) {
        idxOut = kGlobalContextIdx;
        if (!cb.randomBytes) return kErrInternal;
        reclaimExpired(cb);
        size_t nonDisposableUsed = 0u;
        uint32_t slot = kMaxContexts;
        for (uint32_t i = 0; i < kMaxContexts; ++i) {
            if (contexts_[i].active) {
                if (contexts_[i].nonAutoDisposable) ++nonDisposableUsed;
            } else if (slot == kMaxContexts) {
                slot = i;
            }
        }
        if (nonAutoDisposable && nonDisposableUsed >= kMaxNonDisposableContexts) {
            return kErrOutOfMemory;
        }
        if (slot == kMaxContexts) {
            // Evict least-recently-used disposable context so long uptime never stalls creation
            // while keeping non-disposable contexts protected.
            uint32_t oldest = kMaxContexts;
            for (uint32_t i = 0u; i < kMaxContexts; ++i) {
                if (contexts_[i].nonAutoDisposable) continue;
                if (oldest == kMaxContexts || contexts_[i].lastUseSeq < contexts_[oldest].lastUseSeq) {
                    oldest = i;
                }
            }
            if (oldest == kMaxContexts) return kErrOutOfMemory;
            deleteContextByIndex(oldest);
            slot = oldest;
        }
        uint8_t h[kHandleBytes];
        uint8_t seed[kTransportSeedBytes];
        if (!cb.randomBytes(cb.ctx, h, sizeof h)) return kErrInternal;
        if (isAllZero(h, sizeof h)) h[0] = 1u;
        if (!cb.randomBytes(cb.ctx, seed, sizeof seed)) {
            aks_crypto::wipeMemory(h, sizeof h);
            return kErrInternal;
        }
        if (isAllZero(seed, sizeof seed)) seed[0] = 1u;
        contexts_[slot].wipe();
        contexts_[slot].active = true;
        contexts_[slot].nonAutoDisposable = nonAutoDisposable;
        memcpy(contexts_[slot].handle, h, sizeof h);
        memcpy(contexts_[slot].transportSeed, seed, sizeof seed);
        contexts_[slot].flags = flags;
        uint32_t tid = nextTrackingId_++;
        if (tid == 0u) tid = nextTrackingId_++;
        contexts_[slot].trackingId = tid;
        contexts_[slot].createdAtSec = cb.nowSeconds ? cb.nowSeconds(cb.ctx) : 0u;
        contexts_[slot].lastUseSeq = ++useSeq_;
        ++activeContexts_;
        aks_crypto::wipeMemory(h, sizeof h);
        aks_crypto::wipeMemory(seed, sizeof seed);
        idxOut = slot;
        return kErrSuccess;
    }

    int32_t storeDataSlot(uint32_t ctxIdx, uint32_t dataType, const uint8_t *data, uint32_t dataLen,
                          uint64_t createdAtMs) {
        if (dataType == 0u || dataLen > kMaxDataBytes) return kErrBadParameter;
        DataSlot *existing = nullptr;
        DataSlot *freeSlot = nullptr;
        for (size_t i = 0; i < kMaxDataEntries; ++i) {
            if (dataSlots_[i].active && dataSlots_[i].contextIdx == ctxIdx &&
                dataSlots_[i].dataType == dataType) {
                existing = &dataSlots_[i];
                break;
            }
            if (!dataSlots_[i].active && !freeSlot) freeSlot = &dataSlots_[i];
        }
        if (dataLen == 0u) {
            if (existing) existing->wipe();
            return kErrSuccess;
        }
        const uint64_t stampedMs = (createdAtMs == 0u) ? 1ULL : createdAtMs;
        if (existing && data == existing->data && dataLen == existing->len) {
            existing->createdAtMs = stampedMs;
            return kErrSuccess;
        }
        DataSlot *target = existing ? existing : freeSlot;
        if (!target) return kErrOutOfMemory;
        target->wipe();
        target->active = true;
        target->contextIdx = ctxIdx;
        target->dataType = dataType;
        target->len = dataLen;
        target->createdAtMs = stampedMs;
        memcpy(target->data, data, dataLen);
        return kErrSuccess;
    }

    const DataSlot *findDataSlot(uint32_t ctxIdx, uint32_t dataType) const {
        for (size_t i = 0; i < kMaxDataEntries; ++i) {
            if (dataSlots_[i].active && dataSlots_[i].contextIdx == ctxIdx &&
                dataSlots_[i].dataType == dataType) {
                return &dataSlots_[i];
            }
        }
        return nullptr;
    }

    static bool extractPassphraseFromCred(const CredentialSlot &c, const uint8_t *&ptrOut, size_t &lenOut) {
        ptrOut = nullptr;
        lenOut = 0u;
        if (!c.active || c.credType != kCredTypePassphrase || c.dataLen < 8u) return false;
        const uint32_t pwLen = aks_crypto::loadLe32(c.data + 4u);
        if (pwLen == 0u || pwLen > 0x80u || 8u + pwLen > c.dataLen) return false;
        ptrOut = c.data + 8u;
        lenOut = pwLen;
        return true;
    }

    // Encodes a 24-byte VerifyPolicy response: [u32 satisfied][16B ACMRequirement header][4B flags]
    // or a BiometryMatched requirement when biometryOnly is requested.
    static int32_t encodeVerifyResponse(bool satisfied, bool biometryOnly,
                                        uint8_t *out, size_t outCap, size_t &outLen) {
        outLen = 0u;
        if (biometryOnly && !satisfied) {
            constexpr uint32_t kBioDataLen = 0xddu;
            constexpr size_t kTotal = 4u + 16u + kBioDataLen;
            if (!out || outCap < kTotal) return kErrBadParameter;
            memset(out, 0, kTotal);
            aks_crypto::storeLe32(out + 0u, 0u);
            aks_crypto::storeLe32(out + 4u, kReqTypeBiometryMatched);
            aks_crypto::storeLe32(out + 8u, kReqStateNotSatisfied);
            aks_crypto::storeLe32(out + 12u, 1u);
            aks_crypto::storeLe32(out + 16u, kBioDataLen);
            outLen = kTotal;
            return kErrSuccess;
        }
        constexpr size_t kTotal = 4u + 16u + 4u;  // 24 B
        if (!out || outCap < kTotal) return kErrBadParameter;
        memset(out, 0, kTotal);
        aks_crypto::storeLe32(out + 0u, satisfied ? 1u : 0u);
        aks_crypto::storeLe32(out + 4u, kReqTypePasscodeValidated);
        aks_crypto::storeLe32(out + 8u, satisfied ? kReqStateSatisfied : kReqStateNotSatisfied);
        aks_crypto::storeLe32(out + 12u, 1u);
        aks_crypto::storeLe32(out + 16u, 4u);
        aks_crypto::storeLe32(out + 20u, 0u);
        outLen = kTotal;
        return kErrSuccess;
    }

    int32_t handleGetEnvVar(uint32_t varId, uint8_t *out, size_t outCap, size_t &outLen,
                            const Callbacks &cb) {
        outLen = 0u;
        if (varId == kEnvPoolInfo) {
            // 24C101 LocalAuthenticationCore -[LACACMPoolsInfo _update] (varId 69 / 0x45):
            // 26-byte payload with 4 little-endian uint16_t fields:
            //   +0x00: totalPoolSize, +0x02: nonDisposablePoolSize,
            //   +0x06: disposableUsed, +0x08: nonDisposableUsed.
            constexpr size_t kPoolLen = 26u;
            if (!out || outCap < kPoolLen) return kErrBadParameter;
            reclaimExpired(cb);
            uint16_t disposableUsed = 0u;
            uint16_t nonDisposableUsed = 0u;
            for (size_t i = 0; i < kMaxContexts; ++i) {
                if (!contexts_[i].active) continue;
                if (contexts_[i].nonAutoDisposable) {
                    ++nonDisposableUsed;
                } else {
                    ++disposableUsed;
                }
            }
            memset(out, 0, kPoolLen);
            storeLe16(out + 0u, static_cast<uint16_t>(kMaxContexts));
            storeLe16(out + 2u, static_cast<uint16_t>(kMaxNonDisposableContexts));
            storeLe16(out + 6u, disposableUsed);
            storeLe16(out + 8u, nonDisposableUsed);
            outLen = kPoolLen;
            return kErrSuccess;
        }
        if (varId == kEnvMonotonicTimeMs) {
            if (!out || outCap < 8u) return kErrBadParameter;
            aks_crypto::storeLe64(out, nowMs(cb));
            outLen = 8u;
            return kErrSuccess;
        }
        for (size_t i = 0; i < kMaxEnvEntries; ++i) {
            if (env_[i].active && env_[i].varId == varId) {
                if (env_[i].len > outCap || (env_[i].len > 0u && !out)) return kErrBadParameter;
                if (env_[i].len > 0u) memcpy(out, env_[i].val, env_[i].len);
                outLen = env_[i].len;
                return kErrSuccess;
            }
        }
        switch (varId) {
        case kEnvBiometryPresent:
        case kEnvBuiltinBiometry:
            if (!out || outCap < 1u) return kErrBadParameter;
            out[0] = biometryPresent_ ? 1u : 0u;
            outLen = 1u;
            return kErrSuccess;
        case kEnvDtoState:
        case kEnvDtoEnabled:
            if (!out || outCap < 1u) return kErrBadParameter;
            out[0] = 0u;
            outLen = 1u;
            return kErrSuccess;
        case kEnvDoaOrNoPasscode:
            if (!out || outCap < 1u) return kErrBadParameter;
            out[0] = 1u;
            outLen = 1u;
            return kErrSuccess;
        case kEnvRatchetConfig: {
            // 56 B ACMRatchetConfig: 5 non-zero uint64_t ms timers + 16 B trailing.
            constexpr size_t kCfgLen = 0x38u;
            if (!out || outCap < kCfgLen) return kErrBadParameter;
            memset(out, 0, kCfgLen);
            constexpr uint64_t kOneHourMs = 3600000ULL;
            for (size_t i = 0; i < 5u; ++i) {
                aks_crypto::storeLe64(out + i * 8u, kOneHourMs);
            }
            outLen = kCfgLen;
            return kErrSuccess;
        }
        default:
            return kErrNotFound;
        }
    }

    int32_t handleSetEnvVar(uint32_t varId, const uint8_t *val, uint32_t valLen) {
        if (varId == kEnvPoolInfo || varId == kEnvMonotonicTimeMs) return kErrNotAllowed;
        if (valLen > kMaxEnvValueBytes || (valLen > 0u && !val)) return kErrBadParameter;
        EnvSlot *existing = nullptr;
        EnvSlot *freeSlot = nullptr;
        for (size_t i = 0; i < kMaxEnvEntries; ++i) {
            if (env_[i].active && env_[i].varId == varId) {
                existing = &env_[i];
                break;
            }
            if (!env_[i].active && !freeSlot) freeSlot = &env_[i];
        }
        EnvSlot *target = existing ? existing : freeSlot;
        if (!target) return kErrOutOfMemory;
        target->wipe();
        target->active = true;
        target->varId = varId;
        target->len = valLen;
        if (valLen > 0u) memcpy(target->val, val, valLen);
        return kErrSuccess;
    }

    int32_t handleAddCredential(const uint8_t *payload, size_t payloadLen, bool replacePassphrase,
                                const Callbacks &cb) {
        if (payloadLen < 0x34u) return kErrBadParameter;
        const uint8_t *handle = payload;
        const uint32_t credType = aks_crypto::loadLe32(payload + 0x10u);
        const uint32_t field04 = aks_crypto::loadLe32(payload + 0x14u);
        const uint32_t field08 = aks_crypto::loadLe32(payload + 0x18u);
        const uint32_t prop5 = aks_crypto::loadLe32(payload + 0x1cu);
        const uint32_t dataLen = aks_crypto::loadLe32(payload + 0x2cu);
        if (dataLen > kMaxCredDataBytes || 0x34u + static_cast<size_t>(dataLen) > payloadLen) {
            return kErrBadParameter;
        }
        const uint8_t *credData = payload + 0x30u;
        const uint32_t scope = aks_crypto::loadLe32(payload + 0x30u + dataLen);

        uint32_t ctxIdx = kGlobalContextIdx;
        if (scope == kScopeContext) {
            if (!findContext(handle, cb, ctxIdx)) return kErrNotFound;
        } else if (scope == kScopeGlobal) {
            ctxIdx = kGlobalContextIdx;
        } else {
            return kErrBadParameter;
        }

        const uint32_t purpose = (credType == kCredTypePassphrase && dataLen >= 4u)
                                     ? aks_crypto::loadLe32(credData)
                                     : 0u;
        if (replacePassphrase) {
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (creds_[i].active && creds_[i].scope == scope && creds_[i].contextIdx == ctxIdx &&
                    creds_[i].credType == kCredTypePassphrase) {
                    creds_[i].wipe();
                }
            }
        }

        CredentialSlot *existing = nullptr;
        CredentialSlot *freeSlot = nullptr;
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].scope == scope && creds_[i].contextIdx == ctxIdx &&
                creds_[i].credType == credType && creds_[i].purpose == purpose) {
                existing = &creds_[i];
                break;
            }
            if (!creds_[i].active && !freeSlot) freeSlot = &creds_[i];
        }
        CredentialSlot *target = existing ? existing : freeSlot;
        if (!target) return kErrOutOfMemory;
        target->wipe();
        target->active = true;
        target->scope = scope;
        target->contextIdx = ctxIdx;
        target->credType = credType;
        target->field04 = field04;
        target->field08 = field08;
        target->prop5 = prop5;
        target->purpose = purpose;
        target->dataLen = dataLen;
        target->serial = ++credSerial_;
        target->verifyCache = VerifyCache::Unchecked;
        if (dataLen > 0u) memcpy(target->data, credData, dataLen);
        return kErrSuccess;
    }

    int32_t handleSepControl(const uint8_t *payload, size_t payloadLen,
                             uint8_t *out, size_t outCap, size_t &outLen) const {
        outLen = 0u;
        // 24C101 _LibSer_SEPControl_Serialize: handle[16] + u32 paramCount + u32 dataLen + data[dataLen].
        if (payloadLen < 24u) return kErrBadParameter;
        const uint32_t dataLen = aks_crypto::loadLe32(payload + 20u);
        if (24u + static_cast<size_t>(dataLen) > payloadLen) return kErrBadParameter;
        const uint8_t *req = payload + 24u;
        if (dataLen >= 12u) {
            const uint32_t w0 = aks_crypto::loadLe32(req + 0u);
            const uint32_t w1 = aks_crypto::loadLe32(req + 4u);
            const uint32_t w2 = aks_crypto::loadLe32(req + 8u);
            if (w0 == 1u && w1 == 2u && w2 == 0u) {
                // DTO Ratchet status+config query: [u32(0x200), 512 bytes zeroed with byte[0x14a]=3].
                constexpr size_t kRatchetRespLen = 4u + 0x200u;
                if (!out || outCap < kRatchetRespLen) return kErrBadParameter;
                memset(out, 0, kRatchetRespLen);
                aks_crypto::storeLe32(out + 0u, 0x200u);
                out[4u + 0x14au] = 3u;  // +[LACDTOGracePeriodState nullInstance]
                outLen = kRatchetRespLen;
                return kErrSuccess;
            }
            if (w0 == 1u && w1 == 1u && w2 == 0u) {
                // DTO resetRatchet: [u32(0)] (4 B).
                if (!out || outCap < 4u) return kErrBadParameter;
                aks_crypto::storeLe32(out + 0u, 0u);
                outLen = 4u;
                return kErrSuccess;
            }
        }
        return kErrNotSupported;
    }

public:
    void init() {
        clearAll();
        loggingLevel_ = 0x28u;
        nextTrackingId_ = 1u;
        useSeq_ = 1u;
        credSerial_ = 1u;
    }

    void clearAll() {
        for (size_t i = 0; i < kMaxContexts; ++i) contexts_[i].wipe();
        for (size_t i = 0; i < kMaxDataEntries; ++i) dataSlots_[i].wipe();
        for (size_t i = 0; i < kMaxCredentials; ++i) creds_[i].wipe();
        for (size_t i = 0; i < kMaxEnvEntries; ++i) env_[i].wipe();
        aks_crypto::wipeMemory(transportScratch_, sizeof transportScratch_);
        activeContexts_ = 0u;
    }

    uint32_t activeContexts() const { return activeContexts_; }
    uint32_t loggingLevel() const { return loggingLevel_; }

    bool contextExists(const uint8_t handle[kHandleBytes], const Callbacks &cb) {
        uint32_t idx = kGlobalContextIdx;
        return findContext(handle, cb, idx);
    }

    // Internal kernel bridge for AppleKeyStoreState sel 9 / sel 15 / sel 42.
    // Extracts UTF-8 passcode from dataType=7, dataType=5, or credType=2 (PassphraseEntered).
    int32_t copyPasscode(const uint8_t handle[kHandleBytes], uint8_t *out, size_t *ioLen,
                         const Callbacks &cb) {
        if (!handle || !ioLen) return kErrBadParameter;
        const size_t cap = *ioLen;
        *ioLen = 0u;
        uint32_t ctxIdx = kGlobalContextIdx;
        if (!findContext(handle, cb, ctxIdx)) return kErrNotFound;

        // Priority 1: dataType=7 (MCExtractablePasscodeContextWrapper UTF-8 passcode).
        if (const DataSlot *ds = findDataSlot(ctxIdx, kDataTypeExtractablePasscode)) {
            if (!out || cap < ds->len) {
                *ioLen = ds->len;
                return kErrBadParameter;
            }
            if (ds->len > 0u) memcpy(out, ds->data, ds->len);
            *ioLen = ds->len;
            return kErrSuccess;
        }
        // Priority 2: dataType=5 (MCSecurePasscodeContextWrapper).
        if (const DataSlot *ds = findDataSlot(ctxIdx, kDataTypeSecurePasscode)) {
            if (!out || cap < ds->len) {
                *ioLen = ds->len;
                return kErrBadParameter;
            }
            if (ds->len > 0u) memcpy(out, ds->data, ds->len);
            *ioLen = ds->len;
            return kErrSuccess;
        }
        // Priority 3: passphrase credential (credType=2) attached to this context.
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].scope == kScopeContext &&
                creds_[i].contextIdx == ctxIdx && creds_[i].credType == kCredTypePassphrase) {
                const uint8_t *pw = nullptr;
                size_t pwLen = 0u;
                if (extractPassphraseFromCred(creds_[i], pw, pwLen)) {
                    if (!out || cap < pwLen) {
                        *ioLen = pwLen;
                        return kErrBadParameter;
                    }
                    memcpy(out, pw, pwLen);
                    *ioLen = pwLen;
                    return kErrSuccess;
                }
            }
        }
        return kErrNotFound;
    }

    // Records a validated device passcode from AKS sel=42 (kSelVerifyPassword).
    // Always writes a short-TTL kScopeGlobal kCredTypePasscodeValidated credential because
    // 24C101 callers (LocalAuthenticationUIService, Preferences) verify on caller-local
    // temporary ACMContexts that differ from coreauthd's policy context (e.g. ACMContext 20).
    // When optHandle resolves to an active context, mirrors the credential onto that context too.
    int32_t notePasscodeVerified(const uint8_t *optHandle, uint64_t secretEpoch, const Callbacks &cb) {
        reclaimExpiredCredentials(cb);
        const uint64_t now = nowMs(cb);
        constexpr uint64_t kMaxMs = 0xffffffffffffffffULL;
        const uint64_t exp = (kMaxMs - now < kPasscodeValidatedTtlMs) ? kMaxMs : (now + kPasscodeValidatedTtlMs);
        const int32_t globalRc = storePasscodeValidatedSlot(kScopeGlobal, kGlobalContextIdx, secretEpoch, exp);
        if (optHandle != nullptr) {
            uint32_t ctxIdx = kGlobalContextIdx;
            if (findContext(optHandle, cb, ctxIdx)) {
                (void)storePasscodeValidatedSlot(kScopeContext, ctxIdx, secretEpoch, exp);
            }
        }
        return globalRc;
    }

    // Revokes all kCredTypePasscodeValidated, kCredTypeBiometryMatched, and kernel-issued credentials.
    void clearPasscodeVerified() {
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active &&
                (creds_[i].credType == kCredTypePasscodeValidated ||
                 creds_[i].credType == kCredTypeBiometryMatched ||
                 creds_[i].fromKeybagVerify)) {
                creds_[i].wipe();
            }
        }
    }

    void setBiometryPresent(bool present) { biometryPresent_ = present; }
    bool biometryPresent() const { return biometryPresent_; }

    bool hasValidBiometryMatched(uint32_t ctxIdx, bool hasCtx, const Callbacks &cb) {
        reclaimExpiredCredentials(cb);
        const uint64_t now = nowMs(cb);
        for (uint32_t pass = 0u; pass < 2u; ++pass) {
            if (pass == 0u && !hasCtx) continue;
            const uint32_t wantScope = (pass == 0u) ? kScopeContext : kScopeGlobal;
            const uint32_t wantIdx = (pass == 0u) ? ctxIdx : kGlobalContextIdx;
            for (uint32_t i = 0u; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].scope != wantScope ||
                    creds_[i].contextIdx != wantIdx ||
                    creds_[i].credType != kCredTypeBiometryMatched) {
                    continue;
                }
                if (creds_[i].verifyCache == VerifyCache::Passed &&
                    (creds_[i].expiresAtMs == 0u || now < creds_[i].expiresAtMs)) {
                    return true;
                }
            }
        }
        return false;
    }

    int32_t noteBiometryMatched(const uint8_t *optHandle, uint32_t userId, uint32_t scope,
                                const uint8_t identityUuid[16], const uint8_t catacombUuid[16],
                                const uint8_t dbHash[32], const uint8_t keybagUuid[16],
                                const Callbacks &cb) {
        reclaimExpiredCredentials(cb);
        uint32_t ctxIdx = kGlobalContextIdx;
        if (scope == kScopeContext) {
            if (!optHandle || !findContext(optHandle, cb, ctxIdx)) return kErrNotFound;
        } else if (scope == kScopeGlobal) {
            ctxIdx = kGlobalContextIdx;
        } else {
            return kErrBadParameter;
        }
        CredentialSlot *existing = nullptr;
        CredentialSlot *freeSlot = nullptr;
        CredentialSlot *oldestBio = nullptr;
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].scope == scope && creds_[i].contextIdx == ctxIdx &&
                creds_[i].credType == kCredTypeBiometryMatched) {
                existing = &creds_[i];
                break;
            }
            if (!creds_[i].active && !freeSlot) {
                freeSlot = &creds_[i];
            } else if (creds_[i].active && creds_[i].credType == kCredTypeBiometryMatched) {
                if (!oldestBio || creds_[i].serial < oldestBio->serial) oldestBio = &creds_[i];
            }
        }
        CredentialSlot *target = existing ? existing : (freeSlot ? freeSlot : oldestBio);
        if (!target) return kErrOutOfMemory;
        target->wipe();
        target->active = true;
        target->scope = scope;
        target->contextIdx = ctxIdx;
        target->credType = kCredTypeBiometryMatched;
        target->serial = ++credSerial_;
        const uint64_t now = nowMs(cb);
        constexpr uint64_t kMaxMs = 0xffffffffffffffffULL;
        target->expiresAtMs = (kMaxMs - now < kBiometryMatchedTtlMs) ? kMaxMs : (now + kBiometryMatchedTtlMs);
        target->verifyCache = VerifyCache::Passed;
        target->dataLen = static_cast<uint32_t>(kBiometryCredDataBytes);
        aks_crypto::storeLe32(target->data + 0u, kBioFlagTouchId);
        if (identityUuid) memcpy(target->data + 4u, identityUuid, 16u);
        if (catacombUuid) memcpy(target->data + 20u, catacombUuid, 16u);
        if (dbHash) memcpy(target->data + 36u, dbHash, 32u);
        if (keybagUuid) memcpy(target->data + 68u, keybagUuid, 16u);
        aks_crypto::storeLe32(target->data + 84u, userId);
        return kErrSuccess;
    }

    void clearBiometryMatched() {
        for (size_t i = 0; i < kMaxCredentials; ++i) {
            if (creds_[i].active && creds_[i].credType == kCredTypeBiometryMatched) {
                creds_[i].wipe();
            }
        }
    }

    // Phase 1 of lock-free VerifyPolicy (call under ACM lock): parses 0x03 request and
    // extracts any candidate passphrase so KDF verification can run outside the ACM lock.
    void prepareVerifyPolicy(const uint8_t *payload, size_t payloadLen,
                             uint8_t *out, size_t outCap, const Callbacks &cb,
                             VerifyPolicyPlan &plan, uint64_t secretEpoch = 0u) {
        plan = VerifyPolicyPlan{};
        plan.verifyEpoch = secretEpoch;
        if (payloadLen < kHandleBytes + 2u) {
            plan.handledImmediately = true;
            plan.immediateRc = kErrBadParameter;
            return;
        }
        uint32_t ctxIdx = kGlobalContextIdx;
        if (!findContext(payload, cb, ctxIdx)) {
            plan.handledImmediately = true;
            plan.immediateRc = kErrNotFound;
            return;
        }
        // Policy C-string starts at +0x10, max 128 chars + NUL.
        size_t nulPos = kHandleBytes;
        while (nulPos < payloadLen && nulPos < kHandleBytes + kMaxPolicyNameBytes + 1u &&
               payload[nulPos] != 0u) {
            ++nulPos;
        }
        if (nulPos >= payloadLen || payload[nulPos] != 0u) {
            plan.handledImmediately = true;
            plan.immediateRc = kErrBadParameter;
            return;
        }
        const char *policy = reinterpret_cast<const char *>(payload + kHandleBytes);
        const size_t afterStr = nulPos + 1u;
        if (afterStr < payloadLen) plan.preflight = (payload[afterStr] != 0u);

        plan.allowNoPasscode = containsIgnoreCase(policy, "nopasscode");
        plan.isRatchetPolicy = containsIgnoreCase(policy, "ratchet") || containsIgnoreCase(policy, "dimple");
        const bool mentionsBio = containsIgnoreCase(policy, "biometr");
        const bool allowsFallback = containsIgnoreCase(policy, "passcode") ||
                                    containsIgnoreCase(policy, "orwatch") ||
                                    containsIgnoreCase(policy, "orcompanion") ||
                                    plan.isRatchetPolicy || plan.allowNoPasscode;
        plan.biometryOnly = mentionsBio && !allowsFallback;

        if (mentionsBio && hasValidBiometryMatched(ctxIdx, true, cb)) {
            plan.handledImmediately = true;
            plan.immediateRc = encodeVerifyResponse(true, false, out, outCap, plan.immediateOutLen);
            return;
        }
        if (plan.biometryOnly) {
            plan.handledImmediately = true;
            plan.immediateRc = encodeVerifyResponse(false, true, out, outCap, plan.immediateOutLen);
            return;
        }

        plan.needKeybagState = true;
        locatePasscodeCredentialOrCandidate(ctxIdx, true, plan, secretEpoch, cb);
    }

    // Phase 1 of lock-free VerifyAclConstraint (0x0b) / VerifyAclConstraintForOperation (0x20).
    // Wire layout matches 24C101 coreauthd serializer 0x100021a78.
    void prepareVerifyAclConstraint(uint8_t op, const uint8_t *payload, size_t payloadLen,
                                    uint8_t *out, size_t outCap, const Callbacks &cb,
                                    VerifyPolicyPlan &plan, uint64_t secretEpoch = 0u) {
        plan = VerifyPolicyPlan{};
        plan.verifyEpoch = secretEpoch;
        // 24C101 0x100021a78: op 0x0b header is handle(16)+aclLen(4)+preflight(1)+paramCount(4)=25 B (0x19);
        // op 0x20 adds opLen(4)=29 B (0x1d).
        const size_t minLen = (op == kOpVerifyAclConstraintForOperation) ? 0x1du : 0x19u;
        if (!payload || payloadLen < minLen) {
            plan.handledImmediately = true;
            plan.immediateRc = kErrBadParameter;
            return;
        }
        bool hasCtx = false;
        uint32_t ctxIdx = kGlobalContextIdx;
        if (!isAllZero(payload, kHandleBytes)) {
            if (!findContext(payload, cb, ctxIdx)) {
                plan.handledImmediately = true;
                plan.immediateRc = kErrNotFound;
                return;
            }
            hasCtx = true;
        }
        const uint32_t aclLen = aks_crypto::loadLe32(payload + 0x10u);
        size_t pos = 0x14u;
        if (aclLen > payloadLen - pos) {
            plan.handledImmediately = true;
            plan.immediateRc = kErrBadParameter;
            return;
        }
        const uint8_t *aclPtr = payload + pos;
        pos += aclLen;
        if (op == kOpVerifyAclConstraintForOperation) {
            if (payloadLen - pos < 4u) {
                plan.handledImmediately = true;
                plan.immediateRc = kErrBadParameter;
                return;
            }
            const uint32_t opLen = aks_crypto::loadLe32(payload + pos);
            pos += 4u;
            if (opLen > payloadLen - pos) {
                plan.handledImmediately = true;
                plan.immediateRc = kErrBadParameter;
                return;
            }
            pos += opLen;
        }
        if (payloadLen - pos < 5u) {
            plan.handledImmediately = true;
            plan.immediateRc = kErrBadParameter;
            return;
        }
        plan.preflight = (payload[pos] != 0u);

        const bool mentionsBio = bytesContainIgnoreCase(aclPtr, aclLen, "cbio") ||
                                 bytesContainIgnoreCase(aclPtr, aclLen, "biometr");
        const bool mentionsPass = bytesContainIgnoreCase(aclPtr, aclLen, "passcode") ||
                                  bytesContainIgnoreCase(aclPtr, aclLen, "deviceowner") ||
                                  bytesContainIgnoreCase(aclPtr, aclLen, "cup") ||
                                  bytesContainIgnoreCase(aclPtr, aclLen, "cpo");
        const bool isRatchet = bytesContainIgnoreCase(aclPtr, aclLen, "ratchet") ||
                               bytesContainIgnoreCase(aclPtr, aclLen, "dimple");
        const bool allowNoPass = bytesContainIgnoreCase(aclPtr, aclLen, "nopasscode");

        if (!mentionsBio && !mentionsPass && !isRatchet) {
            plan.handledImmediately = true;
            plan.immediateRc = encodeVerifyResponse(true, false, out, outCap, plan.immediateOutLen);
            return;
        }
        if (mentionsBio && hasValidBiometryMatched(ctxIdx, hasCtx, cb)) {
            plan.handledImmediately = true;
            plan.immediateRc = encodeVerifyResponse(true, false, out, outCap, plan.immediateOutLen);
            return;
        }
        if (mentionsBio && !mentionsPass && !isRatchet && !allowNoPass) {
            plan.biometryOnly = true;
            plan.handledImmediately = true;
            plan.immediateRc = encodeVerifyResponse(false, true, out, outCap, plan.immediateOutLen);
            return;
        }

        plan.needKeybagState = true;
        plan.allowNoPasscode = allowNoPass;
        plan.isRatchetPolicy = isRatchet;
        locatePasscodeCredentialOrCandidate(ctxIdx, hasCtx, plan, secretEpoch, cb);
    }

    // Phase 3 of lock-free VerifyPolicy (call under ACM lock after external keybag check).
    int32_t finishVerifyPolicy(const VerifyPolicyPlan &plan, bool hasPasscode,
                               bool verifyAttempted, bool verifyPassed,
                               uint8_t *out, size_t outCap, size_t &outLen,
                               bool cacheResult = true, uint64_t secretEpoch = 0u) {
        if (plan.handledImmediately) {
            outLen = plan.immediateOutLen;
            return plan.immediateRc;
        }
        if (verifyAttempted && cacheResult && plan.credIndex < kMaxCredentials &&
            creds_[plan.credIndex].active && creds_[plan.credIndex].serial == plan.credSerial) {
            creds_[plan.credIndex].verifyCache = verifyPassed ? VerifyCache::Passed : VerifyCache::Failed;
            creds_[plan.credIndex].verifyEpoch = secretEpoch;
        }
        bool satisfied = false;
        if (!hasPasscode) {
            // No passcode set on device: NoPasscode and disabled-DTO Ratchet policies pass cleanly;
            // standard DeviceOwnerAuthentication stays fail-closed (not satisfied).
            satisfied = plan.allowNoPasscode || plan.isRatchetPolicy;
        } else if (plan.cachedValid) {
            satisfied = plan.cachedPassed;
        } else if (verifyAttempted) {
            satisfied = verifyPassed;
        }
        return encodeVerifyResponse(satisfied, false, out, outCap, outLen);
    }

    // Dispatches any non-VerifyPolicy "DRCS" v2 command synchronously under ACM lock.
    int32_t dispatchSimpleCommand(const uint8_t *in, size_t inLen,
                                  uint8_t *out, size_t outCap, size_t &outLen,
                                  const Callbacks &cb) {
        outLen = 0u;
        if (!in || inLen < kCmdHeaderBytes) return kErrBadParameter;
        const uint32_t magic = aks_crypto::loadLe32(in);
        const uint8_t op = in[4];
        const uint8_t sub = in[5];
        const uint8_t version = in[7];
        if (magic != kCmdMagic || version != kCmdVersion) return kErrBadParameter;

        const uint8_t *payload = in + kCmdHeaderBytes;
        const size_t payloadLen = inLen - kCmdHeaderBytes;

        switch (op) {
        case kOpContextCreateLegacy: {
            if (!out || outCap < 17u) return kErrBadParameter;
            uint32_t idx = 0u;
            int32_t rc = allocateContext(cb, 0u, false, idx);
            if (rc != kErrSuccess) return rc;
            memcpy(out, contexts_[idx].handle, kHandleBytes);
            out[16] = contexts_[idx].flags;
            outLen = 17u;
            return kErrSuccess;
        }
        case kOpContextCreateTracking:
        case kOpContextCreateNonAuto: {
            if (!out || outCap < 21u) return kErrBadParameter;
            uint32_t idx = 0u;
            const bool nonAuto = (op == kOpContextCreateNonAuto);
            int32_t rc = allocateContext(cb, 0u, nonAuto, idx);
            if (rc != kErrSuccess) return rc;
            // 24C101 _LibCall_ACMContextCreate: [0..15] handle, [16] u8 flags, [17..20] u32 trackingNumber (LE).
            memcpy(out, contexts_[idx].handle, kHandleBytes);
            out[16] = contexts_[idx].flags;
            aks_crypto::storeLe32(out + 17u, contexts_[idx].trackingId);
            outLen = 21u;
            return kErrSuccess;
        }
        case kOpCreateWithExtFormV1:
        case kOpCreateWithExtFormV2: {
            if (payloadLen < kHandleBytes) return kErrBadParameter;
            uint32_t idx = 0u;
            if (!findContext(payload, cb, idx)) return kErrNotFound;
            if (op == kOpCreateWithExtFormV2) {
                // Exact 9 B: [0..3] u32 exists(1), [4] u8 ctxFlag, [5..8] u32 trackingNumber.
                if (!out || outCap < 9u) return kErrBadParameter;
                aks_crypto::storeLe32(out + 0u, 1u);
                out[4] = contexts_[idx].flags;
                aks_crypto::storeLe32(out + 5u, contexts_[idx].trackingId);
                outLen = 9u;
            } else {
                // Exact 5 B: [0..3] u32 exists(1), [4] u8 ctxFlag.
                if (!out || outCap < 5u) return kErrBadParameter;
                aks_crypto::storeLe32(out + 0u, 1u);
                out[4] = contexts_[idx].flags;
                outLen = 5u;
            }
            return kErrSuccess;
        }
        case kOpContextDelete: {
            if (payloadLen < kHandleBytes) return kErrBadParameter;
            uint32_t idx = 0u;
            if (!findContext(payload, cb, idx)) return kErrNotFound;
            deleteContextByIndex(idx);
            return kErrSuccess;
        }
        case kOpContextActivate: {
            if (payloadLen < kHandleBytes) return kErrBadParameter;
            uint32_t idx = 0u;
            return findContext(payload, cb, idx) ? kErrSuccess : kErrNotFound;
        }
        case kOpContextSetData: {
            if (payloadLen < 0x18u) return kErrBadParameter;
            uint32_t ctxIdx = 0u;
            if (!findContext(payload, cb, ctxIdx)) return kErrNotFound;
            const uint32_t dataType = aks_crypto::loadLe32(payload + 0x10u);
            const uint32_t dataLen = aks_crypto::loadLe32(payload + 0x14u);
            if (dataType == 0u) return kErrBadParameter;
            if (dataType == kDataTypeTransportSeed) return kErrNotAllowed;
            if (static_cast<size_t>(dataLen) > payloadLen - 0x18u) {
                return kErrBadParameter;
            }
            const uint8_t *wireData = payload + 0x18u;
            const uint8_t *params = wireData + dataLen;
            const size_t paramsLen = payloadLen - 0x18u - static_cast<size_t>(dataLen);
            uint8_t encVer = 0u;
            if (!parseTransportEncVersion(params, paramsLen, encVer) || encVer > 2u) {
                return kErrBadParameter;
            }
            if (encVer == 0u || dataLen == 0u) {
                if (dataLen > kMaxDataBytes) return kErrBadParameter;
                return storeDataSlot(ctxIdx, dataType, wireData, dataLen, nowMs(cb));
            }
            const size_t overhead = (encVer == 2u) ? kTransportV2Overhead : kTransportV1Overhead;
            if (dataLen < overhead) return kErrBadParameter;
            const size_t plainLen = static_cast<size_t>(dataLen) - overhead;
            if (plainLen > kMaxDataBytes) return kErrBadParameter;
            if (encVer == 2u && wireData[0] != 2u) return kErrBadParameter;
            const uint8_t *iv = wireData + (encVer == 2u ? 1u : 0u);
            const uint8_t *ct = iv + kTransportIvBytes;
            const uint8_t *tag = ct + plainLen;
            if (!ensureTransportSeed(ctxIdx, cb)) return kErrInternal;
            uint8_t key[32];
            if (!deriveTransportKey(ctxIdx, encVer, key)) return kErrInternal;
            const bool decOk = aks_crypto::aes256GcmDecrypt(
                key, iv, kTransportIvBytes, ct, plainLen, tag,
                plainLen > 0u ? transportScratch_ : nullptr);
            aks_crypto::wipeMemory(key, sizeof key);
            if (!decOk) {
                aks_crypto::wipeMemory(transportScratch_, sizeof transportScratch_);
                return kErrBadParameter;
            }
            const int32_t storeRc = storeDataSlot(
                ctxIdx, dataType, plainLen > 0u ? transportScratch_ : nullptr,
                static_cast<uint32_t>(plainLen), nowMs(cb));
            aks_crypto::wipeMemory(transportScratch_, sizeof transportScratch_);
            return storeRc;
        }
        case kOpContextGetData: {
            if (payloadLen < 0x15u) return kErrBadParameter;
            uint32_t ctxIdx = 0u;
            if (!findContext(payload, cb, ctxIdx)) return kErrNotFound;
            const uint32_t rawDataType = aks_crypto::loadLe32(payload + 0x10u);
            const uint8_t getSizeOnly = payload[0x14u];
            const uint32_t propId = rawDataType >> 16u;
            const uint32_t baseType = rawDataType & 0xffffu;
            if (baseType == 0u) return kErrBadParameter;
            if (propId != 0u) {
                if (propId != kDataPropCreationTime) return kErrNotSupported;
                const DataSlot *ds = findDataSlot(ctxIdx, baseType);
                if (!ds) return kErrNotFound;
                if (getSizeOnly != 0u) {
                    if (!out || outCap < 4u) return kErrBadParameter;
                    aks_crypto::storeLe32(out, 8u);
                    outLen = 4u;
                    return kErrSuccess;
                }
                if (!out || outCap < 8u) return kErrBadParameter;
                const uint64_t ts = (ds->createdAtMs == 0u) ? 1ULL : ds->createdAtMs;
                aks_crypto::storeLe64(out, ts);
                outLen = 8u;
                return kErrSuccess;
            }
            if (baseType == kDataTypeTransportSeed) {
                if (!ensureTransportSeed(ctxIdx, cb)) return kErrInternal;
                if (getSizeOnly != 0u) {
                    if (!out || outCap < 4u) return kErrBadParameter;
                    aks_crypto::storeLe32(out, static_cast<uint32_t>(kTransportSeedBytes));
                    outLen = 4u;
                    return kErrSuccess;
                }
                if (!out || outCap < kTransportSeedBytes) return kErrBadParameter;
                memcpy(out, contexts_[ctxIdx].transportSeed, kTransportSeedBytes);
                outLen = kTransportSeedBytes;
                return kErrSuccess;
            }
            const DataSlot *ds = findDataSlot(ctxIdx, baseType);
            if (!ds) return kErrNotFound;
            uint8_t encVer = 0u;
            if (!parseTransportEncVersion(payload + 0x15u, payloadLen - 0x15u, encVer) || encVer > 2u) {
                return kErrBadParameter;
            }
            if (encVer == 0u || ds->len == 0u) {
                if (getSizeOnly != 0u) {
                    if (!out || outCap < 4u) return kErrBadParameter;
                    aks_crypto::storeLe32(out, ds->len);
                    outLen = 4u;
                    return kErrSuccess;
                }
                if (ds->len > outCap || (ds->len > 0u && !out)) return kErrBadParameter;
                if (ds->len > 0u) memcpy(out, ds->data, ds->len);
                outLen = ds->len;
                return kErrSuccess;
            }
            const size_t overhead = (encVer == 2u) ? kTransportV2Overhead : kTransportV1Overhead;
            const size_t needLen = static_cast<size_t>(ds->len) + overhead;
            if (getSizeOnly != 0u) {
                if (!out || outCap < 4u) return kErrBadParameter;
                aks_crypto::storeLe32(out, static_cast<uint32_t>(needLen));
                outLen = 4u;
                return kErrSuccess;
            }
            if (!out || outCap < needLen) return kErrBadParameter;
            if (!cb.randomBytes) return kErrInternal;
            if (!ensureTransportSeed(ctxIdx, cb)) return kErrInternal;
            uint8_t iv[kTransportIvBytes];
            if (!cb.randomBytes(cb.ctx, iv, sizeof iv)) return kErrInternal;
            uint8_t key[32];
            if (!deriveTransportKey(ctxIdx, encVer, key)) {
                aks_crypto::wipeMemory(iv, sizeof iv);
                return kErrInternal;
            }
            size_t pos = 0u;
            if (encVer == 2u) out[pos++] = 2u;
            memcpy(out + pos, iv, kTransportIvBytes);
            pos += kTransportIvBytes;
            uint8_t *ctOut = out + pos;
            uint8_t *tagOut = ctOut + ds->len;
            const bool encOk = aks_crypto::aes256GcmEncrypt(
                key, iv, sizeof iv, ds->data, ds->len, ctOut, tagOut);
            aks_crypto::wipeMemory(key, sizeof key);
            aks_crypto::wipeMemory(iv, sizeof iv);
            if (!encOk) {
                aks_crypto::wipeMemory(out, needLen);
                return kErrInternal;
            }
            outLen = needLen;
            return kErrSuccess;
        }
        case kOpContextCopyData: {
            if (payloadLen < 0x2cu) return kErrBadParameter;
            const uint32_t ver = aks_crypto::loadLe32(payload + 0x00u);
            if (ver != 1u) return kErrBadParameter;
            uint32_t srcIdx = 0u, dstIdx = 0u;
            if (!findContext(payload + 0x04u, cb, srcIdx)) return kErrNotFound;
            if (!findContext(payload + 0x14u, cb, dstIdx)) return kErrNotFound;
            const uint32_t dataType = aks_crypto::loadLe32(payload + 0x24u);
            if (dataType == 0u) return kErrBadParameter;
            if (dataType == kDataTypeTransportSeed) return kErrNotAllowed;
            const DataSlot *src = findDataSlot(srcIdx, dataType);
            if (!src) return kErrNotFound;
            if (srcIdx == dstIdx) return kErrSuccess;
            const uint64_t copyTs = (src->createdAtMs != 0u) ? src->createdAtMs : nowMs(cb);
            return storeDataSlot(dstIdx, dataType, src->data, src->len, copyTs);
        }
        case kOpAddCredential:
            return handleAddCredential(payload, payloadLen, false, cb);
        case kOpReplacePassphrase:
            return handleAddCredential(payload, payloadLen, true, cb);
        case kOpContainsCredType: {
            if (payloadLen < 24u || !out || outCap < 4u) return kErrBadParameter;
            reclaimExpiredCredentials(cb);
            const uint32_t credType = aks_crypto::loadLe32(payload + 16u);
            const uint32_t scope = aks_crypto::loadLe32(payload + 20u);
            uint32_t ctxIdx = kGlobalContextIdx;
            const bool haveCtx = (scope != kScopeGlobal) && findContext(payload, cb, ctxIdx);
            if (scope == kScopeContext && !haveCtx) return kErrNotFound;
            uint32_t found = 0u;
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].credType != credType) continue;
                const bool matchCtx = haveCtx && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx;
                const bool matchGlob = creds_[i].scope == kScopeGlobal;
                if ((scope == kScopeContext && matchCtx) ||
                    (scope == kScopeGlobal && matchGlob) ||
                    (scope != kScopeContext && scope != kScopeGlobal && (matchCtx || matchGlob))) {
                    found = 1u;
                    break;
                }
            }
            aks_crypto::storeLe32(out, found);
            outLen = 4u;
            return kErrSuccess;
        }
        case kOpContainsPassphrasePurpose: {
            if (payloadLen < 24u || !out || outCap < 4u) return kErrBadParameter;
            const uint32_t purpose = aks_crypto::loadLe32(payload + 16u);
            const uint32_t scope = aks_crypto::loadLe32(payload + 20u);
            uint32_t ctxIdx = kGlobalContextIdx;
            const bool haveCtx = (scope != kScopeGlobal) && findContext(payload, cb, ctxIdx);
            if (scope == kScopeContext && !haveCtx) return kErrNotFound;
            uint32_t found = 0u;
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].credType != kCredTypePassphrase ||
                    creds_[i].purpose != purpose) {
                    continue;
                }
                const bool matchCtx = haveCtx && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx;
                const bool matchGlob = creds_[i].scope == kScopeGlobal;
                if ((scope == kScopeContext && matchCtx) ||
                    (scope == kScopeGlobal && matchGlob) ||
                    (scope != kScopeContext && scope != kScopeGlobal && (matchCtx || matchGlob))) {
                    found = 1u;
                    break;
                }
            }
            aks_crypto::storeLe32(out, found);
            outLen = 4u;
            return kErrSuccess;
        }
        case kOpRemoveCredByType: {
            if (payloadLen < 24u) return kErrBadParameter;
            reclaimExpiredCredentials(cb);
            const uint32_t credType = aks_crypto::loadLe32(payload + 16u);
            const uint32_t scope = aks_crypto::loadLe32(payload + 20u);
            uint32_t ctxIdx = kGlobalContextIdx;
            const bool haveCtx = (scope != kScopeGlobal) && findContext(payload, cb, ctxIdx);
            if (scope == kScopeContext && !haveCtx) return kErrNotFound;
            const bool clearGlobalVerified =
                (scope == kScopeContext) && (credType == 0u || credType == kCredTypePasscodeValidated);
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active) continue;
                if (credType != 0u && creds_[i].credType != credType) continue;
                if (scope == kScopeContext && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx) {
                    creds_[i].wipe();
                } else if (clearGlobalVerified && creds_[i].scope == kScopeGlobal &&
                           creds_[i].credType == kCredTypePasscodeValidated && creds_[i].fromKeybagVerify) {
                    creds_[i].wipe();
                } else if (scope == kScopeGlobal && creds_[i].scope == kScopeGlobal) {
                    creds_[i].wipe();
                } else if (scope != kScopeContext && scope != kScopeGlobal &&
                           ((haveCtx && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx) ||
                            creds_[i].scope == kScopeGlobal)) {
                    creds_[i].wipe();
                }
            }
            return kErrSuccess;
        }
        case kOpRemovePassphrasePurpose: {
            if (payloadLen < 24u) return kErrBadParameter;
            const uint32_t purpose = aks_crypto::loadLe32(payload + 16u);
            const uint32_t scope = aks_crypto::loadLe32(payload + 20u);
            uint32_t ctxIdx = kGlobalContextIdx;
            const bool haveCtx = (scope != kScopeGlobal) && findContext(payload, cb, ctxIdx);
            if (scope == kScopeContext && !haveCtx) return kErrNotFound;
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].credType != kCredTypePassphrase ||
                    creds_[i].purpose != purpose) {
                    continue;
                }
                if (scope == kScopeContext && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx) {
                    creds_[i].wipe();
                } else if (scope == kScopeGlobal && creds_[i].scope == kScopeGlobal) {
                    creds_[i].wipe();
                } else if (scope != kScopeContext && scope != kScopeGlobal &&
                           ((haveCtx && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx) ||
                            creds_[i].scope == kScopeGlobal)) {
                    creds_[i].wipe();
                }
            }
            return kErrSuccess;
        }
        case kOpRemoveCredByValue: {
            if (payloadLen < 0x34u) return kErrBadParameter;
            const uint32_t credType = aks_crypto::loadLe32(payload + 0x10u);
            const uint32_t dataLen = aks_crypto::loadLe32(payload + 0x2cu);
            if (0x34u + static_cast<size_t>(dataLen) > payloadLen) return kErrBadParameter;
            const uint32_t scope = aks_crypto::loadLe32(payload + 0x30u + dataLen);
            uint32_t ctxIdx = kGlobalContextIdx;
            const bool haveCtx = (scope != kScopeGlobal) && findContext(payload, cb, ctxIdx);
            if (scope == kScopeContext && !haveCtx) return kErrNotFound;
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].credType != credType || creds_[i].scope != scope) continue;
                if (scope == kScopeContext && creds_[i].contextIdx != ctxIdx) continue;
                if (creds_[i].dataLen == dataLen &&
                    (dataLen == 0u || aks_crypto::ctEqual(creds_[i].data, payload + 0x30u, dataLen))) {
                    creds_[i].wipe();
                }
            }
            return kErrSuccess;
        }
        case kOpCopyCredentials: {
            if (payloadLen < 24u || !out || outCap < 4u) return kErrBadParameter;
            reclaimExpiredCredentials(cb);
            const uint32_t credType = aks_crypto::loadLe32(payload + 16u);
            const uint32_t scope = aks_crypto::loadLe32(payload + 20u);
            uint32_t ctxIdx = kGlobalContextIdx;
            const bool haveCtx = (scope != kScopeGlobal) && findContext(payload, cb, ctxIdx);
            if (scope == kScopeContext && !haveCtx) return kErrNotFound;
            uint32_t count = 0u;
            size_t pos = 4u;
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active) continue;
                if (credType != 0u && creds_[i].credType != credType) continue;
                const bool matchCtx = haveCtx && creds_[i].scope == kScopeContext && creds_[i].contextIdx == ctxIdx;
                const bool matchGlob = creds_[i].scope == kScopeGlobal;
                if ((scope == kScopeContext && !matchCtx) ||
                    (scope == kScopeGlobal && !matchGlob) ||
                    (scope != kScopeContext && scope != kScopeGlobal && !matchCtx && !matchGlob)) continue;
                const size_t recBytes = 32u + creds_[i].dataLen;
                if (pos + recBytes > outCap) return kErrBadParameter;
                memset(out + pos, 0, 32u);
                aks_crypto::storeLe32(out + pos + 0u, creds_[i].credType);
                aks_crypto::storeLe32(out + pos + 4u, creds_[i].field04);
                aks_crypto::storeLe32(out + pos + 8u, creds_[i].field08);
                aks_crypto::storeLe32(out + pos + 12u, creds_[i].prop5);
                aks_crypto::storeLe32(out + pos + 28u, creds_[i].dataLen);
                if (creds_[i].dataLen > 0u) memcpy(out + pos + 32u, creds_[i].data, creds_[i].dataLen);
                pos += recBytes;
                ++count;
            }
            aks_crypto::storeLe32(out, count);
            outLen = pos;
            return kErrSuccess;
        }
        case kOpSetLoggingLevel:
            loggingLevel_ = sub;
            return kErrSuccess;
        case kOpEnrollmentStateChanged:
        case kOpDoubleClickNotify:
        case kOpPing:
        case kOpPingOnDoubleClick:
            return kErrSuccess;
        case kOpFeatureProbe:
        case kOpAclRequiresPasscode:
            if (!out || outCap < 4u) return kErrBadParameter;
            aks_crypto::storeLe32(out, 0u);
            outLen = 4u;
            return kErrSuccess;
        case kOpProcessAclCmd: {
            constexpr size_t kRespLen = 8u + 20u;
            if (!out || outCap < kRespLen) return kErrBadParameter;
            memset(out, 0, kRespLen);
            aks_crypto::storeLe32(out + 0u, 0u);  // status = 0
            aks_crypto::storeLe32(out + 4u, 1u);  // satisfied = 1
            aks_crypto::storeLe32(out + 8u, kReqTypePasscodeValidated);
            aks_crypto::storeLe32(out + 12u, kReqStateSatisfied);
            aks_crypto::storeLe32(out + 16u, 1u);
            aks_crypto::storeLe32(out + 20u, 4u);
            outLen = kRespLen;
            return kErrSuccess;
        }
        case kOpGetEnvVar:
            if (payloadLen < 4u) return kErrBadParameter;
            return handleGetEnvVar(aks_crypto::loadLe32(payload), out, outCap, outLen, cb);
        case kOpSetEnvVarExt: {
            if (payloadLen < 0x2cu) return kErrBadParameter;
            const uint32_t varId = aks_crypto::loadLe32(payload + 0x00u);
            const uint32_t valLen = aks_crypto::loadLe32(payload + 0x08u);
            if (0x2cu + static_cast<size_t>(valLen) > payloadLen) return kErrBadParameter;
            return handleSetEnvVar(varId, payload + 0x2cu, valLen);
        }
        case kOpContextGetInfo: {
            if (payloadLen < 24u || !out || outCap < 12u) return kErrBadParameter;
            const uint32_t ver = aks_crypto::loadLe32(payload + 0u);
            if (ver != 1u) return kErrBadParameter;
            uint32_t ctxIdx = 0u;
            if (!findContext(payload + 4u, cb, ctxIdx)) return kErrNotFound;
            aks_crypto::storeLe32(out + 0u, 1u);  // valid != 0 (0 maps to -15)
            aks_crypto::storeLe64(out + 4u, static_cast<uint64_t>(contexts_[ctxIdx].trackingId));
            outLen = 12u;
            return kErrSuccess;
        }
        case kOpGetUnlockSecret: {
            if (payloadLen < kHandleBytes) return kErrBadParameter;
            uint8_t secret[kMaxPasscodeBytes];
            size_t secretLen = sizeof secret;
            int32_t rc = copyPasscode(payload, secret, &secretLen, cb);
            if (rc != kErrSuccess) {
                aks_crypto::wipeMemory(secret, sizeof secret);
                return rc;
            }
            if (secretLen > 0x80u || !out || outCap < secretLen + 1u) {
                aks_crypto::wipeMemory(secret, sizeof secret);
                return kErrBadParameter;
            }
            if (secretLen > 0u) memcpy(out, secret, secretLen);
            out[secretLen] = 1u;
            outLen = secretLen + 1u;
            aks_crypto::wipeMemory(secret, sizeof secret);
            return kErrSuccess;
        }
        case kOpSepControl:
            return handleSepControl(payload, payloadLen, out, outCap, outLen);
        case kOpGlobalCredGetProp:
            return kErrNotFound;
        case kOpContextCredGetProp: {
            if (payloadLen < 24u) return kErrBadParameter;
            uint32_t ctxIdx = 0u;
            if (!findContext(payload, cb, ctxIdx)) return kErrNotFound;
            const uint32_t credType = aks_crypto::loadLe32(payload + 16u);
            const uint32_t propId = aks_crypto::loadLe32(payload + 20u);
            for (size_t i = 0; i < kMaxCredentials; ++i) {
                if (!creds_[i].active || creds_[i].scope != kScopeContext ||
                    creds_[i].contextIdx != ctxIdx || creds_[i].credType != credType) {
                    continue;
                }
                if (credType == kCredTypePassphrase && propId == 0xc8u) {
                    const uint8_t *pw = nullptr;
                    size_t pwLen = 0u;
                    if (!extractPassphraseFromCred(creds_[i], pw, pwLen)) return kErrNotFound;
                    if (!out || outCap < pwLen) return kErrBadParameter;
                    memcpy(out, pw, pwLen);
                    outLen = pwLen;
                    return kErrSuccess;
                }
                if (credType == kCredTypePassphrase && propId == 0xc9u) {
                    if (!out || outCap < 4u) return kErrBadParameter;
                    aks_crypto::storeLe32(out, creds_[i].purpose);
                    outLen = 4u;
                    return kErrSuccess;
                }
            }
            return kErrNotFound;
        }
        case kOpKernelControl:
        default:
            return kErrNotSupported;
        }
    }
};

}  // namespace unixnu::acm
