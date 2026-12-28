#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "hb_internal.h"
#include "hb_raii.hpp"

#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * [A3B / A4 / A9 / A10] Native libbinder_ndk IKeystoreService Stable AIDL +
 *                       Headless Vulkan Physical GPU VendorID Probe
 *
 * Uses dynamic dlsym() on libbinder_ndk.so & libvulkan.so with pthread_once
 * process-lifetime caching (no repeated Vulkan ICD dlclose) and full RAII
 * guards (ScopedAIBinder, ScopedAParcel, ScopedDlHandle, SafeJsonWriter).
 * ============================================================================ */

struct AIBinder;
struct AIBinder_Class;
struct AParcel;

namespace {

using binder_status_t = int32_t;
using transaction_code_t = uint32_t;
using binder_flags_t = uint32_t;

constexpr uint32_t kFirstCallTx            = 1u;
constexpr uint32_t kTxGetSecurityLevel     = kFirstCallTx + 0u;
constexpr uint32_t kTxGetInterfaceHash     = kFirstCallTx + 16777213u; /* 0x00fffffe */
constexpr uint32_t kTxGetInterfaceVersion  = kFirstCallTx + 16777214u; /* 0x00ffffff */

constexpr uint32_t kA9TxGetKeyEntry        = 2u;
constexpr uint32_t kA9TxDeleteKey          = 5u;
constexpr uint32_t kA9TxSlCreateOp         = 1u;
constexpr uint32_t kA9TxSlGenerateKey      = 2u;
constexpr uint32_t kA9TxSlImportWrapped    = 4u;
constexpr uint32_t kA9TxOpUpdateAad        = 1u;
constexpr uint32_t kA9TxOpUpdate           = 2u;
constexpr uint32_t kA9TxOpFinish           = 3u;
constexpr uint32_t kA9TxOpAbort            = 4u;

using fn_onCreate  = void *(*)(void *args);
using fn_onDestroy = void (*)(void *userData);
using fn_onTransact = binder_status_t (*)(AIBinder *binder, transaction_code_t code,
                                          const AParcel *in, AParcel *out);

using fn_AServiceManager_checkService = AIBinder *(*)(const char *instance);
using fn_AIBinder_Class_define = AIBinder_Class *(*)(const char *interfaceDescriptor,
                                                     fn_onCreate onCreate,
                                                     fn_onDestroy onDestroy,
                                                     fn_onTransact onTransact);
using fn_AIBinder_associateClass = bool (*)(AIBinder *binder, const AIBinder_Class *clazz);
using fn_AIBinder_prepareTransaction = binder_status_t (*)(AIBinder *binder, AParcel **in);
using fn_AIBinder_transact = binder_status_t (*)(AIBinder *binder, transaction_code_t code,
                                                 AParcel **in, AParcel **out, binder_flags_t flags);
using fn_AIBinder_decStrong = void (*)(AIBinder *binder);
using fn_AParcel_writeInt32 = binder_status_t (*)(AParcel *parcel, int32_t val);
using fn_AParcel_readInt32 = binder_status_t (*)(const AParcel *parcel, int32_t *val);
using fn_AParcel_readStrongBinder = binder_status_t (*)(const AParcel *parcel, AIBinder **val);
using fn_AParcel_readString = binder_status_t (*)(const AParcel *parcel, void *stringData,
                                                  bool (*allocator)(void *, int32_t, char **));
using fn_AParcel_delete = void (*)(AParcel *parcel);

using fn_AParcel_getDataPosition = int32_t (*)(const AParcel *);
using fn_AParcel_setDataPosition = binder_status_t (*)(const AParcel *, int32_t);
using fn_AParcel_getDataSize     = int32_t (*)(const AParcel *);
using fn_AParcel_writeInt64      = binder_status_t (*)(AParcel *, int64_t);
using fn_AParcel_writeBool       = binder_status_t (*)(AParcel *, bool);
using fn_AParcel_writeString     = binder_status_t (*)(AParcel *, const char *, int32_t);
using fn_AParcel_writeByteArray  = binder_status_t (*)(AParcel *, const int8_t *, int32_t);

struct binder_api_t {
    fn_AServiceManager_checkService checkService;
    fn_AIBinder_Class_define        defineClass;
    fn_AIBinder_associateClass      associateClass;
    fn_AIBinder_prepareTransaction  prepareTx;
    fn_AIBinder_transact            transact;
    fn_AIBinder_decStrong           decStrong;
    fn_AParcel_writeInt32           writeInt32;
    fn_AParcel_readInt32            readInt32;
    fn_AParcel_readStrongBinder     readBinder;
    fn_AParcel_readString           readString;
    fn_AParcel_delete               delParcel;
};

struct a9_bapi_t {
    binder_api_t               base;
    fn_AParcel_getDataPosition getPos;
    fn_AParcel_setDataPosition setPos;
    fn_AParcel_getDataSize     getDataSize;
    fn_AParcel_writeInt64      writeInt64;
    fn_AParcel_writeBool       writeBool;
    fn_AParcel_writeString     writeString;
    fn_AParcel_writeByteArray  writeBytes;
};

static void *hb_dummy_onCreate(void *args) { return args; }
static void hb_dummy_onDestroy(void *userData) { (void)userData; }
static binder_status_t hb_dummy_onTransact(AIBinder *b, transaction_code_t c,
                                           const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out;
    return -38; /* STATUS_UNKNOWN_TRANSACTION */
}

/* Process-lifetime libbinder_ndk registry (closed on failed init BEFORE any AIBinder_Class is defined) */
static pthread_once_t s_binder_once = PTHREAD_ONCE_INIT;
static void *s_binder_lib = nullptr;
static a9_bapi_t s_bapi{};
static int s_bapi_base_ok = 0;
static int s_bapi_a9_ok = 0;
static AIBinder_Class *s_cls_svc = nullptr;
static AIBinder_Class *s_cls_sl  = nullptr;
static AIBinder_Class *s_cls_op  = nullptr;

static void hb_init_binder_once() {
    memset(&s_bapi, 0, sizeof(s_bapi));
    hb::ScopedDlHandle lib(dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL));
    if (!lib) return;

    s_bapi.base.checkService   = reinterpret_cast<fn_AServiceManager_checkService>(dlsym(lib.get(), "AServiceManager_checkService"));
    s_bapi.base.defineClass    = reinterpret_cast<fn_AIBinder_Class_define>(dlsym(lib.get(), "AIBinder_Class_define"));
    s_bapi.base.associateClass = reinterpret_cast<fn_AIBinder_associateClass>(dlsym(lib.get(), "AIBinder_associateClass"));
    s_bapi.base.prepareTx      = reinterpret_cast<fn_AIBinder_prepareTransaction>(dlsym(lib.get(), "AIBinder_prepareTransaction"));
    s_bapi.base.transact       = reinterpret_cast<fn_AIBinder_transact>(dlsym(lib.get(), "AIBinder_transact"));
    s_bapi.base.decStrong      = reinterpret_cast<fn_AIBinder_decStrong>(dlsym(lib.get(), "AIBinder_decStrong"));
    s_bapi.base.writeInt32     = reinterpret_cast<fn_AParcel_writeInt32>(dlsym(lib.get(), "AParcel_writeInt32"));
    s_bapi.base.readInt32      = reinterpret_cast<fn_AParcel_readInt32>(dlsym(lib.get(), "AParcel_readInt32"));
    s_bapi.base.readBinder     = reinterpret_cast<fn_AParcel_readStrongBinder>(dlsym(lib.get(), "AParcel_readStrongBinder"));
    s_bapi.base.readString     = reinterpret_cast<fn_AParcel_readString>(dlsym(lib.get(), "AParcel_readString"));
    s_bapi.base.delParcel      = reinterpret_cast<fn_AParcel_delete>(dlsym(lib.get(), "AParcel_delete"));

    s_bapi.getPos              = reinterpret_cast<fn_AParcel_getDataPosition>(dlsym(lib.get(), "AParcel_getDataPosition"));
    s_bapi.setPos              = reinterpret_cast<fn_AParcel_setDataPosition>(dlsym(lib.get(), "AParcel_setDataPosition"));
    s_bapi.getDataSize         = reinterpret_cast<fn_AParcel_getDataSize>(dlsym(lib.get(), "AParcel_getDataSize"));
    s_bapi.writeInt64          = reinterpret_cast<fn_AParcel_writeInt64>(dlsym(lib.get(), "AParcel_writeInt64"));
    s_bapi.writeBool           = reinterpret_cast<fn_AParcel_writeBool>(dlsym(lib.get(), "AParcel_writeBool"));
    s_bapi.writeString         = reinterpret_cast<fn_AParcel_writeString>(dlsym(lib.get(), "AParcel_writeString"));
    s_bapi.writeBytes          = reinterpret_cast<fn_AParcel_writeByteArray>(dlsym(lib.get(), "AParcel_writeByteArray"));

    if (!s_bapi.base.checkService || !s_bapi.base.defineClass || !s_bapi.base.associateClass ||
        !s_bapi.base.prepareTx || !s_bapi.base.transact || !s_bapi.base.decStrong ||
        !s_bapi.base.writeInt32 || !s_bapi.base.readInt32 || !s_bapi.base.readBinder ||
        !s_bapi.base.delParcel) {
        /* ScopedDlHandle closes libbinder_ndk.so cleanly before any AIBinder_Class is registered! */
        memset(&s_bapi, 0, sizeof(s_bapi));
        return;
    }

    s_cls_svc = s_bapi.base.defineClass("android.system.keystore2.IKeystoreService",
                                        hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
    s_cls_sl  = s_bapi.base.defineClass("android.system.keystore2.IKeystoreSecurityLevel",
                                        hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
    s_cls_op  = s_bapi.base.defineClass("android.system.keystore2.IKeystoreOperation",
                                        hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);

    if (!s_cls_svc && !s_cls_sl && !s_cls_op) {
        /* No AIBinder_Class was registered; safe to unload handle on return. */
        memset(&s_bapi, 0, sizeof(s_bapi));
        return;
    }

    /* At least one AIBinder_Class now references callbacks in this DSO; pin libbinder_ndk.so for process lifetime. */
    s_binder_lib = lib.release();
    if (s_cls_svc && s_cls_sl) s_bapi_base_ok = 1;
    if (s_bapi_base_ok && s_cls_op && s_bapi.base.readString && s_bapi.getPos &&
        s_bapi.setPos && s_bapi.getDataSize && s_bapi.writeInt64 && s_bapi.writeBool &&
        s_bapi.writeString && s_bapi.writeBytes) {
        s_bapi_a9_ok = 1;
    }
}

struct str_alloc_ctx_t {
    char buf[128];
};

static bool hb_parcel_str_alloc(void *data, int32_t len, char **out) {
    auto *ctx = static_cast<str_alloc_ctx_t *>(data);
    if (!ctx) return false;
    if (len < 0) {
        ctx->buf[0] = '\0';
        if (out) *out = nullptr;
        return true;
    }
    if (!out || static_cast<size_t>(len) >= sizeof(ctx->buf)) return false;
    *out = ctx->buf;
    return true;
}

static int binder_query_meta(const binder_api_t *api, AIBinder *b,
                             int32_t *out_ver, char *out_hash, size_t hash_cap,
                             int32_t *out_ver_st, int32_t *out_hash_st) noexcept {
    *out_ver = -1;
    *out_ver_st = -1;
    *out_hash_st = -1;
    if (out_hash && hash_cap > 0) out_hash[0] = '\0';
    if (!b) return -1;

    /* 1. getInterfaceVersion (0x00ffffff) */
    {
        hb::ScopedAParcel<AParcel> in(api->delParcel);
        hb::ScopedAParcel<AParcel> out(api->delParcel);
        if (api->prepareTx(b, in.addr()) == 0 && in) {
            binder_status_t st = api->transact(b, kTxGetInterfaceVersion, in.addr(), out.addr(), 0);
            *out_ver_st = st;
            if (st == 0 && out) {
                int32_t exc = -1;
                if (api->readInt32(out.get(), &exc) == 0 && exc == 0) {
                    int32_t v = -1;
                    if (api->readInt32(out.get(), &v) == 0) *out_ver = v;
                }
            }
        }
    }

    /* 2. getInterfaceHash (0x00fffffe) */
    {
        hb::ScopedAParcel<AParcel> in(api->delParcel);
        hb::ScopedAParcel<AParcel> out(api->delParcel);
        if (api->prepareTx(b, in.addr()) == 0 && in) {
            binder_status_t st = api->transact(b, kTxGetInterfaceHash, in.addr(), out.addr(), 0);
            *out_hash_st = st;
            if (st == 0 && out) {
                int32_t exc = -1;
                if (api->readInt32(out.get(), &exc) == 0 && exc == 0 && api->readString) {
                    str_alloc_ctx_t sctx;
                    memset(&sctx, 0, sizeof(sctx));
                    if (api->readString(out.get(), &sctx, hb_parcel_str_alloc) == 0 && out_hash) {
                        snprintf(out_hash, hash_cap, "%s", sctx.buf);
                    }
                }
            }
        }
    }
    return 0;
}

static hb::ScopedAIBinder<AIBinder> binder_get_security_level(
    const binder_api_t *api, AIBinder *svc, int32_t sec_level,
    int32_t *out_tx_st, int32_t *out_exc
) noexcept {
    *out_tx_st = -1;
    *out_exc = -1;
    if (!svc) return {};

    hb::ScopedAParcel<AParcel> in(api->delParcel);
    hb::ScopedAParcel<AParcel> out(api->delParcel);
    AIBinder *sl = nullptr;
    if (api->prepareTx(svc, in.addr()) == 0 && in) {
        if (api->writeInt32(in.get(), sec_level) == 0) {
            binder_status_t st = api->transact(svc, kTxGetSecurityLevel, in.addr(), out.addr(), 0);
            *out_tx_st = st;
            if (st == 0 && out) {
                int32_t exc = -1;
                if (api->readInt32(out.get(), &exc) == 0) {
                    *out_exc = exc;
                    if (exc == 0) {
                        (void)api->readBinder(out.get(), &sl);
                    }
                }
            }
        }
    }
    return hb::ScopedAIBinder<AIBinder>(sl, api->decStrong);
}

/* ============================================================================
 * [A3B] Headless Vulkan Physical GPU VendorID Probe (ABI-Safe + pthread_once)
 * ============================================================================ */
using VkInstance = void *;
using VkPhysicalDevice = void *;
using VkResult = int32_t;

struct hb_VkApplicationInfo {
    uint32_t sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
};

struct hb_VkInstanceCreateInfo {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const hb_VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
};

/* Vulkan spec: VkPhysicalDeviceProperties is >= 824 bytes and 8-byte aligned (VkDeviceSize in limits). */
struct alignas(8) hb_VkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char     deviceName[256];
    uint8_t  pipelineCacheUUID[16];
    uint8_t  rest[1024];
};
static_assert(sizeof(hb_VkPhysicalDeviceProperties) >= 824u,
              "hb_VkPhysicalDeviceProperties must satisfy Vulkan ABI size >= 824 bytes");
static_assert(alignof(hb_VkPhysicalDeviceProperties) >= 8u,
              "hb_VkPhysicalDeviceProperties must satisfy 8-byte Vulkan ABI alignment");

using fn_vkCreateInstance = VkResult (*)(const hb_VkInstanceCreateInfo *, const void *, VkInstance *);
using fn_vkDestroyInstance = void (*)(VkInstance, const void *);
using fn_vkEnumeratePhysicalDevices = VkResult (*)(VkInstance, uint32_t *, VkPhysicalDevice *);
using fn_vkGetPhysicalDeviceProperties = void (*)(VkPhysicalDevice, hb_VkPhysicalDeviceProperties *);

struct vulkan_api_t {
    fn_vkCreateInstance createInstance;
    fn_vkDestroyInstance destroyInstance;
    fn_vkEnumeratePhysicalDevices enumeratePhysicalDevices;
    fn_vkGetPhysicalDeviceProperties getPhysicalDeviceProperties;
};

static pthread_once_t s_vulkan_once = PTHREAD_ONCE_INIT;
static void *s_vulkan_lib = nullptr;
static vulkan_api_t s_vkapi{};
static int s_vkapi_ok = 0;

static void hb_init_vulkan_once() {
    memset(&s_vkapi, 0, sizeof(s_vkapi));
    hb::ScopedDlHandle lib(dlopen("libvulkan.so", RTLD_LAZY | RTLD_LOCAL));
    if (!lib) return;

    s_vkapi.createInstance =
        reinterpret_cast<fn_vkCreateInstance>(dlsym(lib.get(), "vkCreateInstance"));
    s_vkapi.destroyInstance =
        reinterpret_cast<fn_vkDestroyInstance>(dlsym(lib.get(), "vkDestroyInstance"));
    s_vkapi.enumeratePhysicalDevices =
        reinterpret_cast<fn_vkEnumeratePhysicalDevices>(dlsym(lib.get(), "vkEnumeratePhysicalDevices"));
    s_vkapi.getPhysicalDeviceProperties =
        reinterpret_cast<fn_vkGetPhysicalDeviceProperties>(dlsym(lib.get(), "vkGetPhysicalDeviceProperties"));

    if (s_vkapi.createInstance && s_vkapi.destroyInstance &&
        s_vkapi.enumeratePhysicalDevices && s_vkapi.getPhysicalDeviceProperties) {
        /* Cache libvulkan.so for process lifetime; never repeatedly dlclose Android Vulkan ICD drivers! */
        s_vulkan_lib = lib.release();
        s_vkapi_ok = 1;
    } else {
        memset(&s_vkapi, 0, sizeof(s_vkapi));
    }
}

static void query_vulkan_gpu(uint32_t *out_vendor, uint32_t *out_dev_id,
                             char *out_name, size_t name_cap, int *out_ok) noexcept {
    *out_vendor = 0;
    *out_dev_id = 0;
    *out_ok = 0;
    if (out_name && name_cap > 0) out_name[0] = '\0';

    pthread_once(&s_vulkan_once, hb_init_vulkan_once);
    if (!s_vkapi_ok) return;

    hb_VkApplicationInfo app;
    memset(&app, 0, sizeof(app));
    app.sType = 0; /* VK_STRUCTURE_TYPE_APPLICATION_INFO */
    app.pApplicationName = "hb";
    app.apiVersion = (1u << 22) | (1u << 12); /* Vulkan 1.1 */

    hb_VkInstanceCreateInfo ci;
    memset(&ci, 0, sizeof(ci));
    ci.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    ci.pApplicationInfo = &app;

    VkInstance inst = nullptr;
    if (s_vkapi.createInstance(&ci, nullptr, &inst) == 0 && inst) {
        uint32_t cnt = 0;
        if (s_vkapi.enumeratePhysicalDevices(inst, &cnt, nullptr) == 0 && cnt > 0) {
            if (cnt > 4u) cnt = 4u;
            VkPhysicalDevice devs[4];
            if (s_vkapi.enumeratePhysicalDevices(inst, &cnt, devs) == 0 && cnt > 0) {
                hb_VkPhysicalDeviceProperties props;
                memset(&props, 0, sizeof(props));
                s_vkapi.getPhysicalDeviceProperties(devs[0], &props);
                *out_vendor = props.vendorID;
                *out_dev_id = props.deviceID;
                *out_ok = 1;
                if (out_name && name_cap > 0) {
                    size_t j = 0;
                    for (size_t i = 0; i < sizeof(props.deviceName) &&
                                       props.deviceName[i] != '\0' &&
                                       j + 1u < name_cap; ++i) {
                        unsigned char c = static_cast<unsigned char>(props.deviceName[i]);
                        if (c >= 0x20u && c < 0x7fu) out_name[j++] = static_cast<char>(c);
                    }
                    out_name[j] = '\0';
                }
            }
        }
        s_vkapi.destroyInstance(inst, nullptr);
    }
}

/* ============================================================================
 * [A9] OhMyKeymint / Keystore2 Binder Honeypot Oracle Helpers
 * ============================================================================ */
struct a9_sbuf_t {
    char buf[4096];
    int32_t len;
};

static bool a9_str_alloc(void *data, int32_t len, char **out) {
    auto *s = static_cast<a9_sbuf_t *>(data);
    if (!s) return false;
    if (len < 0) {
        s->buf[0] = '\0';
        s->len = 0;
        if (out) *out = nullptr;
        return true;
    }
    if (!out || static_cast<size_t>(len) >= sizeof(s->buf)) return false;
    s->len = len;
    *out = s->buf;
    return true;
}

struct a9_kp_t {
    int32_t tag;
    int32_t union_idx;
    int64_t val;
    const uint8_t *blob;
    int32_t blob_len;
};

static bool a9_write_key_desc(const a9_bapi_t *a, AParcel *p,
                              int32_t domain, int64_t nspace, const char *alias) noexcept {
    if (a->base.writeInt32(p, 1) != 0) return false;
    int32_t start = a->getPos(p);
    if (start < 0) return false;
    if (a->base.writeInt32(p, 0) != 0) return false;
    if (a->base.writeInt32(p, domain) != 0) return false;
    if (a->writeInt64(p, nspace) != 0) return false;
    if (alias) {
        if (a->writeString(p, alias, static_cast<int32_t>(strlen(alias))) != 0) return false;
    } else {
        if (a->writeString(p, nullptr, -1) != 0) return false;
    }
    if (a->writeBytes(p, nullptr, -1) != 0) return false;
    int32_t end = a->getPos(p);
    if (end < start) return false;
    if (a->setPos(p, start) != 0) return false;
    if (a->base.writeInt32(p, end - start) != 0) return false;
    if (a->setPos(p, end) != 0) return false;
    return true;
}

static bool a9_write_key_param(const a9_bapi_t *a, AParcel *p, const a9_kp_t *k) noexcept {
    if (a->base.writeInt32(p, 1) != 0) return false;
    int32_t start = a->getPos(p);
    if (start < 0) return false;
    if (a->base.writeInt32(p, 0) != 0) return false;
    if (a->base.writeInt32(p, k->tag) != 0) return false;
    /* KeyParameterValue AIDL union inside parcelable: non-null(1) + union_tag + payload */
    if (a->base.writeInt32(p, 1) != 0) return false;
    if (a->base.writeInt32(p, k->union_idx) != 0) return false;
    binder_status_t vst = 0;
    if (k->union_idx == 10) vst = a->writeBool(p, k->val != 0);
    else if (k->union_idx == 12 || k->union_idx == 13) vst = a->writeInt64(p, k->val);
    else if (k->union_idx == 14) vst = a->writeBytes(p, reinterpret_cast<const int8_t *>(k->blob), k->blob_len);
    else vst = a->base.writeInt32(p, static_cast<int32_t>(k->val));
    if (vst != 0) return false;
    int32_t end = a->getPos(p);
    if (end < start) return false;
    if (a->setPos(p, start) != 0) return false;
    if (a->base.writeInt32(p, end - start) != 0) return false;
    if (a->setPos(p, end) != 0) return false;
    return true;
}

static bool a9_write_kp_array(const a9_bapi_t *a, AParcel *p, const a9_kp_t *arr, int n) noexcept {
    if (a->base.writeInt32(p, n) != 0) return false;
    for (int i = 0; i < n; ++i) {
        if (!a9_write_key_param(a, p, &arr[i])) return false;
    }
    return true;
}

static inline bool parcel_span_valid(int32_t start, int32_t sz, int32_t min_sz, int32_t end_limit) noexcept {
    return start >= 0 && end_limit >= start && sz >= min_sz && sz <= end_limit - start;
}

/* P1-5: Guard db.rs detection against future AOSP rename (system/security/keystore2/src/db.rs)
 * by requiring EITHER non-AOSP relative framing (omitting "system/security/" prefix)
 * OR corroborating rsbinder / OhMyKeymint error signature in the exception chain. */
static bool matches_omk_db_rs(const char *msg) noexcept {
    if (!msg) return false;
    const char *p = strstr(msg, "keystore2/src/db.rs");
    if (!p) return false;
    const bool has_aosp_prefix =
        (p >= msg + 16 && memcmp(p - 16, "system/security/", 16) == 0);
    const bool has_omk_ctx =
        (strstr(msg, "Error::Rc(ResponseCode(") != nullptr) ||
        (strstr(msg, "Error::Km(ErrorCode(") != nullptr) ||
        (strstr(msg, "Update failed for AppUid(") != nullptr) ||
        (strstr(msg, "alias_present=") != nullptr);
    return (!has_aosp_prefix) || has_omk_ctx;
}

static int a9_read_status_exc(const a9_bapi_t *a, const AParcel *out,
                              int32_t *out_exc, int32_t *out_serr, int32_t *out_psz,
                              int *out_str_ok, int32_t *out_raw_len,
                              char *out_msg, size_t msg_cap) noexcept {
    *out_exc = -999;
    *out_serr = 0;
    if (out_psz) *out_psz = (out && a->getDataSize) ? a->getDataSize(out) : -1;
    if (out_str_ok) *out_str_ok = 0;
    if (out_raw_len) *out_raw_len = -1;
    if (out_msg && msg_cap > 0) out_msg[0] = '\0';
    if (!out) return -1;
    if (a->base.readInt32(out, out_exc) != 0) return -1;
    if (*out_exc == 0) {
        if (out_str_ok) *out_str_ok = 1;
        if (out_raw_len) *out_raw_len = 0;
        return 0;
    }

    a9_sbuf_t s;
    memset(&s, 0, sizeof(s));
    s.len = -1;
    binder_status_t rst = a->base.readString(out, &s, a9_str_alloc);
    if (rst == 0) {
        if (out_str_ok) *out_str_ok = 1;
        if (out_raw_len) *out_raw_len = static_cast<int32_t>(strlen(s.buf));
        if (out_msg && msg_cap > 0) {
            size_t j = 0;
            for (size_t i = 0; s.buf[i] != '\0' && j + 1u < msg_cap; ++i) {
                char c = s.buf[i];
                out_msg[j++] = (c == '\n' || c == '\r') ? '|' : c;
            }
            out_msg[j] = '\0';
        }
        if (*out_exc == -8) {
            int32_t hdr = 0;
            if (a->base.readInt32(out, &hdr) == 0) {
                if (hdr == 0) {
                    (void)a->base.readInt32(out, out_serr);
                } else if (hdr > 0 && a->getPos && a->setPos && a->getDataSize) {
                    int32_t cur = a->getPos(out);
                    int32_t dsz = a->getDataSize(out);
                    if (parcel_span_valid(cur, hdr, 1, dsz) && a->setPos(out, cur + hdr) == 0) {
                        (void)a->base.readInt32(out, out_serr);
                    }
                } else {
                    *out_serr = hdr;
                }
            }
        }
    }
    return 0;
}

static void a9_del_key(const a9_bapi_t *a, AIBinder *svc, const char *alias,
                       int32_t *out_exc, int32_t *out_serr, int32_t *out_psz,
                       char *msg, size_t mcap) noexcept {
    hb::ScopedAParcel<AParcel> in(a->base.delParcel);
    hb::ScopedAParcel<AParcel> out(a->base.delParcel);
    if (a->base.prepareTx(svc, in.addr()) != 0 || !in) return;
    if (!a9_write_key_desc(a, in.get(), 0, -1, alias)) return;
    binder_status_t st = a->base.transact(svc, kA9TxDeleteKey, in.addr(), out.addr(), 0);
    if (out_exc && out_serr) {
        if (st == 0 && out) {
            a9_read_status_exc(a, out.get(), out_exc, out_serr, out_psz, nullptr, nullptr, msg, mcap);
        } else {
            *out_exc = st;
            *out_serr = st;
            if (out_psz) *out_psz = -1;
            if (msg && mcap) msg[0] = '\0';
        }
    }
}

static int a9_gen_key(const a9_bapi_t *a, AIBinder *sl, const char *alias,
                      const a9_kp_t *kps, int nkp,
                      int32_t *out_exc, int32_t *out_serr, char *msg, size_t mcap) noexcept {
    hb::ScopedAParcel<AParcel> in(a->base.delParcel);
    hb::ScopedAParcel<AParcel> out(a->base.delParcel);
    if (a->base.prepareTx(sl, in.addr()) != 0 || !in) {
        *out_exc = -1; *out_serr = -1; return -1;
    }
    int8_t empty[1] = {0};
    if (!a9_write_key_desc(a, in.get(), 0, -1, alias) ||
        a->base.writeInt32(in.get(), 0) != 0 || /* null attestationKey */
        !a9_write_kp_array(a, in.get(), kps, nkp) ||
        a->base.writeInt32(in.get(), 0) != 0 || /* flags */
        a->writeBytes(in.get(), empty, 0) != 0) {
        *out_exc = -1; *out_serr = -1; return -1;
    }
    binder_status_t st = a->base.transact(sl, kA9TxSlGenerateKey, in.addr(), out.addr(), 0);
    if (st == 0 && out) {
        a9_read_status_exc(a, out.get(), out_exc, out_serr, nullptr, nullptr, nullptr, msg, mcap);
    } else {
        *out_exc = st; *out_serr = st;
        if (msg && mcap) msg[0] = '\0';
    }
    return (*out_exc == 0) ? 0 : -1;
}

static hb::ScopedAIBinder<AIBinder> a9_create_op(const a9_bapi_t *a, AIBinder *sl, const char *alias,
                                                 const a9_kp_t *kps, int nkp,
                                                 int32_t *out_exc, int32_t *out_serr) noexcept {
    hb::ScopedAParcel<AParcel> in(a->base.delParcel);
    hb::ScopedAParcel<AParcel> out(a->base.delParcel);
    AIBinder *op = nullptr;
    if (a->base.prepareTx(sl, in.addr()) != 0 || !in) {
        *out_exc = -1; *out_serr = -1; return {};
    }
    if (!a9_write_key_desc(a, in.get(), 0, -1, alias) ||
        !a9_write_kp_array(a, in.get(), kps, nkp) ||
        a->writeBool(in.get(), false) != 0) {
        *out_exc = -1; *out_serr = -1; return {};
    }
    binder_status_t st = a->base.transact(sl, kA9TxSlCreateOp, in.addr(), out.addr(), 0);
    if (st == 0 && out) {
        a9_read_status_exc(a, out.get(), out_exc, out_serr, nullptr, nullptr, nullptr, nullptr, 0);
        if (*out_exc == 0) {
            int32_t nn = 0, p2 = 0;
            if (a->base.readInt32(out.get(), &nn) == 0 && nn == 1) {
                (void)a->base.readInt32(out.get(), &p2);
                (void)a->base.readBinder(out.get(), &op);
            }
        }
    } else {
        *out_exc = st; *out_serr = st;
    }
    return hb::ScopedAIBinder<AIBinder>(op, a->base.decStrong);
}

static void a9_op_abort(const a9_bapi_t *a, AIBinder *op) noexcept {
    if (!op) return;
    hb::ScopedAParcel<AParcel> in(a->base.delParcel);
    hb::ScopedAParcel<AParcel> out(a->base.delParcel);
    if (a->base.prepareTx(op, in.addr()) != 0 || !in) return;
    (void)a->base.transact(op, kA9TxOpAbort, in.addr(), out.addr(), 0);
}

static int a9_cmp_u64(const void *x, const void *y) noexcept {
    uint64_t a = *static_cast<const uint64_t *>(x);
    uint64_t b = *static_cast<const uint64_t *>(y);
    return (a > b) - (a < b);
}

/* ============================================================================
 * [A10] KeyCharacteristics Tag Accumulator
 * ============================================================================ */
struct hb_km_level_tags_t {
    int32_t os_ver;
    int32_t os_pl;
    int32_t vendor_pl;
    int32_t boot_pl;
    int32_t usage_limit;
};

static void hb_init_level_tags(hb_km_level_tags_t *t) noexcept {
    t->os_ver = -1;
    t->os_pl = -1;
    t->vendor_pl = -1;
    t->boot_pl = -1;
    t->usage_limit = -1;
}

static void hb_store_level_tag(hb_km_level_tags_t *t, int32_t tag, int32_t val) noexcept {
    switch (tag) {
        case 0x300002c1: t->os_ver = val; break;      /* KM_TAG_OS_VERSION (705) */
        case 0x300002c2: t->os_pl = val; break;       /* KM_TAG_OS_PATCHLEVEL (706) */
        case 0x300002ce: t->vendor_pl = val; break;   /* KM_TAG_VENDOR_PATCHLEVEL (718) */
        case 0x300002cf: t->boot_pl = val; break;     /* KM_TAG_BOOT_PATCHLEVEL (719) */
        case 0x30000195: t->usage_limit = val; break; /* KM_TAG_USAGE_COUNT_LIMIT (405) */
        default: break;
    }
}

static void write_level_tags_obj(hb::SafeJsonWriter &jw, const char *key_name,
                                 const hb_km_level_tags_t &t) noexcept {
    jw.key(key_name, true);
    jw.begin_obj();
    jw.kv_i64("osVer", t.os_ver, false);
    jw.kv_i64("osPl", t.os_pl, true);
    jw.kv_i64("vendorPl", t.vendor_pl, true);
    jw.kv_i64("bootPl", t.boot_pl, true);
    jw.kv_i64("usageLimit", t.usage_limit, true);
    jw.end_obj();
}

} // namespace

extern "C" {

char *hb_run_keystore_binder_json_alloc(void) {
    uint64_t t0 = hb_monotonic_us();

    bool binder_avail = false;
    bool svc_ok = false;
    int tee_singleton = -1;
    int32_t svc_ver = -1, svc_ver_st = -1, svc_hash_st = -1;
    int32_t tee_ver = -1, tee_ver_st = -1, tee_hash_st = -1, tee_tx_st = -1, tee_exc = -1;
    int32_t sb_ver  = -1, sb_ver_st  = -1, sb_hash_st  = -1, sb_tx_st  = -1, sb_exc  = -1;
    bool tee_ok = false, sb_ok = false;
    char svc_hash[96] = "", tee_hash[96] = "", sb_hash[96] = "";

    pthread_once(&s_binder_once, hb_init_binder_once);
    if (s_bapi_base_ok) {
        const binder_api_t *api = &s_bapi.base;
        binder_avail = true;
        hb::ScopedAIBinder<AIBinder> svc(
            api->checkService("android.system.keystore2.IKeystoreService/default"),
            api->decStrong);
        if (svc && s_cls_svc && s_cls_sl) {
            svc_ok = true;
            (void)api->associateClass(svc.get(), s_cls_svc);
            binder_query_meta(api, svc.get(), &svc_ver, svc_hash, sizeof(svc_hash),
                              &svc_ver_st, &svc_hash_st);

            int32_t tx2 = -1, exc2 = -1;
            hb::ScopedAIBinder<AIBinder> sl_tee_1 =
                binder_get_security_level(api, svc.get(), 1 /*TEE*/, &tee_tx_st, &tee_exc);
            hb::ScopedAIBinder<AIBinder> sl_tee_2 =
                binder_get_security_level(api, svc.get(), 1 /*TEE*/, &tx2, &exc2);
            if (sl_tee_1) {
                tee_ok = true;
                (void)api->associateClass(sl_tee_1.get(), s_cls_sl);
                binder_query_meta(api, sl_tee_1.get(), &tee_ver, tee_hash, sizeof(tee_hash),
                                  &tee_ver_st, &tee_hash_st);
                if (sl_tee_2) {
                    tee_singleton = (sl_tee_1.get() == sl_tee_2.get()) ? 1 : 0;
                }
            }

            hb::ScopedAIBinder<AIBinder> sl_sb =
                binder_get_security_level(api, svc.get(), 2 /*STRONGBOX*/, &sb_tx_st, &sb_exc);
            if (sl_sb) {
                sb_ok = true;
                (void)api->associateClass(sl_sb.get(), s_cls_sl);
                binder_query_meta(api, sl_sb.get(), &sb_ver, sb_hash, sizeof(sb_hash),
                                  &sb_ver_st, &sb_hash_st);
            }
        }
    }

    uint32_t gpu_vendor = 0, gpu_dev_id = 0;
    int gpu_ok = 0;
    char gpu_name[128] = "";
    query_vulkan_gpu(&gpu_vendor, &gpu_dev_id, gpu_name, sizeof(gpu_name), &gpu_ok);

    char hex_vendor[16], hex_dev[16];
    snprintf(hex_vendor, sizeof(hex_vendor), "0x%x", gpu_vendor);
    snprintf(hex_dev, sizeof(hex_dev), "0x%x", gpu_dev_id);

    uint64_t dur = hb_monotonic_us() - t0;
    hb::SafeJsonWriter jw(1024);
    jw.begin_obj();
    jw.kv_u64("durationUs", dur, false);
    jw.kv_bool("binderAvail", binder_avail, true);
    jw.kv_bool("svcOk", svc_ok, true);
    jw.kv_i64("svcVer", svc_ver, true);
    jw.kv_i64("svcVerSt", svc_ver_st, true);
    jw.kv_str("svcHash", svc_hash, true);
    jw.kv_i64("svcHashSt", svc_hash_st, true);
    jw.kv_bool("teeOk", tee_ok, true);
    jw.kv_i64("teeTxSt", tee_tx_st, true);
    jw.kv_i64("teeExc", tee_exc, true);
    jw.kv_i64("teeSingleton", tee_singleton, true);
    jw.kv_i64("teeVer", tee_ver, true);
    jw.kv_i64("teeVerSt", tee_ver_st, true);
    jw.kv_str("teeHash", tee_hash, true);
    jw.kv_i64("teeHashSt", tee_hash_st, true);
    jw.kv_bool("sbOk", sb_ok, true);
    jw.kv_i64("sbTxSt", sb_tx_st, true);
    jw.kv_i64("sbExc", sb_exc, true);
    jw.kv_i64("sbVer", sb_ver, true);
    jw.kv_i64("sbVerSt", sb_ver_st, true);
    jw.kv_str("sbHash", sb_hash, true);
    jw.kv_i64("sbHashSt", sb_hash_st, true);
    jw.kv_bool("gpuOk", gpu_ok != 0, true);
    jw.kv_str("gpuVendorId", hex_vendor, true);
    jw.kv_str("gpuDeviceId", hex_dev, true);
    jw.kv_str("gpuName", gpu_name, true);
    jw.end_obj();

    return jw.release_c_str();
}

char *hb_run_omk_binder_oracle_json_alloc(int run_qti_slots) {
    uint64_t t0 = hb_monotonic_us();

    bool avail = false;
    int32_t get_miss_exc = -1, get_miss_serr = 0, get_miss_psz = -1, get_miss_raw_len = -1;
    int32_t del_miss_exc = -1, del_miss_serr = 0, del_miss_psz = -1;
    int32_t aad_exc = -1, aad_serr = 0;
    int32_t faa_tx_st = -1, faa_exc = -1, faa_serr = 0, faa_psz = -1, faa_raw_len = -1;
    int faa_str_ok = 0;
    int32_t wrap_exc = -1, wrap_serr = 0;
    int32_t ch256_exc = -1, ch256_serr = 0;

    int aes_ok_cnt = 0;
    uint64_t aes_min = 0, aes_p50 = 0, aes_avg = 0, aes_max = 0, aes_spread = 0;
    int aes_in_band = 0;

    bool qti_probed = false;
    int32_t msbo_gen_exc = -99, msbo_gen_serr = 0;
    int32_t early_boot_gen_exc = -99, early_boot_gen_serr = 0;
    int32_t early_boot_op_exc = -99, early_boot_op_serr = 0;
    int slot17_opened = 0;
    int32_t slot17_op0_exc = -99, slot17_op0_serr = 0;
    int slot35_opened = 0;
    int32_t slot35_op0_exc = -99, slot35_op0_serr = 0;
    uint64_t binder_rtt_p50 = 0;

    char get_miss_msg[384] = "";
    char del_miss_msg[384] = "";
    char aad_msg[384] = "";
    char faa_msg[384] = "";
    char wrap_msg[384] = "";
    char ch256_msg[384] = "";

    bool hit_db_rs = false;
    bool hit_wrap_redacted = false;
    bool hit_faa_empty = false;
    bool hit_rsbinder_fmt = false;
    bool hit_ch256_omk_fmt = false;

    pthread_once(&s_binder_once, hb_init_binder_once);
    if (s_bapi_a9_ok) {
        const a9_bapi_t api = s_bapi;
        hb::ScopedAIBinder<AIBinder> svc(
            api.base.checkService("android.system.keystore2.IKeystoreService/default"),
            api.base.decStrong);
        if (svc && s_cls_svc && s_cls_sl && s_cls_op) {
            (void)api.base.associateClass(svc.get(), s_cls_svc);
            int32_t sl_tx = -1, sl_exc = -1;
            hb::ScopedAIBinder<AIBinder> sl =
                binder_get_security_level(&api.base, svc.get(), 1 /*TEE*/, &sl_tx, &sl_exc);
            if (sl) {
                avail = true;
                (void)api.base.associateClass(sl.get(), s_cls_sl);

                /* 0. [A9+] Null-TA Binder RTT baseline (5x getInterfaceVersion median) */
                {
                    uint64_t rtts[5];
                    int rtt_cnt = 0;
                    for (int r = 0; r < 5; ++r) {
                        uint64_t u0 = hb_monotonic_us();
                        hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                        hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                        if (api.base.prepareTx(sl.get(), in.addr()) == 0 && in) {
                            binder_status_t st =
                                api.base.transact(sl.get(), kTxGetInterfaceVersion, in.addr(), out.addr(), 0);
                            if (st == 0) rtts[rtt_cnt++] = hb_monotonic_us() - u0;
                        }
                    }
                    if (rtt_cnt > 0) {
                        qsort(rtts, static_cast<size_t>(rtt_cnt), sizeof(uint64_t), a9_cmp_u64);
                        binder_rtt_p50 = rtts[rtt_cnt / 2];
                    }
                }

                /* 1. [OMK-2a] getKeyEntry(nonexistent) */
                {
                    char full_msg[1536] = "";
                    hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                    hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                    if (api.base.prepareTx(svc.get(), in.addr()) == 0 && in &&
                        a9_write_key_desc(&api, in.get(), 0, -1, "hb_a9_nonexistent_9f3a")) {
                        binder_status_t st =
                            api.base.transact(svc.get(), kA9TxGetKeyEntry, in.addr(), out.addr(), 0);
                        if (st == 0 && out) {
                            int str_ok = 0;
                            a9_read_status_exc(&api, out.get(), &get_miss_exc, &get_miss_serr, &get_miss_psz,
                                               &str_ok, &get_miss_raw_len, full_msg, sizeof(full_msg));
                        }
                    }
                    if (matches_omk_db_rs(full_msg)) hit_db_rs = true;
                    if (strstr(full_msg, "Error::Rc(ResponseCode(") != nullptr) hit_rsbinder_fmt = true;
                    snprintf(get_miss_msg, sizeof(get_miss_msg), "%s", full_msg);
                }

                /* 2. [OMK-2b] deleteKey(nonexistent) */
                {
                    char full_msg[1536] = "";
                    a9_del_key(&api, svc.get(), "hb_a9_nonexistent_9f3a", &del_miss_exc, &del_miss_serr,
                               &del_miss_psz, full_msg, sizeof(full_msg));
                    if (matches_omk_db_rs(full_msg)) hit_db_rs = true;
                    if (strstr(full_msg, "Error::Rc(ResponseCode(") != nullptr) hit_rsbinder_fmt = true;
                    snprintf(del_miss_msg, sizeof(del_miss_msg), "%s", full_msg);
                }

                /* 3. [OMK-1 + OMK-2c] EC-P256 op -> updateAad() -> abort() -> finish() */
                const uint8_t payload16[16] = {
                    0x48,0x42,0x41,0x39,0x01,0x02,0x03,0x04,
                    0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
                };
                const a9_kp_t ec_gen[] = {
                    { 0x10000002, 1, 3, nullptr, 0 },     /* ALGORITHM = EC(3) */
                    { 0x20000001, 7, 2, nullptr, 0 },     /* PURPOSE = SIGN(2) */
                    { 0x30000003, 11, 256, nullptr, 0 },  /* KEY_SIZE = 256 */
                    { 0x1000000a, 5, 1, nullptr, 0 },     /* EC_CURVE = P_256(1) */
                    { 0x20000005, 4, 4, nullptr, 0 },     /* DIGEST = SHA_2_256(4) */
                    { 0x700001f7, 10, 1, nullptr, 0 },    /* NO_AUTH_REQUIRED = true */
                };
                const a9_kp_t ec_op[] = {
                    { 0x20000001, 7, 2, nullptr, 0 },
                    { 0x20000005, 4, 4, nullptr, 0 },
                };

                a9_del_key(&api, svc.get(), "hb_a9_ec", nullptr, nullptr, nullptr, nullptr, 0);
                int32_t ec_exc = -1, ec_serr = 0;
                if (a9_gen_key(&api, sl.get(), "hb_a9_ec", ec_gen, 6, &ec_exc, &ec_serr, nullptr, 0) == 0) {
                    int32_t op_exc = -1, op_serr = 0;
                    hb::ScopedAIBinder<AIBinder> op =
                        a9_create_op(&api, sl.get(), "hb_a9_ec", ec_op, 2, &op_exc, &op_serr);
                    if (op) {
                        (void)api.base.associateClass(op.get(), s_cls_op);

                        /* [OMK-2c] updateAad on EC-SIGN op */
                        {
                            char full_msg[1536] = "";
                            hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                            hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                            if (api.base.prepareTx(op.get(), in.addr()) == 0 && in &&
                                api.writeBytes(in.get(), reinterpret_cast<const int8_t *>(payload16), 16) == 0) {
                                binder_status_t st =
                                    api.base.transact(op.get(), kA9TxOpUpdateAad, in.addr(), out.addr(), 0);
                                if (st == 0 && out) {
                                    a9_read_status_exc(&api, out.get(), &aad_exc, &aad_serr, nullptr,
                                                       nullptr, nullptr, full_msg, sizeof(full_msg));
                                }
                            }
                            if (strstr(full_msg, "Error::Km(ErrorCode(") != nullptr) hit_rsbinder_fmt = true;
                            snprintf(aad_msg, sizeof(aad_msg), "%s", full_msg);
                        }

                        /* [OMK-1] abort() then finish() on the exact same IKeystoreOperation binder */
                        a9_op_abort(&api, op.get());
                        {
                            char full_msg[1536] = "";
                            hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                            hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                            if (api.base.prepareTx(op.get(), in.addr()) == 0 && in &&
                                api.writeBytes(in.get(), reinterpret_cast<const int8_t *>(payload16), 16) == 0 &&
                                api.writeBytes(in.get(), nullptr, -1) == 0) {
                                faa_tx_st = api.base.transact(op.get(), kA9TxOpFinish, in.addr(), out.addr(), 0);
                                if (faa_tx_st == 0 && out) {
                                    a9_read_status_exc(&api, out.get(), &faa_exc, &faa_serr, &faa_psz,
                                                       &faa_str_ok, &faa_raw_len, full_msg, sizeof(full_msg));
                                }
                            }
                            snprintf(faa_msg, sizeof(faa_msg), "%s", full_msg);
                            if (faa_tx_st == 0 && faa_exc == -8 && faa_serr == -28 &&
                                faa_str_ok && faa_raw_len == 0 && faa_psz > 0 && faa_psz <= 24 &&
                                get_miss_raw_len >= 20) {
                                hit_faa_empty = true;
                            }
                        }
                    }

                    /* 4. [OMK-2d] importWrappedKey with null blob */
                    {
                        char full_msg[1536] = "";
                        hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                        hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                        if (api.base.prepareTx(sl.get(), in.addr()) == 0 && in &&
                            a9_write_key_desc(&api, in.get(), 0, -1, "hb_a9_wrap") &&
                            a9_write_key_desc(&api, in.get(), 0, -1, "hb_a9_ec") &&
                            api.writeBytes(in.get(), reinterpret_cast<const int8_t *>(payload16), 16) == 0 &&
                            a9_write_kp_array(&api, in.get(), ec_op, 2) &&
                            api.base.writeInt32(in.get(), 0) == 0) {
                            binder_status_t st =
                                api.base.transact(sl.get(), kA9TxSlImportWrapped, in.addr(), out.addr(), 0);
                            if (st == 0 && out) {
                                a9_read_status_exc(&api, out.get(), &wrap_exc, &wrap_serr, nullptr,
                                                   nullptr, nullptr, full_msg, sizeof(full_msg));
                            }
                        }
                        if (strstr(full_msg, "alias_present=") != nullptr &&
                            strstr(full_msg, "blob_present=") != nullptr) {
                            hit_wrap_redacted = true;
                        }
                        if (strstr(full_msg, "Error::Km(ErrorCode(") != nullptr) hit_rsbinder_fmt = true;
                        snprintf(wrap_msg, sizeof(wrap_msg), "%s", full_msg);
                    }

                    /* 5. [OMK-5 + A9+] Dynamic slot prune (17 & 35 slots) + MIN_SECONDS_BETWEEN_OPS */
                    if (run_qti_slots) {
                        qti_probed = true;
                        hb::ScopedAIBinder<AIBinder> bops[35];
                        for (int k = 0; k < 35; ++k) {
                            int32_t ke = -1, ks = 0;
                            bops[k] = a9_create_op(&api, sl.get(), "hb_a9_ec", ec_op, 2, &ke, &ks);
                            if (!bops[k]) break;
                            (void)api.base.associateClass(bops[k].get(), s_cls_op);
                            if (k < 17) slot17_opened = k + 1;
                            slot35_opened = k + 1;
                            if (k == 16 && bops[0]) {
                                hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                                hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                                if (api.base.prepareTx(bops[0].get(), in.addr()) == 0 && in &&
                                    api.writeBytes(in.get(), reinterpret_cast<const int8_t *>(payload16), 1) == 0) {
                                    if (api.base.transact(bops[0].get(), kA9TxOpUpdate, in.addr(), out.addr(), 0) == 0 && out) {
                                        a9_read_status_exc(&api, out.get(), &slot17_op0_exc, &slot17_op0_serr,
                                                           nullptr, nullptr, nullptr, nullptr, 0);
                                    }
                                }
                            }
                        }
                        if (slot35_opened == 35 && bops[1]) {
                            hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                            hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                            if (api.base.prepareTx(bops[1].get(), in.addr()) == 0 && in &&
                                api.writeBytes(in.get(), reinterpret_cast<const int8_t *>(payload16), 1) == 0) {
                                if (api.base.transact(bops[1].get(), kA9TxOpUpdate, in.addr(), out.addr(), 0) == 0 && out) {
                                    a9_read_status_exc(&api, out.get(), &slot35_op0_exc, &slot35_op0_serr,
                                                       nullptr, nullptr, nullptr, nullptr, 0);
                                }
                            }
                        }
                        for (int k = 0; k < 35; ++k) {
                            if (bops[k]) a9_op_abort(&api, bops[k].get());
                        }

                        /* TAG_MIN_SECONDS_BETWEEN_OPS = 5 (0x30000193) */
                        a9_kp_t msbo_gen[7];
                        memcpy(msbo_gen, ec_gen, sizeof(ec_gen));
                        msbo_gen[6] = a9_kp_t{ 0x30000193, 11, 5, nullptr, 0 };
                        a9_del_key(&api, svc.get(), "hb_a9_msbo", nullptr, nullptr, nullptr, nullptr, 0);
                        (void)a9_gen_key(&api, sl.get(), "hb_a9_msbo", msbo_gen, 7,
                                         &msbo_gen_exc, &msbo_gen_serr, nullptr, 0);
                        a9_del_key(&api, svc.get(), "hb_a9_msbo", nullptr, nullptr, nullptr, nullptr, 0);
                    }
                }
                a9_del_key(&api, svc.get(), "hb_a9_ec", nullptr, nullptr, nullptr, nullptr, 0);

                /* 5b. [A9+] TAG_EARLY_BOOT_ONLY (0x70000131) negative semantic oracle */
                {
                    a9_kp_t eb_gen[7];
                    memcpy(eb_gen, ec_gen, sizeof(ec_gen));
                    eb_gen[6] = a9_kp_t{ 0x70000131, 10, 1, nullptr, 0 };
                    a9_del_key(&api, svc.get(), "hb_a9_eb", nullptr, nullptr, nullptr, nullptr, 0);
                    if (a9_gen_key(&api, sl.get(), "hb_a9_eb", eb_gen, 7,
                                   &early_boot_gen_exc, &early_boot_gen_serr, nullptr, 0) == 0) {
                        hb::ScopedAIBinder<AIBinder> eb_op =
                            a9_create_op(&api, sl.get(), "hb_a9_eb", ec_op, 2,
                                         &early_boot_op_exc, &early_boot_op_serr);
                        if (eb_op) {
                            (void)api.base.associateClass(eb_op.get(), s_cls_op);
                            a9_op_abort(&api, eb_op.get());
                        }
                    }
                    a9_del_key(&api, svc.get(), "hb_a9_eb", nullptr, nullptr, nullptr, nullptr, 0);
                }

                /* 6. [OMK-2e] Oversized 256B ATTESTATION_CHALLENGE */
                {
                    uint8_t bigch[256];
                    memset(bigch, 0x41, sizeof(bigch));
                    a9_kp_t big_gen[7];
                    memcpy(big_gen, ec_gen, sizeof(ec_gen));
                    big_gen[6] = a9_kp_t{ static_cast<int32_t>(0x900002c4U), 14, 0, bigch, 256 };
                    char full_msg[1536] = "";
                    a9_del_key(&api, svc.get(), "hb_a9_ch256", nullptr, nullptr, nullptr, nullptr, 0);
                    (void)a9_gen_key(&api, sl.get(), "hb_a9_ch256", big_gen, 7,
                                     &ch256_exc, &ch256_serr, full_msg, sizeof(full_msg));
                    a9_del_key(&api, svc.get(), "hb_a9_ch256", nullptr, nullptr, nullptr, nullptr, 0);
                    if (strstr(full_msg, "While generating without a provided attestation key and parameter tags:") != nullptr) {
                        hit_ch256_omk_fmt = true;
                    }
                    if (strstr(full_msg, "Error::Km(ErrorCode(") != nullptr) hit_rsbinder_fmt = true;
                    snprintf(ch256_msg, sizeof(ch256_msg), "%s", full_msg);
                }

                /* 7. [OMK-4] AES-128-GCM 15x 16B direct Binder update() timing distribution */
                {
                    const a9_kp_t aes_gen[] = {
                        { 0x10000002, 1, 32, nullptr, 0 },    /* AES(32) */
                        { 0x20000001, 7, 0, nullptr, 0 },     /* ENCRYPT(0) */
                        { 0x30000003, 11, 128, nullptr, 0 },  /* KEY_SIZE = 128 */
                        { 0x20000004, 2, 32, nullptr, 0 },    /* BLOCK_MODE = GCM(32) */
                        { 0x20000006, 3, 1, nullptr, 0 },     /* PADDING = NONE(1) */
                        { 0x30000008, 11, 128, nullptr, 0 },  /* MIN_MAC_LENGTH = 128 */
                        { 0x700001f7, 10, 1, nullptr, 0 },    /* NO_AUTH_REQUIRED = true */
                    };
                    const a9_kp_t aes_op[] = {
                        { 0x20000001, 7, 0, nullptr, 0 },
                        { 0x20000004, 2, 32, nullptr, 0 },
                        { 0x20000006, 3, 1, nullptr, 0 },
                        { 0x300003eb, 11, 128, nullptr, 0 },  /* MAC_LENGTH = 128 */
                    };
                    a9_del_key(&api, svc.get(), "hb_a9_aes", nullptr, nullptr, nullptr, nullptr, 0);
                    int32_t ag_exc = -1, ag_serr = 0;
                    if (a9_gen_key(&api, sl.get(), "hb_a9_aes", aes_gen, 7, &ag_exc, &ag_serr, nullptr, 0) == 0) {
                        int32_t ao_exc = -1, ao_serr = 0;
                        hb::ScopedAIBinder<AIBinder> aop =
                            a9_create_op(&api, sl.get(), "hb_a9_aes", aes_op, 4, &ao_exc, &ao_serr);
                        if (aop) {
                            (void)api.base.associateClass(aop.get(), s_cls_op);
                            uint64_t times[15];
                            uint64_t sum = 0;
                            for (int r = 0; r < 15; ++r) {
                                uint64_t u0 = hb_monotonic_us();
                                hb::ScopedAParcel<AParcel> in(api.base.delParcel);
                                hb::ScopedAParcel<AParcel> out(api.base.delParcel);
                                int32_t ue = -1, us = 0;
                                if (api.base.prepareTx(aop.get(), in.addr()) == 0 && in &&
                                    api.writeBytes(in.get(), reinterpret_cast<const int8_t *>(payload16), 16) == 0) {
                                    if (api.base.transact(aop.get(), kA9TxOpUpdate, in.addr(), out.addr(), 0) == 0 && out) {
                                        a9_read_status_exc(&api, out.get(), &ue, &us, nullptr,
                                                           nullptr, nullptr, nullptr, 0);
                                    }
                                }
                                uint64_t udt = hb_monotonic_us() - u0;
                                if (ue == 0) {
                                    times[aes_ok_cnt++] = udt;
                                    sum += udt;
                                    if (udt >= 8000ULL && udt <= 28000ULL) aes_in_band++;
                                }
                            }
                            if (aes_ok_cnt > 0) {
                                qsort(times, static_cast<size_t>(aes_ok_cnt), sizeof(uint64_t), a9_cmp_u64);
                                aes_min = times[0];
                                aes_p50 = times[aes_ok_cnt / 2];
                                aes_max = times[aes_ok_cnt - 1];
                                aes_avg = sum / static_cast<uint64_t>(aes_ok_cnt);
                                aes_spread = aes_max - aes_min;
                            }
                            a9_op_abort(&api, aop.get());
                        }
                    }
                    a9_del_key(&api, svc.get(), "hb_a9_aes", nullptr, nullptr, nullptr, nullptr, 0);
                }
            }
        }
    }

    uint64_t dur = hb_monotonic_us() - t0;
    hb::SafeJsonWriter jw(4096);
    jw.begin_obj();
    jw.kv_u64("durationUs", dur, false);
    jw.kv_bool("avail", avail, true);
    jw.kv_u64("binderRttP50Us", binder_rtt_p50, true);
    jw.kv_bool("hitFaaEmpty", hit_faa_empty, true);
    jw.kv_bool("hitDbRs", hit_db_rs, true);
    jw.kv_bool("hitWrapRedacted", hit_wrap_redacted, true);
    jw.kv_bool("hitRsbinderFmt", hit_rsbinder_fmt, true);
    jw.kv_bool("hitCh256OmkFmt", hit_ch256_omk_fmt, true);
    jw.kv_i64("getMissExc", get_miss_exc, true);
    jw.kv_i64("getMissSerr", get_miss_serr, true);
    jw.kv_i64("getMissPsz", get_miss_psz, true);
    jw.kv_i64("getMissRawLen", get_miss_raw_len, true);
    jw.kv_str("getMissMsg", get_miss_msg, true);
    jw.kv_i64("delMissExc", del_miss_exc, true);
    jw.kv_i64("delMissSerr", del_miss_serr, true);
    jw.kv_i64("delMissPsz", del_miss_psz, true);
    jw.kv_str("delMissMsg", del_miss_msg, true);
    jw.kv_i64("aadExc", aad_exc, true);
    jw.kv_i64("aadSerr", aad_serr, true);
    jw.kv_str("aadMsg", aad_msg, true);
    jw.kv_i64("faaTxSt", faa_tx_st, true);
    jw.kv_i64("faaExc", faa_exc, true);
    jw.kv_i64("faaSerr", faa_serr, true);
    jw.kv_i64("faaPsz", faa_psz, true);
    jw.kv_bool("faaStrOk", faa_str_ok != 0, true);
    jw.kv_i64("faaRawLen", faa_raw_len, true);
    jw.kv_str("faaMsg", faa_msg, true);
    jw.kv_i64("wrapExc", wrap_exc, true);
    jw.kv_i64("wrapSerr", wrap_serr, true);
    jw.kv_str("wrapMsg", wrap_msg, true);
    jw.kv_i64("ch256Exc", ch256_exc, true);
    jw.kv_i64("ch256Serr", ch256_serr, true);
    jw.kv_str("ch256Msg", ch256_msg, true);
    jw.kv_i64("aesOkCnt", aes_ok_cnt, true);
    jw.kv_u64("aesMinUs", aes_min, true);
    jw.kv_u64("aesP50Us", aes_p50, true);
    jw.kv_u64("aesAvgUs", aes_avg, true);
    jw.kv_u64("aesMaxUs", aes_max, true);
    jw.kv_u64("aesSpreadUs", aes_spread, true);
    jw.kv_i64("aesInBand", aes_in_band, true);
    jw.kv_i64("earlyBootGenExc", early_boot_gen_exc, true);
    jw.kv_i64("earlyBootGenSerr", early_boot_gen_serr, true);
    jw.kv_i64("earlyBootOpExc", early_boot_op_exc, true);
    jw.kv_i64("earlyBootOpSerr", early_boot_op_serr, true);
    jw.kv_bool("qtiProbed", qti_probed, true);
    jw.kv_i64("slot17Opened", slot17_opened, true);
    jw.kv_i64("slot17Op0Exc", slot17_op0_exc, true);
    jw.kv_i64("slot17Op0Serr", slot17_op0_serr, true);
    jw.kv_i64("slot35Opened", slot35_opened, true);
    jw.kv_i64("slot35Op0Exc", slot35_op0_exc, true);
    jw.kv_i64("slot35Op0Serr", slot35_op0_serr, true);
    jw.kv_i64("msboGenExc", msbo_gen_exc, true);
    jw.kv_i64("msboGenSerr", msbo_gen_serr, true);
    jw.end_obj();

    return jw.release_c_str();
}

/* ============================================================================
 * [A10] H1 / H1b Native Keystore2 getKeyEntry() KeyCharacteristics Reader
 *
 * Security & Spec Fixes:
 *  - Overflow-safe parcel framing on all 5 nested parcelables (resp, meta, kd, auth, kp)
 *  - AOSP SecurityLevel::KEYSTORE fixed from 3 -> 100 per SecurityLevel.aidl
 *  - Forward-compatible KeyParameter prefix parsing (rem >= 12 / rem >= 8 + kp_end jump)
 * ============================================================================ */
char *hb_run_keystore_key_chars_json_alloc(const char *alias) {
    bool avail = false;
    int32_t tx_st = -1, exc = -1, serr = 0;
    int32_t key_sec_level = -1;
    int32_t auth_count = 0;
    int parsed_tags = 0;
    hb_km_level_tags_t tee_t, sb_t, sw_t, ks_t;
    hb_init_level_tags(&tee_t);
    hb_init_level_tags(&sb_t);
    hb_init_level_tags(&sw_t);
    hb_init_level_tags(&ks_t);

    pthread_once(&s_binder_once, hb_init_binder_once);
    if (alias && alias[0] && s_bapi_a9_ok) {
        const a9_bapi_t api = s_bapi;
        hb::ScopedAIBinder<AIBinder> svc(
            api.base.checkService("android.system.keystore2.IKeystoreService/default"),
            api.base.decStrong);
        if (svc && s_cls_svc) {
            (void)api.base.associateClass(svc.get(), s_cls_svc);
            hb::ScopedAParcel<AParcel> in(api.base.delParcel);
            hb::ScopedAParcel<AParcel> out(api.base.delParcel);
            if (api.base.prepareTx(svc.get(), in.addr()) == 0 && in &&
                a9_write_key_desc(&api, in.get(), 0 /*DOMAIN_APP*/, -1, alias)) {
                tx_st = api.base.transact(svc.get(), kA9TxGetKeyEntry, in.addr(), out.addr(), 0);
                if (tx_st == 0 && out) {
                    int32_t dsz = api.getDataSize(out.get());
                    if (dsz >= 0 &&
                        a9_read_status_exc(&api, out.get(), &exc, &serr, nullptr, nullptr, nullptr, nullptr, 0) == 0 &&
                        exc == 0) {
                        int32_t resp_nn = 0;
                        if (api.base.readInt32(out.get(), &resp_nn) == 0 && resp_nn == 1) {
                            int32_t resp_start = api.getPos(out.get());
                            int32_t resp_sz = 0;
                            if (api.base.readInt32(out.get(), &resp_sz) == 0 &&
                                parcel_span_valid(resp_start, resp_sz, 4, dsz)) {
                                int32_t resp_end = resp_start + resp_sz;
                                /* Field 1: @nullable IKeystoreSecurityLevel iSecurityLevel */
                                AIBinder *sl_raw = nullptr;
                                if (api.base.readBinder(out.get(), &sl_raw) == 0) {
                                    hb::ScopedAIBinder<AIBinder> sl_guard(sl_raw, api.base.decStrong);
                                    /* Field 2: KeyMetadata metadata */
                                    int32_t meta_nn = 0;
                                    if (api.base.readInt32(out.get(), &meta_nn) == 0 && meta_nn == 1) {
                                        int32_t meta_start = api.getPos(out.get());
                                        int32_t meta_sz = 0;
                                        if (api.base.readInt32(out.get(), &meta_sz) == 0 &&
                                            parcel_span_valid(meta_start, meta_sz, 4, resp_end)) {
                                            int32_t meta_end = meta_start + meta_sz;
                                            /* Field 2.1: KeyDescriptor key (skip via stable parcelable size) */
                                            int32_t kd_nn = 0;
                                            bool ok = (api.base.readInt32(out.get(), &kd_nn) == 0);
                                            if (ok && kd_nn == 1) {
                                                int32_t kd_start = api.getPos(out.get());
                                                int32_t kd_sz = 0;
                                                ok = (api.base.readInt32(out.get(), &kd_sz) == 0 &&
                                                      parcel_span_valid(kd_start, kd_sz, 4, meta_end) &&
                                                      api.setPos(out.get(), kd_start + kd_sz) == 0);
                                            }
                                            /* Field 2.2: SecurityLevel keySecurityLevel */
                                            if (ok) ok = (api.base.readInt32(out.get(), &key_sec_level) == 0);
                                            /* Field 2.3: Authorization[] authorizations */
                                            if (ok && api.base.readInt32(out.get(), &auth_count) == 0 &&
                                                auth_count >= 0 && auth_count <= 512) {
                                                avail = true;
                                                for (int32_t i = 0; i < auth_count; ++i) {
                                                    int32_t auth_nn = 0;
                                                    if (api.base.readInt32(out.get(), &auth_nn) != 0) break;
                                                    if (auth_nn != 1) continue;
                                                    int32_t auth_start = api.getPos(out.get());
                                                    int32_t auth_sz = 0;
                                                    if (api.base.readInt32(out.get(), &auth_sz) != 0 ||
                                                        !parcel_span_valid(auth_start, auth_sz, 4, meta_end)) {
                                                        break;
                                                    }
                                                    int32_t auth_end = auth_start + auth_sz;

                                                    int32_t sec_lvl = -1;
                                                    int32_t kp_nn = 0;
                                                    if (api.base.readInt32(out.get(), &sec_lvl) == 0 &&
                                                        api.base.readInt32(out.get(), &kp_nn) == 0 && kp_nn == 1) {
                                                        int32_t kp_start = api.getPos(out.get());
                                                        int32_t kp_sz = 0;
                                                        if (api.base.readInt32(out.get(), &kp_sz) == 0 &&
                                                            parcel_span_valid(kp_start, kp_sz, 8, auth_end)) {
                                                            int32_t kp_end = kp_start + kp_sz;
                                                            int32_t tag = 0;
                                                            if (api.base.readInt32(out.get(), &tag) == 0) {
                                                                int32_t cur_pos = api.getPos(out.get());
                                                                if (cur_pos >= 0 && cur_pos <= kp_end) {
                                                                    int32_t rem = kp_end - cur_pos;
                                                                    int32_t u_idx = -1, u_val = -1;
                                                                    bool got_int = false;
                                                                    /* Forward-compatible KeyParameterValue prefix reader */
                                                                    if (rem >= 8) {
                                                                        int32_t w0 = 0;
                                                                        if (api.base.readInt32(out.get(), &w0) == 0) {
                                                                            uint32_t ttype =
                                                                                static_cast<uint32_t>(tag) & 0xF0000000U;
                                                                            bool is_uint_tag =
                                                                                (ttype == 0x30000000U || ttype == 0x40000000U);
                                                                            if (w0 == 1 && rem >= 12 && is_uint_tag) {
                                                                                /* nonNull(1) + union_tag(11=integer) + int32 */
                                                                                if (api.base.readInt32(out.get(), &u_idx) == 0 &&
                                                                                    u_idx == 11 &&
                                                                                    api.base.readInt32(out.get(), &u_val) == 0) {
                                                                                    got_int = true;
                                                                                }
                                                                            } else if (w0 == 11) {
                                                                                /* direct union_tag(11=integer) + int32 */
                                                                                if (api.base.readInt32(out.get(), &u_val) == 0) {
                                                                                    got_int = true;
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                    if (got_int) {
                                                                        if (sec_lvl == 1) {
                                                                            hb_store_level_tag(&tee_t, tag, u_val);
                                                                            parsed_tags++;
                                                                        } else if (sec_lvl == 2) {
                                                                            hb_store_level_tag(&sb_t, tag, u_val);
                                                                            parsed_tags++;
                                                                        } else if (sec_lvl == 0) {
                                                                            hb_store_level_tag(&sw_t, tag, u_val);
                                                                            parsed_tags++;
                                                                        } else if (sec_lvl == 100) {
                                                                            /* AOSP SecurityLevel::KEYSTORE == 100 */
                                                                            hb_store_level_tag(&ks_t, tag, u_val);
                                                                            parsed_tags++;
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            if (api.setPos(out.get(), kp_end) != 0) break;
                                                        }
                                                    }
                                                    if (api.setPos(out.get(), auth_end) != 0) break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    hb::SafeJsonWriter jw(512);
    jw.begin_obj();
    jw.kv_bool("avail", avail, false);
    jw.kv_i64("txSt", tx_st, true);
    jw.kv_i64("exc", exc, true);
    jw.kv_i64("serr", serr, true);
    jw.kv_i64("keySecLevel", key_sec_level, true);
    jw.kv_i64("authCount", auth_count, true);
    jw.kv_i64("parsedIntTags", parsed_tags, true);
    write_level_tags_obj(jw, "tee", tee_t);
    write_level_tags_obj(jw, "sb", sb_t);
    write_level_tags_obj(jw, "sw", sw_t);
    jw.key("ks", true);
    jw.begin_obj();
    jw.kv_i64("usageLimit", ks_t.usage_limit, false);
    jw.end_obj();
    jw.end_obj();

    return jw.release_c_str();
}

} // extern "C"
