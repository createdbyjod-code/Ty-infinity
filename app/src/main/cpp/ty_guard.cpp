#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>

#ifndef TY_GUARD_HOST_TEST
#include <jni.h>
#include <sys/syscall.h>
#endif

/*
 * Ty infinity — Native C++ Self-Integrity & Anti-Tamper Guard
 *
 * Enforces hard native termination whenever ANY of the following is tampered with:
 *   1. Process package name (checked against XOR-masked "tybuilds.two" via /proc/self/cmdline)
 *   2. APK Signing Block v2/v3 X.509 certificate SHA-256 (pure C++ parser, never trusts Java)
 *   3. Full APK ZIP Central Directory canonical SHA-256 (every entry except META-INF and libtyguard.so)
 *   4. Self-seal checksum protecting the embedded seal block
 *   5. sourceDir cross-check against /proc/self/maps
 */

namespace {

// Unique 16-byte marker located by tools/seal_apk.py (never duplicated anywhere else in binary)
struct __attribute__((packed)) TySealBlock {
    char     magic[16];            // "TY_SEAL_V1_MARK!"
    uint32_t version;              // 1
    uint32_t sealed;               // 0 = unsealed dev build, 1 = sealed release build
    uint8_t  cert_sha256_xor[32];  // SHA-256(cert DER) XOR (0xA7 + i * 13)
    uint8_t  cd_digest_xor[32];    // SHA-256(sorted CD table) XOR (0x5C + i * 17)
    uint32_t entry_count;          // Exact count of covered ZIP entries
    uint32_t seal_fnv1a;           // FNV-1a-32 over bytes [0..91]
};

static_assert(sizeof(TySealBlock) == 96, "TySealBlock must be exactly 96 bytes");

#ifndef TY_GUARD_HOST_TEST
__attribute__((used, section(".rodata")))
static const volatile TySealBlock g_ty_seal = {
#else
static volatile TySealBlock g_ty_seal = {
#endif
    {'T','Y','_','S','E','A','L','_','V','1','_','M','A','R','K','!'},
    1u,
    0u,
    {0},
    {0},
    0u,
    0u,
};

// XOR-obfuscated "tybuilds.two" with key (0x3D + i * 7)
static constexpr uint8_t kExpectedPkgXor[] = {
    static_cast<uint8_t>('t' ^ (0x3D + 0 * 7)),
    static_cast<uint8_t>('y' ^ (0x3D + 1 * 7)),
    static_cast<uint8_t>('b' ^ (0x3D + 2 * 7)),
    static_cast<uint8_t>('u' ^ (0x3D + 3 * 7)),
    static_cast<uint8_t>('i' ^ (0x3D + 4 * 7)),
    static_cast<uint8_t>('l' ^ (0x3D + 5 * 7)),
    static_cast<uint8_t>('d' ^ (0x3D + 6 * 7)),
    static_cast<uint8_t>('s' ^ (0x3D + 7 * 7)),
    static_cast<uint8_t>('.' ^ (0x3D + 8 * 7)),
    static_cast<uint8_t>('t' ^ (0x3D + 9 * 7)),
    static_cast<uint8_t>('w' ^ (0x3D + 10 * 7)),
    static_cast<uint8_t>('o' ^ (0x3D + 11 * 7)),
};
static constexpr size_t kExpectedPkgLen = sizeof(kExpectedPkgXor);

[[noreturn]] static inline void hard_crash(int reason) noexcept {
#ifdef TY_GUARD_HOST_TEST
    _exit(100 + (reason & 0x3F));
#else
    volatile uint32_t *poison = reinterpret_cast<volatile uint32_t *>(static_cast<uintptr_t>(0xDEAD0000u + (reason & 0xFFu)));
    *poison = 0xBAD0C0DEu;
    __builtin_trap();
    kill(getpid(), SIGKILL);
    _exit(137);
#endif
}

static inline uint32_t read_le32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint16_t read_le16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

static inline uint64_t read_le64(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

static inline void write_le32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static inline void write_le64(uint8_t *p, uint64_t v) noexcept {
    write_le32(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    write_le32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFULL));
}

static uint32_t fnv1a_32(const uint8_t *data, size_t len) noexcept {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint32_t>(data[i]);
        h *= 16777619u;
    }
    return h;
}

static bool ct_eq(const uint8_t *a, const uint8_t *b, size_t n) noexcept {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

// =========================================================================
// Minimal FIPS 180-4 SHA-256 (zero external deps, zero STL)
// =========================================================================
struct Sha256Ctx {
    uint32_t state[8];
    uint64_t bits;
    uint8_t  buf[64];
    size_t   buf_len;
};

static constexpr uint32_t kSha256K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u,
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(Sha256Ctx *ctx, const uint8_t block[64]) noexcept {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) noexcept {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bits = 0;
    ctx->buf_len = 0;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) noexcept {
    for (size_t i = 0; i < len; ++i) {
        ctx->buf[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->bits += 512;
            ctx->buf_len = 0;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) noexcept {
    ctx->bits += static_cast<uint64_t>(ctx->buf_len) * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        while (ctx->buf_len < 64) ctx->buf[ctx->buf_len++] = 0;
        sha256_transform(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    while (ctx->buf_len < 56) ctx->buf[ctx->buf_len++] = 0;
    for (int i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = static_cast<uint8_t>((ctx->bits >> (56 - i * 8)) & 0xFFu);
    }
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = static_cast<uint8_t>((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(ctx->state[i] & 0xFFu);
    }
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) noexcept {
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

// =========================================================================
// File reading helpers
// =========================================================================
static bool pread_all(int fd, off_t offset, uint8_t *buf, size_t len) noexcept {
    size_t got = 0;
    while (got < len) {
        ssize_t n = pread(fd, buf + got, len - got, offset + static_cast<off_t>(got));
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

static void copy_seal(TySealBlock *out) noexcept {
    uint8_t *dst = reinterpret_cast<uint8_t *>(out);
    const volatile uint8_t *src = reinterpret_cast<const volatile uint8_t *>(&g_ty_seal);
    for (size_t i = 0; i < sizeof(TySealBlock); ++i) {
        dst[i] = src[i];
    }
}

static void verify_package_name() noexcept {
    char cmdline[256];
    memset(cmdline, 0, sizeof(cmdline));
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) hard_crash(1);
    ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
    close(fd);
    if (n <= 0) hard_crash(2);

    // Process name before optional ':subproc'
    size_t pkg_len = 0;
    while (pkg_len < static_cast<size_t>(n) && cmdline[pkg_len] != '\0' && cmdline[pkg_len] != ':') {
        pkg_len++;
    }
    if (pkg_len != kExpectedPkgLen) hard_crash(3);

    uint8_t expected[kExpectedPkgLen];
    for (size_t i = 0; i < kExpectedPkgLen; ++i) {
        expected[i] = static_cast<uint8_t>(kExpectedPkgXor[i] ^ (0x3D + i * 7));
    }
    if (!ct_eq(reinterpret_cast<const uint8_t *>(cmdline), expected, kExpectedPkgLen)) {
        hard_crash(4);
    }
}

static bool find_base_apk_from_maps(char *out_path, size_t out_cap) noexcept {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[16384];
    char line[1024];
    size_t line_len = 0;
    bool found = false;

    while (!found) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (c == '\n') {
                line[line_len] = '\0';
                // Locate path starting at '/'
                const char *slash = strchr(line, '/');
                if (slash && strstr(slash, "base.apk") != nullptr) {
                    // Reject deleted APKs or /data/local/tmp
                    if (strstr(slash, "(deleted)") == nullptr &&
                        strstr(slash, "tybuilds.two") != nullptr) {
                        size_t pl = strlen(slash);
                        while (pl > 0 && (slash[pl - 1] == ' ' || slash[pl - 1] == '\r')) pl--;
                        if (pl + 1 <= out_cap) {
                            memcpy(out_path, slash, pl);
                            out_path[pl] = '\0';
                            found = true;
                            break;
                        }
                    }
                }
                line_len = 0;
            } else if (line_len + 1 < sizeof(line)) {
                line[line_len++] = c;
            }
        }
    }
    close(fd);
    return found;
}

static bool parse_eocd(int fd, off_t file_size, uint64_t *out_cd_offset, uint64_t *out_cd_size) noexcept {
    if (file_size < 22) return false;
    const size_t max_tail = 65557u;
    size_t tail_len = static_cast<size_t>(file_size) < max_tail ? static_cast<size_t>(file_size) : max_tail;
    uint8_t *tail = static_cast<uint8_t *>(malloc(tail_len));
    if (!tail) return false;

    bool ok = pread_all(fd, file_size - static_cast<off_t>(tail_len), tail, tail_len);
    if (ok) {
        ok = false;
        for (ssize_t i = static_cast<ssize_t>(tail_len) - 22; i >= 0; --i) {
            if (read_le32(tail + i) == 0x06054b50u) {
                uint16_t comment_len = read_le16(tail + i + 20);
                if (static_cast<size_t>(i) + 22u + comment_len == tail_len) {
                    *out_cd_size = read_le32(tail + i + 12);
                    *out_cd_offset = read_le32(tail + i + 16);
                    ok = true;
                    break;
                }
            }
        }
    }
    free(tail);
    return ok;
}

// Pure C++ APK Signing Block v2 (0x7109871a) / v3 (0xf05368c0) certificate SHA-256 extractor
static bool verify_apk_signing_block_cert(int fd, uint64_t cd_offset, const uint8_t expected_cert_sha256[32]) noexcept {
    if (cd_offset < 32) return false;
    uint8_t footer[24];
    if (!pread_all(fd, static_cast<off_t>(cd_offset - 24), footer, 24)) return false;
    if (memcmp(footer + 8, "APK Sig Block 42", 16) != 0) return false;

    uint64_t block_size_footer = read_le64(footer);
    if (block_size_footer < 24 || block_size_footer + 8 > cd_offset) return false;
    if (block_size_footer > 16u * 1024u * 1024u) return false; // sanity bound 16MB

    uint64_t block_start = cd_offset - (block_size_footer + 8);
    uint8_t head[8];
    if (!pread_all(fd, static_cast<off_t>(block_start), head, 8)) return false;
    if (read_le64(head) != block_size_footer) return false;

    size_t pairs_len = static_cast<size_t>(block_size_footer - 24);
    uint8_t *pairs = static_cast<uint8_t *>(malloc(pairs_len));
    if (!pairs) return false;

    bool cert_ok = false;
    if (pread_all(fd, static_cast<off_t>(block_start + 8), pairs, pairs_len)) {
        size_t pos = 0;
        while (pos + 12 <= pairs_len) {
            uint64_t pair_len = read_le64(pairs + pos);
            pos += 8;
            if (pair_len < 4 || pair_len > pairs_len - pos) break;
            uint32_t id = read_le32(pairs + pos);
            const uint8_t *val = pairs + pos + 4;
            size_t val_len = static_cast<size_t>(pair_len - 4);
            pos += static_cast<size_t>(pair_len);

            // APK Signature Scheme v2 or v3
            if (id == 0x7109871au || id == 0xf05368c0u) {
                if (val_len < 12) continue;
                uint32_t signers_len = read_le32(val);
                if (4u + signers_len > val_len || signers_len < 8) continue;
                const uint8_t *signers = val + 4;
                uint32_t signer_len = read_le32(signers);
                if (4u + signer_len > signers_len || signer_len < 8) continue;
                const uint8_t *signer = signers + 4;
                uint32_t signed_data_len = read_le32(signer);
                if (4u + signed_data_len > signer_len || signed_data_len < 12) continue;
                const uint8_t *sd = signer + 4;
                // sd: [digests_len:4][digests...][certs_len:4][certs...]
                uint32_t digests_len = read_le32(sd);
                if (4u + digests_len + 4u > signed_data_len) continue;
                const uint8_t *certs_field = sd + 4u + digests_len;
                uint32_t certs_len = read_le32(certs_field);
                if (certs_field + 4u + certs_len > sd + signed_data_len || certs_len < 4) continue;
                const uint8_t *certs = certs_field + 4;
                uint32_t cert_len = read_le32(certs);
                if (4u + cert_len > certs_len || cert_len == 0) continue;

                uint8_t actual_sha[32];
                sha256_bytes(certs + 4, cert_len, actual_sha);
                if (ct_eq(actual_sha, expected_cert_sha256, 32)) {
                    cert_ok = true;
                } else {
                    free(pairs);
                    return false; // wrong signer cert detected immediately!
                }
            }
        }
    }
    free(pairs);
    return cert_ok;
}

struct CdEntry {
    char    *name;
    uint32_t name_len;
    uint64_t size;
    uint32_t crc32;
};

static int cmp_cd_entry(const void *a, const void *b) noexcept {
    const auto *ea = static_cast<const CdEntry *>(a);
    const auto *eb = static_cast<const CdEntry *>(b);
    uint32_t min_len = ea->name_len < eb->name_len ? ea->name_len : eb->name_len;
    int r = memcmp(ea->name, eb->name, min_len);
    if (r != 0) return r;
    if (ea->name_len < eb->name_len) return -1;
    if (ea->name_len > eb->name_len) return 1;
    return 0;
}

static bool is_excluded_entry(const char *name, uint32_t name_len) noexcept {
    // Exclude META-INF/* (signature files change during signing)
    if (name_len >= 9 && memcmp(name, "META-INF/", 9) == 0) return true;
    // Exclude lib/*/libtyguard.so (contains the seal block itself; protected by APK Sig Block v2/v3 cert pin!)
    if (name_len >= 18 && memcmp(name, "lib/", 4) == 0) {
        static const char kSuffix[] = "/libtyguard.so";
        constexpr size_t kSuffixLen = sizeof(kSuffix) - 1;
        if (name_len >= 4 + kSuffixLen &&
            memcmp(name + name_len - kSuffixLen, kSuffix, kSuffixLen) == 0) {
            return true;
        }
    }
    return false;
}

static bool verify_cd_digest(
    int fd,
    uint64_t cd_offset,
    uint64_t cd_size,
    uint32_t expected_count,
    const uint8_t expected_digest[32]
) noexcept {
    if (cd_size == 0 || cd_size > 16u * 1024u * 1024u) return false;
    uint8_t *cd = static_cast<uint8_t *>(malloc(static_cast<size_t>(cd_size)));
    if (!cd) return false;
    if (!pread_all(fd, static_cast<off_t>(cd_offset), cd, static_cast<size_t>(cd_size))) {
        free(cd);
        return false;
    }

    size_t cap = 256;
    size_t count = 0;
    CdEntry *entries = static_cast<CdEntry *>(malloc(cap * sizeof(CdEntry)));
    if (!entries) {
        free(cd);
        return false;
    }

    size_t pos = 0;
    bool parse_ok = true;
    while (pos < static_cast<size_t>(cd_size)) {
        if (pos + 46 > static_cast<size_t>(cd_size) || read_le32(cd + pos) != 0x02014b50u) {
            parse_ok = false;
            break;
        }
        uint32_t crc32 = read_le32(cd + pos + 16);
        uint32_t uncomp_size = read_le32(cd + pos + 24);
        uint16_t name_len = read_le16(cd + pos + 28);
        uint16_t extra_len = read_le16(cd + pos + 30);
        uint16_t comment_len = read_le16(cd + pos + 32);
        if (pos + 46u + name_len + extra_len + comment_len > static_cast<size_t>(cd_size)) {
            parse_ok = false;
            break;
        }
        const char *name = reinterpret_cast<const char *>(cd + pos + 46);
        pos += 46u + name_len + extra_len + comment_len;

        if (is_excluded_entry(name, name_len)) continue;
        if (count == cap) {
            size_t new_cap = cap * 2;
            auto *grown = static_cast<CdEntry *>(realloc(entries, new_cap * sizeof(CdEntry)));
            if (!grown) {
                parse_ok = false;
                break;
            }
            entries = grown;
            cap = new_cap;
        }
        entries[count].name = const_cast<char *>(name);
        entries[count].name_len = name_len;
        entries[count].size = static_cast<uint64_t>(uncomp_size);
        entries[count].crc32 = crc32;
        count++;
    }

    bool ok = false;
    if (parse_ok && count == expected_count) {
        qsort(entries, count, sizeof(CdEntry), cmp_cd_entry);
        Sha256Ctx sha;
        sha256_init(&sha);
        uint8_t meta[14];
        for (size_t i = 0; i < count; ++i) {
            sha256_update(&sha, reinterpret_cast<const uint8_t *>(entries[i].name), entries[i].name_len);
            meta[0] = 0;
            write_le64(meta + 1, entries[i].size);
            write_le32(meta + 9, entries[i].crc32);
            meta[13] = '\n';
            sha256_update(&sha, meta, sizeof(meta));
        }
        uint8_t actual[32];
        sha256_final(&sha, actual);
        ok = ct_eq(actual, expected_digest, 32);
    }

    free(entries);
    free(cd);
    return ok;
}

static bool verify_apk_path(const char *apk_path, const TySealBlock &seal) noexcept {
    int fd = open(apk_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    off_t fsize = lseek(fd, 0, SEEK_END);
    if (fsize < 22) {
        close(fd);
        return false;
    }

    uint64_t cd_offset = 0, cd_size = 0;
    if (!parse_eocd(fd, fsize, &cd_offset, &cd_size)) {
        close(fd);
        return false;
    }

    uint8_t expected_cert[32];
    uint8_t expected_cd[32];
    for (size_t i = 0; i < 32; ++i) {
        expected_cert[i] = static_cast<uint8_t>(seal.cert_sha256_xor[i] ^ (0xA7 + i * 13));
        expected_cd[i]   = static_cast<uint8_t>(seal.cd_digest_xor[i] ^ (0x5C + i * 17));
    }

    bool cert_ok = verify_apk_signing_block_cert(fd, cd_offset, expected_cert);
    bool cd_ok   = cert_ok && verify_cd_digest(fd, cd_offset, cd_size, seal.entry_count, expected_cd);
    close(fd);
    return cert_ok && cd_ok;
}

static void run_full_verification(const char *source_dir_opt) noexcept {
#ifndef TY_GUARD_HOST_TEST
    // 1. Always enforce package name "tybuilds.two" (even in unsealed debug builds)
    verify_package_name();
#endif

    // 2. Read seal block & validate self-checksum when sealed
    TySealBlock seal;
    copy_seal(&seal);
    if (fnv1a_32(reinterpret_cast<const uint8_t *>(seal.magic), 16) != 0xfd78c79du || seal.version != 1u) {
        hard_crash(10);
    }
    if (seal.sealed == 0u) {
        // Unsealed dev/debug build: package check passed
        return;
    }
    uint32_t expected_fnv = fnv1a_32(reinterpret_cast<const uint8_t *>(&seal), offsetof(TySealBlock, seal_fnv1a));
    if (expected_fnv != seal.seal_fnv1a) {
        hard_crash(11);
    }

    char apk_path[512];
    apk_path[0] = '\0';

#ifndef TY_GUARD_HOST_TEST
    if (!find_base_apk_from_maps(apk_path, sizeof(apk_path))) {
        hard_crash(12);
    }
    // If Java supplied sourceDir, ensure it matches the actually mapped base.apk
    if (source_dir_opt && source_dir_opt[0] != '\0') {
        if (strcmp(source_dir_opt, apk_path) != 0) {
            hard_crash(13);
        }
    }
#else
    if (!source_dir_opt || !source_dir_opt[0]) hard_crash(12);
    strncpy(apk_path, source_dir_opt, sizeof(apk_path) - 1);
    apk_path[sizeof(apk_path) - 1] = '\0';
#endif

    if (!verify_apk_path(apk_path, seal)) {
        hard_crash(14);
    }
}

} // namespace

#ifndef TY_GUARD_HOST_TEST
extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    // Enforce integrity immediately on native library load (before Java runs!)
    run_full_verification(nullptr);
    return JNI_VERSION_1_6;
}

JNIEXPORT jboolean JNICALL
Java_tybuilds_two_TyGuard_nativeVerify(JNIEnv *env, jclass clazz, jstring jSourceDir) {
    (void)clazz;
    char buf[512];
    buf[0] = '\0';
    if (jSourceDir != nullptr) {
        const char *utf = env->GetStringUTFChars(jSourceDir, nullptr);
        if (!utf) hard_crash(20);
        strncpy(buf, utf, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        env->ReleaseStringUTFChars(jSourceDir, utf);
    }
    run_full_verification(buf);
    return JNI_TRUE;
}

} // extern "C"
#else
// Host test harness to verify the exact C++ guard logic on real and tampered APKs
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <apk-path> [so-with-seal-path]\n", argv[0]);
        return 2;
    }
    if (argc >= 3) {
        // Load patched TySealBlock from compiled libtyguard.so
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) { perror("open so"); return 3; }
        off_t sz = lseek(fd, 0, SEEK_END);
        uint8_t *buf = static_cast<uint8_t *>(malloc(static_cast<size_t>(sz)));
        if (!buf || !pread_all(fd, 0, buf, static_cast<size_t>(sz))) { close(fd); return 4; }
        close(fd);
        const char marker[] = "TY_SEAL_V1_MARK!";
        bool patched = false;
        for (size_t i = 0; i + sizeof(TySealBlock) <= static_cast<size_t>(sz); ++i) {
            if (memcmp(buf + i, marker, 16) == 0) {
                memcpy(const_cast<TySealBlock *>(&g_ty_seal), buf + i, sizeof(TySealBlock));
                patched = true;
                break;
            }
        }
        free(buf);
        if (!patched) { fprintf(stderr, "marker not found in %s\n", argv[2]); return 5; }
    }
    run_full_verification(argv[1]);
    printf("TY_GUARD_OK: %s\n", argv[1]);
    return 0;
}
#endif
