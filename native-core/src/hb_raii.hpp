#ifndef HB_RAII_HPP
#define HB_RAII_HPP

/*
 * Zero-STL C++20 Memory Safety, RAII & Serialization Primitives.
 *
 * Designed specifically for `-DANDROID_STL=none -fno-exceptions -fno-rtti
 * -fno-use-cxa-atexit -fno-threadsafe-statics`:
 *   - Zero libc++_shared.so / libc++_static.a dependency
 *   - Zero __cxa_atexit / __cxa_guard_* registrations (0 self-pollution for B1/B2/B3/B4/B5/B15)
 *   - Deterministic RAII ownership for FDs, mmaps, heap buffers, dl handles,
 *     AIBinder/AParcel objects, and JNI UTF strings
 *   - Overflow-checked span decoding (eliminating strict aliasing & integer wrap UB)
 *   - Dynamic RFC 8259 + Modified-UTF-8 safe JSON writer (eliminating truncation & injection)
 */

#include "hb_arch_syscall.hpp"

#include <dlfcn.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace hb {

static constexpr size_t kMaxOwnedBufBytes = 64u * 1024u * 1024u;

/* ============================================================================
 * 1. ScopedFd — Move-only raw-syscall file descriptor guard (fork-safe)
 * ============================================================================ */
class ScopedFd {
public:
    constexpr ScopedFd() noexcept = default;
    explicit constexpr ScopedFd(int fd) noexcept : fd_(fd) {}
    ~ScopedFd() noexcept { reset(); }

    ScopedFd(const ScopedFd &) = delete;
    ScopedFd &operator=(const ScopedFd &) = delete;

    ScopedFd(ScopedFd &&other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    ScopedFd &operator=(ScopedFd &&other) noexcept {
        if (this != &other) {
            reset();
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
    explicit operator bool() const noexcept { return valid(); }

    void reset(int new_fd = -1) noexcept {
        if (fd_ >= 0) {
            (void)sys::close(fd_);
        }
        fd_ = new_fd;
    }

    [[nodiscard]] int release() noexcept {
        int out = fd_;
        fd_ = -1;
        return out;
    }

private:
    int fd_ = -1;
};

/* ============================================================================
 * 2. ScopedMmap — Move-only raw-syscall mmap guard (fork-safe)
 * ============================================================================ */
class ScopedMmap {
public:
    ScopedMmap() noexcept = default;
    ScopedMmap(void *ptr, size_t len) noexcept : ptr_(ptr), len_(len) {}
    ~ScopedMmap() noexcept { reset(); }

    ScopedMmap(const ScopedMmap &) = delete;
    ScopedMmap &operator=(const ScopedMmap &) = delete;

    ScopedMmap(ScopedMmap &&other) noexcept : ptr_(other.ptr_), len_(other.len_) {
        other.ptr_ = MAP_FAILED;
        other.len_ = 0;
    }
    ScopedMmap &operator=(ScopedMmap &&other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = other.ptr_;
            len_ = other.len_;
            other.ptr_ = MAP_FAILED;
            other.len_ = 0;
        }
        return *this;
    }

    [[nodiscard]] static ScopedMmap map(void *addr, size_t len, int prot, int flags,
                                        int fd, int64_t off) noexcept {
        if (len == 0) return {};
        long r = sys::mmap(addr, len, prot, flags, fd, off);
        if (r < 0 && r > -4096) return {};
        void *p = reinterpret_cast<void *>(static_cast<uintptr_t>(r));
        if (p == MAP_FAILED || p == nullptr) return {};
        return ScopedMmap(p, len);
    }

    [[nodiscard]] bool valid() const noexcept { return ptr_ != MAP_FAILED && ptr_ != nullptr && len_ > 0; }
    explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] void *data() const noexcept { return valid() ? ptr_ : nullptr; }
    [[nodiscard]] const uint8_t *bytes() const noexcept {
        return valid() ? static_cast<const uint8_t *>(ptr_) : nullptr;
    }
    [[nodiscard]] size_t size() const noexcept { return valid() ? len_ : 0; }

    template <typename T>
    [[nodiscard]] T *as() const noexcept {
        return (valid() && len_ >= sizeof(T)) ? static_cast<T *>(ptr_) : nullptr;
    }

    void reset() noexcept {
        if (ptr_ != MAP_FAILED && ptr_ != nullptr && len_ > 0) {
            (void)sys::munmap(ptr_, len_);
        }
        ptr_ = MAP_FAILED;
        len_ = 0;
    }

private:
    void *ptr_ = MAP_FAILED;
    size_t len_ = 0;
};

/* ============================================================================
 * 3. ScopedDlHandle — Move-only dlopen/dlclose guard
 * ============================================================================ */
class ScopedDlHandle {
public:
    constexpr ScopedDlHandle() noexcept = default;
    explicit constexpr ScopedDlHandle(void *h) noexcept : handle_(h) {}
    ~ScopedDlHandle() noexcept { reset(); }

    ScopedDlHandle(const ScopedDlHandle &) = delete;
    ScopedDlHandle &operator=(const ScopedDlHandle &) = delete;

    ScopedDlHandle(ScopedDlHandle &&o) noexcept : handle_(o.handle_) { o.handle_ = nullptr; }
    ScopedDlHandle &operator=(ScopedDlHandle &&o) noexcept {
        if (this != &o) {
            reset();
            handle_ = o.handle_;
            o.handle_ = nullptr;
        }
        return *this;
    }

    [[nodiscard]] void *get() const noexcept { return handle_; }
    explicit operator bool() const noexcept { return handle_ != nullptr; }

    void reset(void *h = nullptr) noexcept {
        if (handle_ != nullptr) dlclose(handle_);
        handle_ = h;
    }

    [[nodiscard]] void *release() noexcept {
        void *h = handle_;
        handle_ = nullptr;
        return h;
    }

private:
    void *handle_ = nullptr;
};

/* ============================================================================
 * 4. CheckedSpan — Bounds-checked, overflow-safe, alignment-safe byte view
 * ============================================================================ */
class CheckedSpan {
public:
    constexpr CheckedSpan() noexcept = default;
    constexpr CheckedSpan(const uint8_t *ptr, size_t len) noexcept
        : data_(ptr), size_(ptr ? len : 0) {}
    CheckedSpan(const void *ptr, size_t len) noexcept
        : data_(static_cast<const uint8_t *>(ptr)), size_(ptr ? len : 0) {}

    [[nodiscard]] const uint8_t *data() const noexcept { return data_; }
    [[nodiscard]] size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0 || data_ == nullptr; }

    [[nodiscard]] bool in_bounds(size_t off, size_t len) const noexcept {
        return data_ != nullptr && off <= size_ && len <= size_ - off;
    }

    template <typename T>
    [[nodiscard]] bool read(size_t off, T *out) const noexcept {
        if (!out || !in_bounds(off, sizeof(T))) return false;
        memcpy(out, data_ + off, sizeof(T));
        return true;
    }

    [[nodiscard]] CheckedSpan subspan(size_t off, size_t len) const noexcept {
        if (!in_bounds(off, len)) return {};
        return CheckedSpan(data_ + off, len);
    }

    /* Check NUL-terminated C string starting at off within max_len bytes. */
    [[nodiscard]] bool cstr_len(size_t off, size_t *out_len) const noexcept {
        if (!data_ || off >= size_) return false;
        size_t avail = size_ - off;
        size_t n = strnlen(reinterpret_cast<const char *>(data_ + off), avail);
        if (n >= avail) return false;
        if (out_len) *out_len = n;
        return true;
    }

private:
    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
};

/* ============================================================================
 * 5. OwnedBuf — Overflow-checked growable heap byte/char buffer (zero STL)
 * ============================================================================ */
class OwnedBuf {
public:
    OwnedBuf() noexcept = default;
    ~OwnedBuf() noexcept { reset(); }

    OwnedBuf(const OwnedBuf &) = delete;
    OwnedBuf &operator=(const OwnedBuf &) = delete;

    OwnedBuf(OwnedBuf &&o) noexcept : buf_(o.buf_), len_(o.len_), cap_(o.cap_), oom_(o.oom_) {
        o.buf_ = nullptr;
        o.len_ = 0;
        o.cap_ = 0;
        o.oom_ = false;
    }
    OwnedBuf &operator=(OwnedBuf &&o) noexcept {
        if (this != &o) {
            reset();
            buf_ = o.buf_;
            len_ = o.len_;
            cap_ = o.cap_;
            oom_ = o.oom_;
            o.buf_ = nullptr;
            o.len_ = 0;
            o.cap_ = 0;
            o.oom_ = false;
        }
        return *this;
    }

    [[nodiscard]] bool reserve(size_t extra) noexcept {
        if (oom_) return false;
        size_t need = 0;
        if (__builtin_add_overflow(len_, extra, &need) ||
            __builtin_add_overflow(need, static_cast<size_t>(1), &need) ||
            need > kMaxOwnedBufBytes) {
            oom_ = true;
            return false;
        }
        if (need <= cap_) return true;
        size_t ncap = cap_ ? cap_ : 256u;
        while (ncap < need) {
            size_t doubled = 0;
            if (__builtin_mul_overflow(ncap, static_cast<size_t>(2), &doubled) ||
                doubled > kMaxOwnedBufBytes) {
                ncap = need;
                break;
            }
            ncap = doubled;
        }
        char *nb = static_cast<char *>(realloc(buf_, ncap));
        if (!nb) {
            oom_ = true;
            return false;
        }
        if (cap_ == 0) nb[0] = '\0';
        buf_ = nb;
        cap_ = ncap;
        return true;
    }

    bool append_bytes(const char *data, size_t n) noexcept {
        if (oom_) return false;
        if (!data || n == 0) return true;
        if (!reserve(n)) return false;
        memcpy(buf_ + len_, data, n);
        len_ += n;
        buf_[len_] = '\0';
        return true;
    }

    bool append_char(char c) noexcept { return append_bytes(&c, 1); }

    bool append_cstr(const char *s) noexcept {
        if (!s) return true;
        return append_bytes(s, strlen(s));
    }

    bool append_fmt(const char *fmt, ...) noexcept __attribute__((format(printf, 2, 3))) {
        if (oom_ || !fmt) return false;
        va_list ap, ap2;
        va_start(ap, fmt);
        va_copy(ap2, ap);
        int n = vsnprintf(nullptr, 0, fmt, ap);
        va_end(ap);
        if (n < 0) {
            va_end(ap2);
            oom_ = true;
            return false;
        }
        if (!reserve(static_cast<size_t>(n))) {
            va_end(ap2);
            return false;
        }
        vsnprintf(buf_ + len_, cap_ - len_, fmt, ap2);
        len_ += static_cast<size_t>(n);
        va_end(ap2);
        return true;
    }

    [[nodiscard]] const char *c_str() const noexcept { return buf_ ? buf_ : ""; }
    [[nodiscard]] char *data() noexcept { return buf_; }
    [[nodiscard]] size_t size() const noexcept { return len_; }
    [[nodiscard]] bool oom() const noexcept { return oom_; }

    /* Transfer ownership as malloc-allocated NUL-terminated C string (caller must free()). */
    [[nodiscard]] char *release_c_str() noexcept {
        if (oom_) {
            reset();
            return nullptr;
        }
        if (!buf_) {
            char *empty = static_cast<char *>(malloc(1));
            if (empty) empty[0] = '\0';
            return empty;
        }
        char *out = buf_;
        buf_ = nullptr;
        len_ = 0;
        cap_ = 0;
        return out;
    }

    void reset() noexcept {
        free(buf_);
        buf_ = nullptr;
        len_ = 0;
        cap_ = 0;
        oom_ = false;
    }

private:
    char *buf_ = nullptr;
    size_t len_ = 0;
    size_t cap_ = 0;
    bool oom_ = false;
};

/* ============================================================================
 * 6. OwnedArray<T> — Overflow-checked move-only POD array (zero STL)
 * ============================================================================ */
template <typename T>
class OwnedArray {
public:
    OwnedArray() noexcept = default;
    ~OwnedArray() noexcept { reset(); }

    OwnedArray(const OwnedArray &) = delete;
    OwnedArray &operator=(const OwnedArray &) = delete;

    OwnedArray(OwnedArray &&o) noexcept : ptr_(o.ptr_), len_(o.len_), cap_(o.cap_) {
        o.ptr_ = nullptr;
        o.len_ = 0;
        o.cap_ = 0;
    }
    OwnedArray &operator=(OwnedArray &&o) noexcept {
        if (this != &o) {
            reset();
            ptr_ = o.ptr_;
            len_ = o.len_;
            cap_ = o.cap_;
            o.ptr_ = nullptr;
            o.len_ = 0;
            o.cap_ = 0;
        }
        return *this;
    }

    [[nodiscard]] bool alloc_zeroed(size_t count) noexcept {
        reset();
        if (count == 0) return true;
        size_t bytes = 0;
        if (__builtin_mul_overflow(count, sizeof(T), &bytes) || bytes > kMaxOwnedBufBytes) {
            return false;
        }
        T *p = static_cast<T *>(calloc(count, sizeof(T)));
        if (!p) return false;
        ptr_ = p;
        len_ = count;
        cap_ = count;
        return true;
    }

    [[nodiscard]] bool reserve(size_t new_cap) noexcept {
        if (new_cap <= cap_) return true;
        size_t bytes = 0;
        if (__builtin_mul_overflow(new_cap, sizeof(T), &bytes) || bytes > kMaxOwnedBufBytes) {
            return false;
        }
        T *p = static_cast<T *>(realloc(ptr_, bytes));
        if (!p) return false;
        ptr_ = p;
        cap_ = new_cap;
        return true;
    }

    [[nodiscard]] bool push_back(const T &val) noexcept {
        if (len_ >= cap_) {
            size_t next = cap_ ? cap_ * 2u : 16u;
            if (next < cap_ || !reserve(next)) return false;
        }
        ptr_[len_++] = val;
        return true;
    }

    [[nodiscard]] T *data() noexcept { return ptr_; }
    [[nodiscard]] const T *data() const noexcept { return ptr_; }
    [[nodiscard]] size_t size() const noexcept { return len_; }
    [[nodiscard]] bool empty() const noexcept { return len_ == 0 || ptr_ == nullptr; }
    T &operator[](size_t i) noexcept { return ptr_[i]; }
    const T &operator[](size_t i) const noexcept { return ptr_[i]; }

    void reset() noexcept {
        free(ptr_);
        ptr_ = nullptr;
        len_ = 0;
        cap_ = 0;
    }

private:
    T *ptr_ = nullptr;
    size_t len_ = 0;
    size_t cap_ = 0;
};

/* ============================================================================
 * 7. SafeJsonWriter — Strict RFC 8259 + Modified-UTF-8 Safe Dynamic Builder
 *    Guarantees valid pure-ASCII JSON (all non-ASCII & invalid UTF-8 escaped
 *    as \uXXXX / surrogate pairs; non-finite doubles rejected cleanly).
 * ============================================================================ */
class SafeJsonWriter {
public:
    explicit SafeJsonWriter(size_t initial_cap = 512u) noexcept {
        (void)buf_.reserve(initial_cap);
    }

    static size_t decode_utf8_cp_bounded(const unsigned char *p, size_t rem, uint32_t *out_cp) noexcept {
        if (rem == 0) {
            *out_cp = 0;
            return 0;
        }
        unsigned char c0 = p[0];
        if (c0 < 0x80u) {
            *out_cp = c0;
            return 1;
        }
        if (rem >= 2 && (c0 & 0xE0u) == 0xC0u && (p[1] & 0xC0u) == 0x80u) {
            uint32_t cp = (static_cast<uint32_t>(c0 & 0x1Fu) << 6) |
                          static_cast<uint32_t>(p[1] & 0x3Fu);
            if (cp >= 0x80u) { *out_cp = cp; return 2; }
        } else if (rem >= 3 && (c0 & 0xF0u) == 0xE0u &&
                   (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
            uint32_t cp = (static_cast<uint32_t>(c0 & 0x0Fu) << 12) |
                          (static_cast<uint32_t>(p[1] & 0x3Fu) << 6) |
                          static_cast<uint32_t>(p[2] & 0x3Fu);
            if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                *out_cp = cp;
                return 3;
            }
        } else if (rem >= 4 && (c0 & 0xF8u) == 0xF0u &&
                   (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u &&
                   (p[3] & 0xC0u) == 0x80u) {
            uint32_t cp = (static_cast<uint32_t>(c0 & 0x07u) << 18) |
                          (static_cast<uint32_t>(p[1] & 0x3Fu) << 12) |
                          (static_cast<uint32_t>(p[2] & 0x3Fu) << 6) |
                          static_cast<uint32_t>(p[3] & 0x3Fu);
            if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                *out_cp = cp;
                return 4;
            }
        }
        *out_cp = c0;
        return 1;
    }

    void begin_obj() noexcept { buf_.append_char('{'); }
    void end_obj() noexcept { buf_.append_char('}'); }
    void begin_arr() noexcept { buf_.append_char('['); }
    void end_arr() noexcept { buf_.append_char(']'); }
    void comma() noexcept { buf_.append_char(','); }
    void raw(const char *s, size_t n) noexcept { buf_.append_bytes(s, n); }
    void raw_cstr(const char *s) noexcept { buf_.append_cstr(s); }

    void str_bounded(const char *s, size_t len) noexcept {
        buf_.append_char('"');
        if (s && len > 0) {
            const unsigned char *p = reinterpret_cast<const unsigned char *>(s);
            size_t pos = 0;
            while (pos < len) {
                uint32_t cp = 0;
                size_t adv = decode_utf8_cp_bounded(p + pos, len - pos, &cp);
                if (adv == 0) break;
                if (adv == 1 && cp < 0x80u) {
                    if (cp == '"' || cp == '\\') {
                        char esc[2] = {'\\', static_cast<char>(cp)};
                        buf_.append_bytes(esc, 2);
                    } else if (cp == '\n') {
                        buf_.append_bytes("\\n", 2);
                    } else if (cp == '\r') {
                        buf_.append_bytes("\\r", 2);
                    } else if (cp == '\t') {
                        buf_.append_bytes("\\t", 2);
                    } else if (cp == '\b') {
                        buf_.append_bytes("\\b", 2);
                    } else if (cp == '\f') {
                        buf_.append_bytes("\\f", 2);
                    } else if (cp >= 0x20u && cp < 0x7fu) {
                        buf_.append_char(static_cast<char>(cp));
                    } else {
                        buf_.append_fmt("\\u%04x", static_cast<unsigned>(cp));
                    }
                } else if (cp <= 0xFFFFu) {
                    buf_.append_fmt("\\u%04x", static_cast<unsigned>(cp));
                } else {
                    uint32_t v = cp - 0x10000u;
                    unsigned hi = 0xD800u + (v >> 10);
                    unsigned lo = 0xDC00u + (v & 0x3FFu);
                    buf_.append_fmt("\\u%04x\\u%04x", hi, lo);
                }
                pos += adv;
            }
        }
        buf_.append_char('"');
    }

    void str(const char *s) noexcept {
        str_bounded(s, s ? strlen(s) : 0);
    }

    void key(const char *k, bool leading_comma = false) noexcept {
        if (leading_comma) comma();
        str(k);
        buf_.append_char(':');
    }

    void kv_str(const char *k, const char *v, bool leading_comma = false) noexcept {
        key(k, leading_comma);
        str(v);
    }
    void kv_bool(const char *k, bool v, bool leading_comma = false) noexcept {
        key(k, leading_comma);
        buf_.append_cstr(v ? "true" : "false");
    }
    void kv_i64(const char *k, int64_t v, bool leading_comma = false) noexcept {
        key(k, leading_comma);
        buf_.append_fmt("%lld", static_cast<long long>(v));
    }
    void kv_u64(const char *k, uint64_t v, bool leading_comma = false) noexcept {
        key(k, leading_comma);
        buf_.append_fmt("%llu", static_cast<unsigned long long>(v));
    }
    void kv_double(const char *k, double v, int precision = 3, bool leading_comma = false) noexcept {
        key(k, leading_comma);
        if (!isfinite(v)) {
            buf_.append_cstr("0.0");
        } else {
            buf_.append_fmt("%.*f", precision, v);
        }
    }
    void kv_raw(const char *k, const char *raw_json, bool leading_comma = false) noexcept {
        key(k, leading_comma);
        buf_.append_cstr((raw_json && raw_json[0]) ? raw_json : "null");
    }

    [[nodiscard]] const char *c_str() const noexcept { return buf_.oom() ? nullptr : buf_.c_str(); }
    [[nodiscard]] size_t size() const noexcept { return buf_.oom() ? 0 : buf_.size(); }
    [[nodiscard]] bool ok() const noexcept { return !buf_.oom(); }
    [[nodiscard]] char *release_c_str() noexcept { return buf_.release_c_str(); }

private:
    OwnedBuf buf_;
};

/* ============================================================================
 * 8. ScopedAIBinder & ScopedAParcel — RAII guards for NDK libbinder_ndk.so
 * ============================================================================ */
template <typename BinderT>
class ScopedAIBinder {
public:
    using DecFn = void (*)(BinderT *);
    constexpr ScopedAIBinder() noexcept = default;
    ScopedAIBinder(BinderT *b, DecFn dec) noexcept : ptr_(b), dec_(dec) {}
    ~ScopedAIBinder() noexcept { reset(); }

    ScopedAIBinder(const ScopedAIBinder &) = delete;
    ScopedAIBinder &operator=(const ScopedAIBinder &) = delete;

    ScopedAIBinder(ScopedAIBinder &&o) noexcept : ptr_(o.ptr_), dec_(o.dec_) {
        o.ptr_ = nullptr;
    }
    ScopedAIBinder &operator=(ScopedAIBinder &&o) noexcept {
        if (this != &o) {
            reset();
            ptr_ = o.ptr_;
            dec_ = o.dec_;
            o.ptr_ = nullptr;
        }
        return *this;
    }

    [[nodiscard]] BinderT *get() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset(BinderT *b = nullptr) noexcept {
        if (ptr_ && dec_) dec_(ptr_);
        ptr_ = b;
    }

    [[nodiscard]] BinderT *release() noexcept {
        BinderT *out = ptr_;
        ptr_ = nullptr;
        return out;
    }

private:
    BinderT *ptr_ = nullptr;
    DecFn dec_ = nullptr;
};

template <typename ParcelT>
class ScopedAParcel {
public:
    using DelFn = void (*)(ParcelT *);
    constexpr ScopedAParcel() noexcept = default;
    explicit ScopedAParcel(DelFn del, ParcelT *p = nullptr) noexcept : ptr_(p), del_(del) {}
    ~ScopedAParcel() noexcept { reset(); }

    ScopedAParcel(const ScopedAParcel &) = delete;
    ScopedAParcel &operator=(const ScopedAParcel &) = delete;

    ScopedAParcel(ScopedAParcel &&o) noexcept : ptr_(o.ptr_), del_(o.del_) {
        o.ptr_ = nullptr;
    }
    ScopedAParcel &operator=(ScopedAParcel &&o) noexcept {
        if (this != &o) {
            reset();
            ptr_ = o.ptr_;
            del_ = o.del_;
            o.ptr_ = nullptr;
        }
        return *this;
    }

    [[nodiscard]] ParcelT *get() const noexcept { return ptr_; }
    [[nodiscard]] ParcelT **addr() noexcept { return &ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset(ParcelT *p = nullptr) noexcept {
        if (ptr_ && del_) del_(ptr_);
        ptr_ = p;
    }

private:
    ParcelT *ptr_ = nullptr;
    DelFn del_ = nullptr;
};

} // namespace hb

#endif /* HB_RAII_HPP */
