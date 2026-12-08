/* seedhunt-cpu.c - random 12-word Electrum seed hunter for the Windscribe 0.1 BTC puzzle.
 *
 * No external libraries: SHA-256, SHA-512, RIPEMD-160, HMAC, PBKDF2 and secp256k1 are
 * all implemented here. Builds with plain gcc on Ubuntu and Windows 11 (MinGW-w64).
 *
 *   gcc -O3 -march=native -o seedhunt-cpu seedhunt-cpu.c -lpthread
 *   gcc -O3 -o seedhunt-cpu.exe seedhunt-cpu.c      (Windows: no extra libraries)
 *
 * Usage:  ./seedhunt-cpu [-t threads] [--reset] [--state FILE] [--verify "12 words"]
 * Stop with Ctrl-C; restart with the same command to resume where it stopped.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <signal.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#include <sys/ioctl.h>
#endif

/* ============================== hashes ============================== */

typedef struct { uint64_t h[8]; uint64_t len; uint8_t buf[128]; size_t n; } sha512_ctx;
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64];  size_t n; } sha256_ctx;

static const uint64_t K512[80] = {
 0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
 0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
 0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
 0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
 0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
 0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
 0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
 0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
 0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
 0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
 0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
 0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
 0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
 0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
 0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
 0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
 0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
 0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
 0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
 0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL};

static const uint32_t K256[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROTR64(x,n) (((x)>>(n))|((x)<<(64-(n))))
#define ROTR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define ROTL32(x,n) (((x)<<(n))|((x)>>(32-(n))))

static void sha512_block(sha512_ctx *c, const uint8_t *p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = 0; for (int j = 0; j < 8; j++) w[i] = (w[i] << 8) | p[i*8+j];
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ROTR64(w[i-15],1) ^ ROTR64(w[i-15],8) ^ (w[i-15] >> 7);
        uint64_t s1 = ROTR64(w[i-2],19) ^ ROTR64(w[i-2],61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint64_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ROTR64(e,14) ^ ROTR64(e,18) ^ ROTR64(e,41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = h + S1 + ch + K512[i] + w[i];
        uint64_t S0 = ROTR64(a,28) ^ ROTR64(a,34) ^ ROTR64(a,39);
        uint64_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint64_t t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha512_init(sha512_ctx *c) {
    static const uint64_t iv[8] = {0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,
        0x5be0cd19137e2179ULL};
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
static void sha512_update(sha512_ctx *c, const void *data, size_t len) {
    const uint8_t *p = data; c->len += (uint64_t)len * 8;
    if (c->n) {
        size_t need = 128 - c->n; size_t take = len < need ? len : need;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
        if (c->n == 128) { sha512_block(c, c->buf); c->n = 0; }
    }
    while (len >= 128) { sha512_block(c, p); p += 128; len -= 128; }
    if (len) { memcpy(c->buf, p, len); c->n = len; }
}
static void sha512_final(sha512_ctx *c, uint8_t out[64]) {
    uint64_t bits = c->len;
    size_t rem = c->n;                       /* bytes in buffer */
    size_t total = (rem < 112) ? 128 : 256;
    uint8_t pad[256]; memset(pad, 0, sizeof pad);
    pad[0] = 0x80;
    for (int i = 0; i < 8; i++) pad[(total - rem) - 1 - i] = (uint8_t)(bits >> (8*i)); /* length ends the block */
    sha512_update(c, pad, total - rem);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) out[i*8+j] = (uint8_t)(c->h[i] >> (56 - 8*j));
    c->n = 0;
}
static void sha512(const void *d, size_t n, uint8_t out[64]) {
    sha512_ctx c; sha512_init(&c); sha512_update(&c, d, n); sha512_final(&c, out);
}

static void sha256_block(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROTR32(w[i-15],7) ^ ROTR32(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROTR32(w[i-2],17) ^ ROTR32(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->h[0],b=c->h[1],cc=c->h[2],d=c->h[3],e=c->h[4],f=c->h[5],g=c->h[6],h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROTR32(e,6) ^ ROTR32(e,11) ^ ROTR32(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROTR32(a,2) ^ ROTR32(a,13) ^ ROTR32(a,22);
        uint32_t mj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + mj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha256_init(sha256_ctx *c) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                                   0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv); c->len = 0; c->n = 0;
}
static void sha256_update(sha256_ctx *c, const void *data, size_t len) {
    const uint8_t *p = data; c->len += (uint64_t)len * 8;
    if (c->n) {
        size_t need = 64 - c->n; size_t take = len < need ? len : need;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
    while (len >= 64) { sha256_block(c, p); p += 64; len -= 64; }
    if (len) { memcpy(c->buf, p, len); c->n = len; }
}
static void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len; size_t rem = c->n;
    size_t total = (rem < 56) ? 64 : 128;
    uint8_t pad[128]; memset(pad, 0, sizeof pad); pad[0] = 0x80;
    for (int i = 0; i < 8; i++) pad[(total - rem) - 1 - i] = (uint8_t)(bits >> (8*i));
    sha256_update(c, pad, total - rem);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i] >> 24); out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);  out[i*4+3] = (uint8_t)c->h[i];
    }
    c->n = 0;
}
static void sha256(const void *d, size_t n, uint8_t out[32]) {
    sha256_ctx c; sha256_init(&c); sha256_update(&c, d, n); sha256_final(&c, out);
}

/* RIPEMD-160 */
static const uint8_t RL[80] = {
 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
 3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
 4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
static const uint8_t RR[80] = {
 5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
 15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
 12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
static const uint8_t SL[80] = {
 11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
 11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
 9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
static const uint8_t SR[80] = {
 8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
 9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
 8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};

static uint32_t rmd_f(int j, uint32_t x, uint32_t y, uint32_t z) {
    switch (j / 16) {
        case 0: return x ^ y ^ z;
        case 1: return (x & y) | (~x & z);
        case 2: return (x | ~y) ^ z;
        case 3: return (x & z) | (y & ~z);
        default: return x ^ (y | ~z);
    }
}
static void ripemd160(const uint8_t *msg, size_t len, uint8_t out[20]) {
    uint32_t h0=0x67452301,h1=0xefcdab89,h2=0x98badcfe,h3=0x10325476,h4=0xc3d2e1f0;
    size_t total = ((len + 8) / 64 + 1) * 64;
    uint8_t *buf = calloc(1, total);
    memcpy(buf, msg, len); buf[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) buf[total - 8 + i] = (uint8_t)(bits >> (8*i));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t X[16];
        for (int i = 0; i < 16; i++)
            X[i] = (uint32_t)buf[off+i*4] | ((uint32_t)buf[off+i*4+1] << 8)
                 | ((uint32_t)buf[off+i*4+2] << 16) | ((uint32_t)buf[off+i*4+3] << 24);
        uint32_t al=h0,bl=h1,cl=h2,dl=h3,el=h4, ar=h0,br=h1,cr=h2,dr=h3,er=h4;
        for (int j = 0; j < 80; j++) {
            uint32_t t = al + rmd_f(j,bl,cl,dl) + X[RL[j]] + (uint32_t)((j<16)?0x00000000:
                        (j<32)?0x5a827999:(j<48)?0x6ed9eba1:(j<64)?0x8f1bbcdc:0xa953fd4e);
            t = ROTR32(t, 32 - SL[j]) + el;
            al=el; el=dl; dl=ROTL32(cl,10); cl=bl; bl=t;
            uint32_t t2 = ar + rmd_f(79-j,br,cr,dr) + X[RR[j]] + (uint32_t)((j<16)?0x50a28be6:
                         (j<32)?0x5c4dd124:(j<48)?0x6d703ef3:(j<64)?0x7a6d76e9:0x00000000);
            t2 = ROTR32(t2, 32 - SR[j]) + er;
            ar=er; er=dr; dr=ROTL32(cr,10); cr=br; br=t2;
        }
        uint32_t t = h1 + cl + dr;
        h1 = h2 + dl + er; h2 = h3 + el + ar; h3 = h4 + al + br; h4 = h0 + bl + cr; h0 = t;
    }
    free(buf);
    uint32_t hh[5] = {h0,h1,h2,h3,h4};
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++) out[i*4+j] = (uint8_t)(hh[i] >> (8*j));
}

static void hash160(const uint8_t *pub, size_t len, uint8_t out[20]) {
    uint8_t s[32]; sha256(pub, len, s); ripemd160(s, 32, out);
}

/* HMAC-SHA512 / PBKDF2 */
typedef struct { sha512_ctx i, o; } hmac512_ctx;
static void hmac512_init(hmac512_ctx *h, const uint8_t *key, size_t klen) {
    uint8_t k[128]; memset(k, 0, 128);
    if (klen > 128) { sha512(key, klen, k); } else memcpy(k, key, klen);
    uint8_t ip[128], op[128];
    for (int i = 0; i < 128; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    sha512_init(&h->i); sha512_update(&h->i, ip, 128);
    sha512_init(&h->o); sha512_update(&h->o, op, 128);
}
static void hmac512_do(const hmac512_ctx *h, const uint8_t *m, size_t len, uint8_t out[64]) {
    sha512_ctx i = h->i, o = h->o; uint8_t d[64];
    sha512_update(&i, m, len); sha512_final(&i, d);
    sha512_update(&o, d, 64);  sha512_final(&o, out);
}
static void pbkdf2_sha512(const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen,
                          uint8_t out[64]) {
    hmac512_ctx h; hmac512_init(&h, pw, pwlen);
    uint8_t blk[256]; memcpy(blk, salt, slen);
    blk[slen] = 0; blk[slen+1] = 0; blk[slen+2] = 0; blk[slen+3] = 1;
    uint8_t u[64], acc[64];
    hmac512_do(&h, blk, slen + 4, u);
    memcpy(acc, u, 64);
    for (int i = 1; i < 2048; i++) {
        hmac512_do(&h, u, 64, u);
        for (int j = 0; j < 64; j++) acc[j] ^= u[j];
    }
    memcpy(out, acc, 64);
}

/* ============================== secp256k1 ============================== */
/* field elements: 4 x 64-bit limbs, little endian */
typedef struct { uint64_t v[4]; } fe;
typedef struct { fe x, y, z; } pt;          /* Jacobian; z == 0 means infinity */

static const uint64_t PMOD[4] = {0xFFFFFFFEFFFFFC2FULL,0xFFFFFFFFFFFFFFFFULL,
                                 0xFFFFFFFFFFFFFFFFULL,0xFFFFFFFFFFFFFFFFULL};
static const uint64_t NORDER[4] = {0xBFD25E8CD0364141ULL,0xBAAEDCE6AF48A03BULL,
                                   0xFFFFFFFFFFFFFFFEULL,0xFFFFFFFFFFFFFFFFULL};
#define PMUL_C 0x1000003D1ULL               /* 2^256 mod p */

static int fe_cmp(const uint64_t a[4], const uint64_t b[4]) {
    for (int i = 3; i >= 0; i--) { if (a[i] > b[i]) return 1; if (a[i] < b[i]) return -1; }
    return 0;
}
static void fe_sub_raw(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]) {
    unsigned __int128 borrow = 0;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 cur = (unsigned __int128)a[i] - b[i] - borrow;
        r[i] = (uint64_t)cur; borrow = (cur >> 64) ? 1 : 0;
        if (cur >> 64) borrow = 1; else borrow = 0;
    }
}
static void fe_add(fe *r, const fe *a, const fe *b) {
    uint64_t t[4]; unsigned __int128 carry = 0;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 cur = (unsigned __int128)a->v[i] + b->v[i] + carry;
        t[i] = (uint64_t)cur; carry = cur >> 64;
    }
    if (carry) {                              /* p = 2^256 - c, so fold the carry back in as +c */
        unsigned __int128 c2 = (unsigned __int128)t[0] + PMUL_C;
        t[0] = (uint64_t)c2; c2 >>= 64;
        for (int i = 1; i < 4 && c2; i++) {
            unsigned __int128 v = (unsigned __int128)t[i] + c2;
            t[i] = (uint64_t)v; c2 = v >> 64;
        }
    }
    while (fe_cmp(t, PMOD) >= 0) fe_sub_raw(t, t, PMOD);
    memcpy(r->v, t, sizeof t);
}
static void fe_sub(fe *r, const fe *a, const fe *b) {
    uint64_t t[4];
    if (fe_cmp(a->v, b->v) >= 0) fe_sub_raw(t, a->v, b->v);
    else { uint64_t tmp[4]; fe_sub_raw(tmp, b->v, a->v); fe_sub_raw(t, PMOD, tmp); }
    memcpy(r->v, t, sizeof t);
}
static void fe_mul(fe *r, const fe *a, const fe *b) {
    uint64_t t[8] = {0,0,0,0,0,0,0,0};
    for (int i = 0; i < 4; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4; j++) {
            unsigned __int128 cur = (unsigned __int128)a->v[i] * b->v[j] + t[i+j] + carry;
            t[i+j] = (uint64_t)cur; carry = cur >> 64;
        }
        t[i+4] = (uint64_t)carry;
    }
    uint64_t x[5] = {t[0],t[1],t[2],t[3],0};
    uint64_t h[4] = {t[4],t[5],t[6],t[7]};
    for (int iter = 0; iter < 4; iter++) {
        uint64_t a5[5] = {0,0,0,0,0};
        unsigned __int128 carry = 0;
        for (int i = 0; i < 4; i++) {
            unsigned __int128 cur = (unsigned __int128)h[i] * PMUL_C + carry;
            a5[i] = (uint64_t)cur; carry = cur >> 64;
        }
        a5[4] = (uint64_t)carry;
        unsigned __int128 c2 = 0;
        for (int i = 0; i < 5; i++) {
            unsigned __int128 cur = (unsigned __int128)x[i] + a5[i] + c2;
            x[i] = (uint64_t)cur; c2 = cur >> 64;
        }
        h[0] = x[4]; h[1] = h[2] = h[3] = 0; x[4] = 0;
        if ((uint64_t)c2) { h[1] = (uint64_t)c2; }
    }
    uint64_t out[4] = {x[0],x[1],x[2],x[3]};
    while (fe_cmp(out, PMOD) >= 0) fe_sub_raw(out, out, PMOD);
    memcpy(r->v, out, sizeof out);
}
static void fe_sqr(fe *r, const fe *a) { fe_mul(r, a, a); }
static void fe_from_u64(fe *r, uint64_t x) {
    r->v[0] = x; r->v[1] = r->v[2] = r->v[3] = 0;
    while (fe_cmp(r->v, PMOD) >= 0) fe_sub_raw(r->v, r->v, PMOD);
}
static void fe_inv(fe *r, const fe *a) {          /* a^(p-2) */
    uint64_t e[4]; fe_sub_raw(e, PMOD, (const uint64_t[4]){2ULL,0,0,0});
    fe base = *a, acc; fe_from_u64(&acc, 1);
    for (int i = 0; i < 256; i++) {
        uint64_t bit = (e[i/64] >> (i%64)) & 1ULL;
        if (bit) fe_mul(&acc, &acc, &base);
        fe_sqr(&base, &base);
    }
    *r = acc;
}

static void pt_from_affine(pt *p, const fe *x, const fe *y) { p->x = *x; p->y = *y; fe_from_u64(&p->z, 1); }
static int pt_is_inf(const pt *p) { return p->z.v[0] == 0 && p->z.v[1] == 0 && p->z.v[2] == 0 && p->z.v[3] == 0; }

static void pt_double(pt *r, const pt *p) {
    if (pt_is_inf(p)) { *r = *p; return; }
    fe A, B, C, D, E, F, t, x3, y3, z3;
    fe_sqr(&A, &p->x);                     /* A = X^2 */
    fe_sqr(&B, &p->y);                     /* B = Y^2 */
    fe_sqr(&C, &B);                        /* C = B^2 */
    fe_add(&t, &p->x, &B); fe_sqr(&D, &t); /* D = (X+B)^2 */
    fe_sub(&D, &D, &A); fe_sub(&D, &D, &C); fe_add(&D, &D, &D);   /* D = 2((X+B)^2-A-C) */
    fe_add(&E, &A, &A); fe_add(&E, &E, &A); /* E = 3A (a=0) */
    fe_sqr(&F, &E);
    fe_add(&t, &D, &D);
    fe_sub(&x3, &F, &t);
    fe_sub(&t, &D, &x3);
    fe_mul(&y3, &E, &t);
    fe_add(&t, &C, &C); fe_add(&t, &t, &t); fe_add(&t, &t, &t);  /* 8C */
    fe_sub(&y3, &y3, &t);
    fe_mul(&t, &p->y, &p->z); fe_add(&z3, &t, &t);
    r->x = x3; r->y = y3; r->z = z3;
}
/* Jacobian + affine */
static void pt_add_affine(pt *r, const pt *p, const fe *qx, const fe *qy) {
    if (pt_is_inf(p)) { fe_from_u64(&r->z, 1); r->x = *qx; r->y = *qy; return; }
    fe Z1Z1, U2, S2, H, HH, HHH, Rr, V, t, x3, y3, z3;
    fe_sqr(&Z1Z1, &p->z);
    fe_mul(&U2, qx, &Z1Z1);
    fe_mul(&t, &p->z, &Z1Z1); fe_mul(&S2, qy, &t);
    fe_sub(&H, &U2, &p->x);
    fe_sub(&Rr, &S2, &p->y);
    if (H.v[0]==0 && H.v[1]==0 && H.v[2]==0 && H.v[3]==0) {
        if (Rr.v[0]==0 && Rr.v[1]==0 && Rr.v[2]==0 && Rr.v[3]==0) { pt_double(r, p); return; }
        fe_from_u64(&r->z, 0); r->x = r->y = r->z; return;   /* infinity */
    }
    fe_sqr(&HH, &H); fe_mul(&HHH, &HH, &H);
    fe_mul(&V, &p->x, &HH);
    fe_sqr(&x3, &Rr); fe_sub(&x3, &x3, &HHH); fe_sub(&x3, &x3, &V); fe_sub(&x3, &x3, &V);
    fe_sub(&t, &V, &x3); fe_mul(&y3, &Rr, &t);
    fe_mul(&t, &p->y, &HHH); fe_sub(&y3, &y3, &t);
    fe_mul(&z3, &p->z, &H);
    r->x = x3; r->y = y3; r->z = z3;
}
static void pt_to_affine(const pt *p, fe *x, fe *y) {
    fe zi, zi2, zi3;
    fe_inv(&zi, &p->z); fe_sqr(&zi2, &zi); fe_mul(&zi3, &zi2, &zi);
    fe_mul(x, &p->x, &zi2); fe_mul(y, &p->y, &zi3);
}

/* fixed-base table: TAB[i] = 2^i * G (affine) */
static fe GX, GY;
static fe *TABX, *TABY;

static void secp_init(void) {
    static const uint64_t gx[4] = {0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,
                                   0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
    static const uint64_t gy[4] = {0x9C47D08FFB10D4B8ULL,0xFD17B448A6855419ULL,
                                   0x5DA4FBFC0E1108A8ULL,0x483ADA7726A3C465ULL};
    memcpy(GX.v, gx, sizeof gx); memcpy(GY.v, gy, sizeof gy);
    TABX = malloc(sizeof(fe) * 256); TABY = malloc(sizeof(fe) * 256);
    pt p; pt_from_affine(&p, &GX, &GY);
    for (int i = 0; i < 256; i++) {
        pt_to_affine(&p, &TABX[i], &TABY[i]);
        pt d; pt_double(&d, &p); p = d;
    }
}
/* r = k*G, k is 32 big-endian bytes; output compressed 33 bytes */
static void pubkey(const uint8_t k[32], uint8_t out33[33]) {
    pt acc; fe_from_u64(&acc.z, 0); fe_from_u64(&acc.x, 0); fe_from_u64(&acc.y, 0);
    for (int i = 0; i < 256; i++) {          /* TAB[i] = 2^i * G, so walk k from the LSB */
        int byte = 31 - i / 8, bit = i % 8;
        if ((k[byte] >> bit) & 1) pt_add_affine(&acc, &acc, &TABX[i], &TABY[i]);
    }
    fe x, y; pt_to_affine(&acc, &x, &y);
    out33[0] = (y.v[0] & 1) ? 0x03 : 0x02;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) out33[1 + i*8 + j] = (uint8_t)(x.v[3-i] >> (56 - 8*j));
}

/* ============================== Electrum / BIP32 ============================== */

static char *WORDS[2048];

/* normalize: lowercase, NFKD-ish (ASCII only), collapse spaces */
static void normalize(const char *in, char *out, size_t outsz) {
    size_t o = 0; int last_space = 1;
    for (const char *p = in; *p && o + 1 < outsz; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            if (!last_space) { out[o++] = ' '; last_space = 1; }
            continue;
        }
        out[o++] = c; last_space = 0;
    }
    while (o && out[o-1] == ' ') o--;
    out[o] = 0;
}

static int SEEDTYPE = 0;       /* 0 any(standard+segwit) 1 standard 2 segwit 3 2fa 4 2fa_segwit */

static const char *TYPE_NAMES[] = { "standard+segwit", "standard", "segwit", "2fa", "2fa_segwit" };

/* fraction of random phrases whose version tag matches the requested wallet type */
static double accept_frac(int t) {
    return t == 0 ? 17.0 / 4096.0 : (t == 1 ? 1.0 / 256.0 : 1.0 / 4096.0);
}

/* which wallet type the phrase's version tag says it came from:
 *   0 = not an Electrum seed, 1 = standard "01", 2 = segwit "100", 3 = 2fa "101", 4 = 2fa_segwit "102" */
static int seed_type_of_digest(const uint8_t d[64]) {
    if (d[0] == 0x01) return 1;
    if (d[0] == 0x10) return 2 + ((d[1] >> 4) & 3);
    return 0;
}

static int phrase_seed_type(const char *phrase) {
    char norm[512]; normalize(phrase, norm, sizeof norm);
    hmac512_ctx h; hmac512_init(&h, (const uint8_t *)"Seed version", 12);
    uint8_t d[64]; hmac512_do(&h, (const uint8_t *)norm, strlen(norm), d);
    return seed_type_of_digest(d);
}

static int electrum_version_ok(const char *phrase) {
    int t = phrase_seed_type(phrase);
    if (SEEDTYPE == 0) return (t == 1) || (t == 2);   /* any standard or segwit seed */
    return t == SEEDTYPE;
}

/* 32 big-endian bytes <-> 4 little-endian limbs */
static void be_to_limbs(const uint8_t b[32], uint64_t out[4]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | b[i*8 + j];
        out[3 - i] = v;
    }
}
static void limbs_to_be(const uint64_t in[4], uint8_t out[32]) {
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++) out[i*8 + j] = (uint8_t)(in[3-i] >> (8 * (7 - j)));
}

/* Electrum seed -> BIP84 m/84'/0'/0'/0/0 -> hash160 */
static void phrase_hash160(const char *phrase, uint8_t out20[20]) {
    char norm[512]; normalize(phrase, norm, sizeof norm);
    uint8_t seed[64];
    pbkdf2_sha512((const uint8_t *)norm, strlen(norm), (const uint8_t *)"electrum", 8, seed);
    /* master */
    uint8_t I[64];
    hmac512_ctx h; hmac512_init(&h, (const uint8_t *)"Bitcoin seed", 12);
    hmac512_do(&h, seed, 64, I);
    uint8_t k[32], c[32];
    memcpy(k, I, 32); memcpy(c, I + 32, 32);
    static const uint32_t path[5] = {0x80000000u + 84u, 0x80000000u, 0x80000000u, 0u, 0u};
    for (int idx = 0; idx < 5; idx++) {
        uint8_t data[37]; size_t dl;
        if (path[idx] & 0x80000000u) { data[0] = 0; memcpy(data + 1, k, 32); dl = 33; }
        else { pubkey(k, data); dl = 33; }
        uint32_t pi = path[idx];
        data[dl] = (uint8_t)(pi >> 24); data[dl+1] = (uint8_t)(pi >> 16);
        data[dl+2] = (uint8_t)(pi >> 8); data[dl+3] = (uint8_t)pi;
        hmac512_init(&h, c, 32);
        hmac512_do(&h, data, dl + 4, I);
        /* k = (IL + kpar) mod n : 256-bit add with carry, then subtract n */
        uint64_t a[4], b2[4], t2[4];
        be_to_limbs(I, a); be_to_limbs(k, b2);
        unsigned __int128 carry = 0;
        for (int i = 0; i < 4; i++) {
            unsigned __int128 cur = (unsigned __int128)a[i] + b2[i] + carry;
            t2[i] = (uint64_t)cur; carry = cur >> 64;
        }
        if (carry || fe_cmp(t2, NORDER) >= 0) fe_sub_raw(t2, t2, NORDER);
        limbs_to_be(t2, k);
        memcpy(c, I + 32, 32);
    }
    uint8_t pub[33]; pubkey(k, pub);
    hash160(pub, 33, out20);
}

/* ============================== hunting ============================== */
static uint8_t TARGET[20] = {0x2e,0x1d,0xa5,0x45,0x28,0x61,0x8d,0x64,
                                   0x12,0x75,0xc1,0x14,0x80,0x72,0x4b,0xc3,
                                   0xc5,0xe6,0xb1,0x4e};

/* xoshiro256** */
typedef struct { uint64_t s[4]; } rng_t;
static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
static void rng_seed(rng_t *r, uint64_t a, uint64_t b) {
    uint64_t x = a ^ (b * 0xD1B54A32D192ED03ULL);
    for (int i = 0; i < 4; i++) r->s[i] = splitmix64(&x);
}
static uint64_t rng_next(rng_t *r) {
    uint64_t result = r->s[1] * 5;
    result = ((result << 7) | (result >> 57)) * 9;
    uint64_t t = r->s[1] << 17;
    r->s[2] ^= r->s[0]; r->s[3] ^= r->s[1]; r->s[1] ^= r->s[2]; r->s[0] ^= r->s[3];
    r->s[2] ^= t; r->s[3] = ((r->s[3] << 45) | (r->s[3] >> 19));
    return result;
}

/* ============================== state ============================== */
#define STATE_MAGIC 0x53484431ULL   /* "SHD1" */
typedef struct { uint64_t magic, master, next_block, attempts, found; } state_t;
static state_t ST;
static const char *STATE_PATH = "hunt.state";
static int DISTINCT = 1;       /* 1 = the 12 words of a phrase all differ */

/* phrases this build can produce: 2048^12, or 2048*2047*...*2037 when words must differ */
static double SPACE;

static double space_phrases(int distinct) {
    double n = 1.0;
    for (int i = 0; i < 12; i++) n *= distinct ? (2048.0 - i) : 2048.0;
    return n;
}

static volatile int STOP = 0;
static volatile int FOUND = 0;
static volatile uint64_t ATTEMPTS = 0;
static char FOUND_PHRASE[512];
static volatile int HAVE_RESULT = 0;
static uint64_t BLOCK_NEXT = 0;
static uint64_t MASTER = 0;

static void state_save(void) {
    state_t s = ST;
    s.magic = STATE_MAGIC; s.master = MASTER; s.next_block = BLOCK_NEXT;
    s.attempts = ATTEMPTS; s.found = FOUND ? 1 : 0;
    FILE *f = fopen(STATE_PATH, "wb");
    if (!f) return;
    fwrite(&s, sizeof s, 1, f); fclose(f);
}
static int state_load(void) {
    FILE *f = fopen(STATE_PATH, "rb");
    if (!f) return 0;
    state_t s; size_t got = fread(&s, sizeof s, 1, f); fclose(f);
    if (got != 1 || s.magic != STATE_MAGIC) return 0;
    MASTER = s.master; BLOCK_NEXT = s.next_block; ATTEMPTS = s.attempts;
    return 1;
}
static void on_signal(int sig) { (void)sig; STOP = 1; }

#ifdef _WIN32
static HANDLE *THREADS; static DWORD WINAPI worker(LPVOID);
static void thread_start(int i) { THREADS[i] = CreateThread(NULL, 0, worker, (LPVOID)(intptr_t)i, 0, NULL); }
static void thread_join(int i) { WaitForSingleObject(THREADS[i], INFINITE); CloseHandle(THREADS[i]); }
static int cpu_count(void) { SYSTEM_INFO si; GetSystemInfo(&si); return (int)si.dwNumberOfProcessors; }
#else
static pthread_t *THREADS;
static void *worker(void *arg);
static void thread_start(int i) { pthread_create(&THREADS[i], NULL, worker, (void *)(intptr_t)i); }
static void thread_join(int i) { pthread_join(THREADS[i], NULL); }
static int cpu_count(void) { long n = sysconf(_SC_NPROCESSORS_ONLN); return n > 0 ? (int)n : 1; }
#endif

#define BLOCK_SIZE 512

static uint64_t next_block(void) {
#ifdef _WIN32
    return (uint64_t)InterlockedIncrement64((volatile LONG64 *)&BLOCK_NEXT) - 1;
#else
    return __sync_fetch_and_add(&BLOCK_NEXT, 1);
#endif
}
static void add_attempts(uint64_t n) {
#ifdef _WIN32
    InterlockedExchangeAdd64((volatile LONG64 *)&ATTEMPTS, (LONG64)n);
#else
    __sync_fetch_and_add(&ATTEMPTS, n);
#endif
}

static void worker_loop(void) {
    rng_t rng;
    char *phrase = malloc(512);
    uint8_t h[20];
    for (;;) {
        if (STOP || FOUND) break;
        uint64_t b = next_block();
        rng_seed(&rng, MASTER, b);
        uint64_t done = 0;
        for (int i = 0; i < BLOCK_SIZE; i++) {
            if (STOP || FOUND) break;
            /* 12 words, 11 bits each (2048 = 2^11, uniform) */
            char *p = phrase;
            uint32_t used[12];
            for (int w = 0; w < 12; w++) {
                uint32_t idx = (uint32_t)(rng_next(&rng) & 0x7FF);
                if (DISTINCT) {
                    /* keep drawing until this word is not already in the phrase */
                    int dup;
                    do {
                        dup = 0;
                        for (int j = 0; j < w; j++) if (used[j] == idx) { dup = 1; break; }
                        if (dup) idx = (uint32_t)(rng_next(&rng) & 0x7FF);
                    } while (dup);
                }
                used[w] = idx;
                size_t L = strlen(WORDS[idx]);
                if (w) *p++ = ' ';
                memcpy(p, WORDS[idx], L); p += L;
            }
            *p = 0;
            done++;
            /* Only a valid Electrum seed can be the answer (Electrum rejects any other
             * phrase when you restore), so screen first: 4 hash compressions instead of a
             * full 4096-compression PBKDF2 derivation. That is ~240x cheaper per rejected
             * phrase and gives ~200x the sampling rate of deriving every phrase. */
            if (!electrum_version_ok(phrase)) continue;
            phrase_hash160(phrase, h);
            if (memcmp(h, TARGET, 20) == 0) {
                FOUND = 1;
                if (!HAVE_RESULT) {
                    HAVE_RESULT = 1;
                    strncpy(FOUND_PHRASE, phrase, sizeof FOUND_PHRASE - 1);
                }
                break;
            }
        }
        add_attempts(done);
    }
    free(phrase);
}

#ifdef _WIN32
static DWORD WINAPI worker(LPVOID arg) { (void)arg; worker_loop(); return 0; }
#else
static void *worker(void *arg) { (void)arg; worker_loop(); return NULL; }
#endif

static double now_sec(void) {
#ifdef _WIN32
    LARGE_INTEGER f, t; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t);
    return (double)t.QuadPart / (double)f.QuadPart;
#else
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
#endif
}

static int load_wordlist(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int n = 0; char line[128];
    while (n < 2048 && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!line[0]) continue;
        WORDS[n] = malloc(strlen(line) + 1);
        strcpy(WORDS[n], line); n++;
    }
    fclose(f);
    return n == 2048;
}

static void hex(const uint8_t *b, int n) { for (int i = 0; i < n; i++) printf("%02x", b[i]); }

/* plain-decimal percentage for very small values (e.g. 0.0000000000000000000000000356) */
static void fmt_pct(double pct, char *out, size_t n) {
    if (!(pct > 0)) { snprintf(out, n, "0"); return; }
    int decimals = 0; double v = pct;
    while (v < 1.0 && decimals < 40) { v *= 10.0; decimals++; }
    snprintf(out, n, "%.*f", decimals + 1, pct);
}

/* elapsed time as H:MM:SS */
static void fmt_elapsed(double secs, char *out, size_t n) {
    unsigned long t = (unsigned long)(secs < 0 ? 0 : secs);
    snprintf(out, n, "%lu:%02lu:%02lu", t / 3600, (t / 60) % 60, t % 60);
}

/* terminal width, so the live line never wraps (a wrapped line can't be overwritten with \r) */
static int term_width(void) {
#ifdef _WIN32
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi))
        return csbi.srWindow.Right - csbi.srWindow.Left + 1;
#else
    struct winsize ws;
    if (ioctl(1, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) return ws.ws_col;
#endif
    return 80;
}

/* rewrite one status line in place: \r, then pad with spaces to erase the previous text */
static void status_line(const char *text) {
    static size_t prev;
    size_t len = strlen(text);
    printf("\r%s", text);
    for (size_t i = len; i < prev; i++) putchar(' ');
    fflush(stdout);
    prev = len;
}

int main(int argc, char **argv) {
    int threads = 0, reset = 0;
    const char *wl = "english.txt";
    const char *verify = NULL;
    unsigned long long fixed_master = 0;
    const char *target_hex = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-t") && i + 1 < argc) threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--reset")) reset = 1;
        else if (!strcmp(argv[i], "--state") && i + 1 < argc) STATE_PATH = argv[++i];
        else if (!strcmp(argv[i], "--wordlist") && i + 1 < argc) wl = argv[++i];
        else if (!strcmp(argv[i], "--verify") && i + 1 < argc) verify = argv[++i];
        else if (!strcmp(argv[i], "--master") && i + 1 < argc) fixed_master = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--target") && i + 1 < argc) target_hex = argv[++i];
        else if (!strcmp(argv[i], "--repeat")) DISTINCT = 0;
        else if (!strcmp(argv[i], "--distinct")) DISTINCT = 1;
        else if (!strcmp(argv[i], "--type") && i + 1 < argc) {
            const char *t = argv[++i];
            if (!strcmp(t, "any")) SEEDTYPE = 0;
            else if (!strcmp(t, "standard")) SEEDTYPE = 1;
            else if (!strcmp(t, "segwit")) SEEDTYPE = 2;
            else if (!strcmp(t, "2fa")) SEEDTYPE = 3;
            else if (!strcmp(t, "2fa_segwit")) SEEDTYPE = 4;
            else { printf("--type takes any|standard|segwit|2fa|2fa_segwit\n"); return 1; }
        }
        else { printf("usage: %s [-t threads] [--reset] [--state FILE] [--wordlist FILE] [--repeat|--distinct] [--type any|standard|segwit|2fa|2fa_segwit]\n", argv[0]);
               printf("       %s --verify \"twelve words here\"\n", argv[0]); return 1; }
    }
    if (!load_wordlist(wl)) {
        printf("could not read 2048 words from %s (use --wordlist PATH)\n", wl);
        return 1;
    }
    secp_init();
    if (target_hex) {
        if (strlen(target_hex) != 40) { printf("--target needs 40 hex chars\n"); return 1; }
        for (int i = 0; i < 20; i++) { unsigned v; sscanf(target_hex + 2*i, "%2x", &v); TARGET[i] = (uint8_t)v; }
    }

    if (verify) {
        uint8_t h[20];
        phrase_hash160(verify, h);
        printf("phrase : %s\n", verify);
        { int t = phrase_seed_type(verify);
          printf("type   : %s\n", t ? TYPE_NAMES[t] : "not an Electrum seed"); }
        printf("hash160: "); hex(h, 20); printf("\n");
        printf("match  : %s\n", memcmp(h, TARGET, 20) == 0 ? "YES - this is the wallet" : "no");
        return 0;
    }
    if (threads <= 0) threads = cpu_count();
    if (threads > 64) threads = 64;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (reset) remove(STATE_PATH);
    if (!state_load()) { MASTER = 0; BLOCK_NEXT = 0; ATTEMPTS = 0; }
    if (fixed_master) { MASTER = fixed_master; if (reset) { BLOCK_NEXT = 0; ATTEMPTS = 0; } }
    if (!MASTER) {
        /* fresh random master from clock + address entropy */
        uint64_t t = (uint64_t)(now_sec() * 1e9);
        MASTER = t ^ ((uint64_t)(uintptr_t)&threads << 17) ^ (uint64_t)time(NULL);
#ifdef _WIN32
        MASTER ^= (uint64_t)GetTickCount64() << 7;
#else
        FILE *u = fopen("/dev/urandom", "rb");
        if (u) { uint64_t r; if (fread(&r, sizeof r, 1, u) == 1) MASTER ^= r; fclose(u); }
#endif
        if (!MASTER) MASTER = 0x9E3779B97F4A7C15ULL;
        BLOCK_NEXT = 0; ATTEMPTS = 0;
    }

    SPACE = space_phrases(DISTINCT);
    printf("seedhunt-cpu - random Electrum 12-word search\n");
    printf("target   : ");
    hex(TARGET, 20);
    printf("%s\n", target_hex ? "" : "  (bc1q9cw623fgvxxkgyn4cy2gqujtc0z7dv2w2v8qq3)");
    printf("threads  : %d\n", threads);
    printf("state    : %s (resuming, %llu guesses so far)\n", STATE_PATH, (unsigned long long)ATTEMPTS);
    printf("space    : %.4g phrases (%s), %.2g reachable seeds after the %s check (1 phrase in %.0f)\n",
           SPACE, DISTINCT ? "no repeated words" : "words may repeat",
           SPACE * accept_frac(SEEDTYPE), TYPE_NAMES[SEEDTYPE], 1.0 / accept_frac(SEEDTYPE));
    printf("Ctrl-C to stop; run the same command to resume.\n\n");

    THREADS = calloc((size_t)threads, sizeof(*THREADS));
    for (int i = 0; i < threads; i++) thread_start(i);

    double t0 = now_sec(), tlast = t0; uint64_t plast = ATTEMPTS, a_start = ATTEMPTS;
    while (!STOP && !FOUND) {
#ifdef _WIN32
        Sleep(1000);
#else
        struct timespec ts = {1, 0}; nanosleep(&ts, NULL);
#endif
        double t = now_sec();
        uint64_t a = ATTEMPTS;
        if (t - tlast >= 5.0) {
            double rate = (double)(a - plast) / (t - tlast);
            double pct = (double)a / (SPACE / 100.0);     /* true percent of the reachable space */
            char ps[64], es[32];
            fmt_pct(pct, ps, sizeof ps);
            fmt_elapsed(t - t0, es, sizeof es);
            double inv = pct > 0 ? 100.0 / pct : 0.0;
            char full[256], mid[256], small[256], tiny[256];
            snprintf(full,  sizeof full,  "%llu guesses | %.0f phrases/s | %s%% checked | 1 in %.1e | run %s",
                     (unsigned long long)a, rate, ps, inv, es);
            snprintf(mid,   sizeof mid,   "%.0f/s | %s%% checked | 1 in %.1e | %s", rate, ps, inv, es);
            snprintf(small, sizeof small, "%s%% checked | 1 in %.1e | %s", ps, inv, es);
            snprintf(tiny,  sizeof tiny,  "%s%%", ps);
            size_t w = (size_t)term_width() - 1;
            const char *line = strlen(full) <= w ? full : strlen(mid) <= w ? mid
                             : strlen(small) <= w ? small : tiny;
            status_line(line);
            tlast = t; plast = a;
            state_save();
        }
    }
    STOP = 1;
    for (int i = 0; i < threads; i++) thread_join(i);
    state_save();
    double el = now_sec() - t0;
    {
        double pct = (double)ATTEMPTS / (SPACE / 100.0);
        char ps[64];
        fmt_pct(pct, ps, sizeof ps);
        printf("\n\nstopped after %.0f s, %llu guesses this run (%.0f/s), %llu total\n",
               el, (unsigned long long)(ATTEMPTS - a_start),
               (double)(ATTEMPTS - a_start) / (el > 0 ? el : 1), (unsigned long long)ATTEMPTS);
        printf("space checked: %s%%  (1 in %.1e)  |  %llu of %.3g phrases\n",
               ps, pct > 0 ? 100.0 / pct : 0.0, (unsigned long long)ATTEMPTS, SPACE);
    }
    if (FOUND) {
        printf("\n*** FOUND ***\n%s\n", FOUND_PHRASE);
        uint8_t h[20]; phrase_hash160(FOUND_PHRASE, h);
        printf("hash160: "); hex(h, 20); printf("\n");
        printf("Restore those 12 words in Electrum and send the bitcoin out.\n");
    } else {
        printf("no match yet; state saved, restart the same command to continue.\n");
    }
    return 0;
}
