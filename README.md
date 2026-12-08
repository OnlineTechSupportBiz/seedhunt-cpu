# seedhunt-cpu — 12-word seed guesser

Random 12-word candidate generator + full Electrum seed check, in one C file with **no
dependencies** (no OpenSSL, no pthreads on Windows). Builds with plain `gcc` on Ubuntu and on
Windows 11.

It samples 12 random words, checks them the way Electrum would, and compares the resulting
Bitcoin address to the puzzle address. Everything happens on your own CPU; nothing is sent
anywhere.

Files needed next to the binary: `seedhunt-cpu.c`, `english.txt` (the 2048-word list).

---

## Build

### Ubuntu

```bash
gcc -O3 -march=native -o seedhunt-cpu seedhunt-cpu.c -lpthread
```

### Windows 11 (gcc via MinGW-w64)

Easiest: install **MSYS2** (https://www.msys2.org), open the "MSYS2 UCRT64" shell, then:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc
cd /c/Users/YOU/path/to/CProjects
gcc -O3 -o seedhunt-cpu.exe seedhunt-cpu.c
```

Alternative: **WinLibs** standalone GCC (https://winlibs.com) — unzip, add its `bin` folder to
PATH, then in `cmd` or PowerShell:

```powershell
cd C:\Users\YOU\path\to\CProjects
gcc -O3 -o seedhunt-cpu.exe seedhunt-cpu.c
```

No `-lpthread`, no `-lcrypto`, no other libraries. Windows threads are used automatically.

---

## Run

```bash
./seedhunt-cpu              # use all CPU cores
./seedhunt-cpu -t 4         # use 4 threads (Windows: seedhunt-cpu.exe -t 4)
```

Stop it any time with **Ctrl-C**. Start the same command again and it continues where it stopped
(progress lives in `hunt.state` in the current directory). Delete that file or pass `--reset` to
start over.

Useful extras:

| command | meaning |
|---|---|
| `--verify "twelve words here"` | check one phrase: prints its hash160 and whether it matches |
| `-t N` | thread count |
| `--reset` | ignore/erase previous progress |
| `--state FILE` | use a different progress file |
| `--wordlist FILE` | different path to `english.txt` |
| `--target HEX` | check a different wallet (40 hex chars of its hash160) |
| `--master N` | fixed sampling seed (reproducible runs, for testing) |
| `--repeat` | allow the same word twice in one phrase |
| `--distinct` | require 12 different words (the default) |
| `--type TYPE` | only derive one wallet type: `any`, `standard`, `segwit`, `2fa`, `2fa_segwit` |

Leave it running overnight: `Ctrl-C` in the morning prints the totals, restart to continue.

### Wallet type filter

Electrum stores no checksum in a seed. Instead it hashes the phrase with a fixed key and demands the
digest start with a tag that names the wallet type:

| digest starts with | wallet type | chance |
|---|---|---|
| `01` | standard | 1 in 256 |
| `100` | segwit | 1 in 4096 |
| `101` | 2FA (TrustedCoin) | 1 in 4096 |
| `102` | 2FA segwit | 1 in 4096 |

1/256 + 1/4096 = 17/4096, which is the 1-in-241 discussed below. Every other phrase is not a seed at
all, so a one-microsecond hash rules it out before the 0.4 ms derivation.

If you know which wallet the seed came from, say so and the screen stops deriving the other types:

```bash
./seedhunt-cpu --type segwit     # 1 phrase in 4096 survives, and every one is a segwit seed
./seedhunt-cpu --type any        # default: standard or segwit
```

`--type segwit` measured here at **1.45 M phrases/s against 0.50 M/s for `--type any`** — 2.9x more
segwit seeds tested per second, because the expensive derivation stops being the bottleneck. The
default `any` covers standard and segwit seeds; the two 2FA types need the TrustedCoin service, so
puzzle wallets rarely use them.

`--verify "twelve words"` now prints the type of any phrase, so you can check a suspected seed.

### Repeated words: on or off

By default the 12 words of a phrase are all different, so `abandon abandon …` never comes up. That
cuts the search space by 3.2 %, from 2048^12 = 5.44e39 phrases to 2048·2047·…·2037 = 5.27e39, at no
measurable cost (~550k phrases/s either way; a duplicate turns up in 3.2 % of draws and is redrawn).

It also makes a slice of real seeds unreachable: Electrum encodes entropy as base-2048 digits, so a
genuine seed can repeat a word —

```
pattern gallery tiger fragile joy despair poverty despair above giggle wait name
```

is a valid Electrum seed. A `--distinct` build can never find it; `--repeat` finds it. About 1 seed
in 31 contains a repeated word, so use `--repeat` unless you know the seed has 12 different words.

The stats updates every 5 seconds.

---

## What one guess costs

Each guess turns 12 words into the wallet's first address, then compares 20 bytes:

```
12 words -> valid Electrum seed? -> PBKDF2-HMAC-SHA512 (2048 rounds)
         -> BIP32 m/84'/0'/0'/0/0 -> secp256k1 -> SHA-256 -> RIPEMD-160 -> compare
```

Two stages, because most phrases are not even seeds:

1. **Cheap check first.** One hash tells you whether Electrum would accept the phrase as a seed;
   about 1 phrase in 241 passes. It costs about a microsecond, against about 0.4 ms for the full
   derivation. Electrum rejects the other 240 when you restore, so they can never be the answer
   and skipping them loses nothing.
2. **Full derivation** for the phrases that pass, which is the only real work per guess.

That gives about **520,000 phrases/s on 4 threads** (~620,000 on 8), which is about
**2,500 full seed tests per second**. Narrowing to one wallet type removes most of those derivations:
`--type segwit` runs at **1.45 M phrases/s** (8 threads, idle machine), about **354 segwit seeds/s**
against ~120/s in the mixed default. Deriving every phrase instead of screening first would only
manage ~2,450 phrases/s, and only ~10 of those per second would be valid seeds, so the cheap
check is worth roughly 200x.

## Honest odds

The search space is 2048^12 = 5.44e39 phrases sampled uniformly; with the default `--distinct` it is
2048·2047·…·2037 = 5.27e39, all of it reachable.

| run time | seeds checked | fraction of space |
|---|---|---|
| 1 hour | 2.2e9 | 4.1e-29 % |
| 1 day | 5.4e10 | 9.8e-28 % |
| 60 days | 3.2e12 | 5.9e-26 % |

So this will almost certainly run for 60 days and find nothing, unless the twelve words are not
truly random (clock-seeded RNG, human-chosen, a repeated word, a quote, or leaked as a hint).
The program is still the right tool: it finds the answer in seconds if any such hint appears.

## Correctness notes

- Scheme is **Electrum**, not BIP39: salt `"electrum"`, version-prefix hash rule, path
  `m/84'/0'/0'/0/0` (the first receive address of a Native SegWit wallet).
- Only that one address position is compared. If the wallet used a different account or index, a
  correct seed would not be detected.
- Verified against known vectors: SHA-512/SHA-256/RIPEMD-160 test strings, `pubkey(1) = G`,
  `pubkey(2) = 2G`, and an Electrum phrase whose hash160 is known from an independent Python
  implementation (`30328d69…`). The finder itself was end-to-end tested by predicting a phrase
  from the RNG stream and setting it as the target: found in under a second.
