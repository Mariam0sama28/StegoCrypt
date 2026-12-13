# The math behind layer 1

## SHA-256
- 32-bit words, 64 rounds. Constants are *derived*, not copied:
  `K[i] = floor(frac(cbrt(p_i)) * 2^32)`, `H0[i] = floor(frac(sqrt(p_i)) * 2^32)`.
- Computed exactly with integers: `floor(cbrt(p) * 2^32) = icbrt(p * 2^96)`.
- Round functions: `Ch(e,f,g)`, `Maj(a,b,c)`, `Sigma0/1` (rotations), message schedule `sigma0/1`.

## HMAC and PBKDF2
- `HMAC(K, m) = H((K xor opad) || H((K xor ipad) || m))`.
- `PBKDF2(P, S, c) = U1 xor U2 xor ... xor Uc`, with `U1 = HMAC(P, S||i)`, `Uj = HMAC(P, U(j-1))`.
  The iteration count `c` makes each password guess expensive.

## AES over GF(2^8)
- Field: bytes as polynomials mod `m(x) = x^8 + x^4 + x^3 + x + 1`.
- S-box: `S(a) = affine(a^-1)`, where `a^-1 = a^254` (Fermat in GF(2^8)).
- ShiftRows rotates row r by r; MixColumns multiplies each column by `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]`.
- Key expansion uses round constants `rcon = x^(i-1)` in GF(2^8).
- AES-256 has 14 rounds.

## GCM over GF(2^128)
- CTR: `C_i = P_i xor AES_K(nonce || counter_i)`.
- `H = AES_K(0)`; `GHASH = ((A_1*H xor A_2)*H ... xor len) * H` in GF(2^128)
  with `x^128 + x^7 + x^2 + x + 1`.
- Tag `= GHASH xor AES_K(nonce || 1)`. Any change to ciphertext breaks the tag.
- Implementation detail: multiplication by the fixed `H` uses 16 byte-indexed lookup tables.

## Stego position generator
- Seed = PBKDF2(stego_key). Stream = `SHA256(seed || counter)` as 32-bit words.
- Rejection sampling gives unbiased integers; a partial Fisher-Yates shuffle gives a key-dependent permutation.
