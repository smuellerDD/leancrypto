# Security Issues

The following list tries to enumerate all security issues on a best-effort
basis.

# Reporting Of Issues

If you detect any new security issues, please file a bug report or send
a private email to <smueller@chronox.de>.

## 2026-12-28

Reinitialize hash context for every file
    
* The hasher apps (sha*sum applications) initialize the hash
context once per call instead of once per file. When sha256sum,
sha384sum or sha512sum writes a checksum list for many files in
one call, the later digests in the list are usually all zeros.
The -c check of the same tool computes the same zeros, so it
prints OK for a file on such a line even after that file has
been replaced.

* Affected version <= 1.9.1
    
* Credits: Found by Anthropic using Claude to study the security of
open-source software, validated by me from Ada Logics.
Credit goes to Claude and Ada Logics, and reference ANT-2026-WQ1RZS52.

* Fixed by git commit: 2ce2cb05c019f6c0f1432886d55fa0f007dfff61

## 2926-11-21

Linux kernel: Contract of src and dst SGLs not honored

* The leancrypto signature verification Linux kernel processing
required the message length to be provided as part of the
request's src length. According to the API, the message length
would need to be provided by the dst length. Therefore, the
sigver would (in proper usage) always returned a signature
verification error.
   
* Affected version <= 1.9.1
    
* Credits: Liheng Ji

* Fixed by git commit: f2170cf82560523f097ae5166680475504098e60

## 2026-11-21

AEAD: fix to return encryption errors
    
* In case of encryption errors (e.g. when caller provides non-multiples of
block size to the AEAD encryption function), the encryption error is not
bubbled up to the caller. In this case, the output buffer is not updated.
In case the data pointers for input/output are the same (in-place encryption)
the plaintext will leak as the caller does not see an error.   
Yet, it is already a misuse of the API to invoke any cipher algorithm
with input data that is not multiple of the block size of the cipher.
In any case, the library should catch it to ensure defense-in-depth.

* Affected version <= 1.9.1
    
* Credits: Liheng Ji

* Fixed by git commit: f6471023f760267f79bb18305032650de1bd7ddf

## 2026-08-12

X.509 pathlen enforcer: A pathlen of 0 was treated as no pathlen restriction at all

* With this, when a CA certificate contains a pathlen of 0, an attacker could
mount a certificate chain extension attack that would not be restricted by
the set pathlen. However, achieving a certificate chain extension attack in the
first place and finding a pathlen of 0 is already a feat in itself. Further, the
pathlen enforcer handled the pathlen > 0 too restrictive (counting the leaf and
CA certificate with it) - yet, that would only considered a regular "bug".

* Affected version <= 1.8.0

* Credits: Conner Webber

## 2026-03-29

X.509 Subject parser: Overflow in size parser of a subject name component

* With this, an attacker can craft a certificate where only a sub-part of a name
  component is matched instead of the full component string. Therefore an
  impersonation with a wrongly crafted certificate that has a valid signature is
  possible.

* Affected version <= 1.7.0

* Credits: Sunwoo Lee and Seunghyun Yoon (Korea Institute of Energy Technology, KENTECH).

## 2024-06-03

Integrate https://github.com/pq-crystals/kyber patch
0264efacf18dd665d2066f21df3a3290b52ba240

* Fixed secret-dependent branch in poly_frommsg introduced by recent
  versions of clang with some flags (Thanks to Antoon Purnal for pointing
  this out!)

## 2024-01-25

Integrate PQClean patch 3b43bc6fe46fe47be38f87af5019a7f1462ae6dd

* Kyber used division operations that might leak side-channel information.
[PR #534](https://github.com/PQClean/PQClean/pull/534) addressed this for the `clean` and `avx2` implementations.
