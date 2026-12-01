# KeyMint Crypto provider

The provider `org.sailfishos.crypto.plugin.crypto.keymint` implements the native
Sailfish Crypto API using Android KeyMint or HIDL Keymaster 4. Private and secret
key components contain opaque backend blobs, not PEM private keys or raw AES
material. Public key components use PEM SubjectPublicKeyInfo. Opaque keys must
be used with this provider and remain tied to their originating backend.

Supported native operations are listed below. Algorithms and key sizes are
subject to backend support; HIDL devices need not support 192-bit AES.

- AES key generation (128, 192 or 256 bits), ECB/CBC/CTR/GCM encryption and
  decryption, no padding or PKCS#7 where applicable. GCM uses a 12-byte IV and
  a 128-bit authentication tag. Callers must never reuse a GCM or CTR IV with
  the same key.
- RSA and NIST P-224/P-256/P-384/P-521 EC key generation, subject to backend
  support. PEM private-key import converts to PKCS#8 before backend import;
  PEM public-key import does not require the backend.
- RSA PKCS#1 v1.5 or PSS signatures and ECDSA signatures with SHA-1 or SHA-2
  (224, 256, 384 or 512). PSS salt length matches the digest length.
- One-shot RSA encryption and RSA decryption with no padding, PKCS#1 v1.5, or OAEP using SHA-1
  for both the digest and MGF1.
- System random data, additional RNG entropy, IV generation and SHA digests.
  HIDL entropy submissions are limited to 2 KiB.
  Public-key operations and standalone random/digest operations use OpenSSL;
  generated private and symmetric keys are never exported from the backend.

The provider does not implement a key database (`canStoreKeys()` is false).
Use a Secrets storage plugin to retain native keys. Key derivation and other
algorithms return an explicit unsupported-operation error.

Native keys use `NO_AUTH_REQUIRED`: access control is supplied by the owning
Secrets storage/authentication layer. The native API does not carry hardware
authentication tokens and does not promise per-operation hardware authentication.
The separate KeyMint operation extension used by AppSupport retains its own
key policies and token validation. The generic provider does not advertise
hardware security: the actual backend may be software.

Cipher sessions belong to their caller ID, allow four sessions per caller and
32 in total, and expire after one minute without activity. Decryption withholds
plaintext until finalisation succeeds; signature verification also buffers its
message. Buffered updates are limited to 16 MiB per session. A GCM decryption
session supplies its detached tag at finalisation. An encryption session returns
the tag at the end of its final output. Verification sessions supply the
signature at finalisation. Invalid tags and signatures yield failed verification
without unauthenticated plaintext. A GCM tag of the wrong length returns an
invalid-tag API error.
