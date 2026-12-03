// Package pqchpke provides hybrid post-quantum HPKE key encryption
// for the jwx library, implementing a subset of
// draft-reddy-cose-jose-pqc-hybrid-hpke.
//
// Specifically, it implements the X25519+ML-KEM-768 HPKE key-encryption
// (-KE) ciphersuites:
//
//   - HPKE-10-KE: X25519+ML-KEM-768, SHAKE256, AES-256-GCM
//   - HPKE-11-KE: X25519+ML-KEM-768, SHAKE256, ChaCha20Poly1305
//
// The draft is an individual IETF submission that has expired.
// draft-ietf-jose-hpke-pq-pqt replaced it and numbers the algorithms
// differently: it calls the X25519+ML-KEM-768, AES-256-GCM suite HPKE-9-KE,
// uses HPKE-10-KE for ML-KEM-1024+P-384, and defines no HPKE-11-KE. This
// package implements the old numbering only.
//
// To enable support, import the package for its side effects:
//
//	import _ "github.com/jwx-go/reddy-pqchpke/v4"
//
// This registers the hybrid AKP key types, the HPKE-10-KE / HPKE-11-KE
// key encryption algorithms, and the JWK importers/exporters needed to
// round-trip hybrid keys through jwx's JWK and JWE machinery.
//
// Registration runs from init() and will panic if any of the jwa, jwk, or
// jwebb registrations fail — for example, if another module has already
// claimed HPKE-10-KE or HPKE-11-KE. This is intentional: a partially
// registered extension would otherwise produce opaque "algorithm not found"
// errors deep inside jwe.Encrypt / jwe.Decrypt, so the failure is surfaced
// at program startup instead.
//
// # Why a separate module
//
// This module implements the one-stage SHAKE256 HPKE key schedule from
// draft-ietf-hpke-hpke and draft-ietf-hpke-pq on top of
// golang.org/x/crypto/sha3. Go's crypto/hpke provides SHAKE256 and this KEM
// since Go 1.26, but this module has not moved to it. The hybrid KEM itself is
// X-Wing (MLKEM768+X25519), imported from
// github.com/cloudflare/circl/kem/xwing:
// draft-irtf-cfrg-concrete-hybrid-kems §4.2 declares MLKEM768-X25519
// identical to X-Wing.
//
// A separate module keeps the draft's algorithm names out of jwx's main public
// API.
package pqchpke
