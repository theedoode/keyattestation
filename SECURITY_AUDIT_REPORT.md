# Security Audit Report: Android Key Attestation Verifier

**Date:** 2025-10-28
**Auditor:** Claude (Security Review)
**Project:** Android Key Attestation Verifier Library
**Version:** Commit 3705522

---

## Executive Summary

This security audit evaluated the Android Key Attestation Verifier library, a Kotlin-based library for verifying Android key attestation certificate chains. The audit identified **1 CRITICAL**, **1 HIGH**, and **3 MEDIUM** severity security issues, along with several low-severity concerns and informational findings.

**Key Findings:**
- Critical vulnerability in BouncyCastle dependency (CVE-2025-8916)
- Timing attack vulnerability in challenge comparison
- Lack of explicit resource limits for certificate processing
- Generally secure cryptographic practices otherwise implemented

---

## Critical Findings

### 1. Vulnerable Dependency: BouncyCastle CVE-2025-8916

**Severity:** CRITICAL
**Component:** `org.bouncycastle:bcpkix-jdk18on:1.78.1`
**Location:** `build.gradle.kts:30`

**Description:**
The project uses BouncyCastle version 1.78.1, which is vulnerable to CVE-2025-8916. This vulnerability allows excessive resource allocation, potentially leading to denial of service attacks.

**Impact:**
- Attackers can cause excessive memory allocation
- Potential denial of service
- Resource exhaustion on the server/application

**Evidence:**
```kotlin
// build.gradle.kts:30
implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
```

**Recommendation:**
Upgrade BouncyCastle to version 1.82 or later:
```kotlin
implementation("org.bouncycastle:bcpkix-jdk18on:1.82")
```

**References:**
- CVE-2025-8916
- Apache Hadoop security advisory HADOOP-19730

---

## High Severity Findings

### 2. Timing Attack in Challenge Comparison

**Severity:** HIGH
**Component:** `ChallengeMatcher`
**Location:** `src/main/kotlin/challengecheckers/ChallengeMatcher.kt:35`

**Description:**
The challenge validation uses a non-constant-time comparison method. The code uses `ByteString.equals()` which performs byte-by-byte comparison and returns early on mismatch, allowing timing attacks to determine valid challenge values.

**Impact:**
- Attackers can use timing analysis to guess valid challenge values
- Undermines the security of the attestation process
- Particularly concerning for network-based attestation where timing can be measured

**Evidence:**
```kotlin
// ChallengeMatcher.kt:35
override fun checkChallenge(challenge: ByteString): ListenableFuture<Boolean> =
  Futures.immediateFuture(challenge.equals(expectedChallenge))
```

**Recommendation:**
Implement constant-time comparison using `MessageDigest.isEqual()`:

```kotlin
import java.security.MessageDigest

override fun checkChallenge(challenge: ByteString): ListenableFuture<Boolean> {
  return Futures.immediateFuture(
    MessageDigest.isEqual(
      challenge.toByteArray(),
      expectedChallenge.toByteArray()
    )
  )
}
```

**References:**
- CWE-208: Observable Timing Discrepancy
- OWASP: Timing Attack

---

## Medium Severity Findings

### 3. Missing Resource Limits for Certificate Chain Processing

**Severity:** MEDIUM
**Components:** `KeyAttestationCertPath`, `Extension.kt`
**Locations:** Multiple files

**Description:**
The library does not enforce explicit limits on:
- Certificate chain depth (only checks minimum of 3)
- ASN.1 parsing depth
- CBOR parsing depth
- Size of individual certificates
- Size of extension data

**Impact:**
- Potential denial of service through deeply nested structures
- Memory exhaustion through large certificate chains
- CPU exhaustion through complex ASN.1/CBOR structures

**Evidence:**
```kotlin
// KeyAttestationCertPath.kt:51
if (certs.size < 3) throw CertificateException("At least 3 certificates are required")
// No upper bound check
```

**Recommendation:**
1. Add maximum certificate chain length check (e.g., 10 certificates)
2. Implement parsing depth limits for ASN.1 and CBOR
3. Add size limits for individual certificates (e.g., 10KB max)
4. Consider implementing timeout mechanisms for parsing operations

```kotlin
const val MAX_CERT_CHAIN_LENGTH = 10
const val MAX_CERT_SIZE_BYTES = 10 * 1024

init {
  if (certs.size < 3) throw CertificateException("At least 3 certificates are required")
  if (certs.size > MAX_CERT_CHAIN_LENGTH) {
    throw CertificateException("Certificate chain too long: ${certs.size}")
  }
  certs.forEach { cert ->
    if (cert.encoded.size > MAX_CERT_SIZE_BYTES) {
      throw CertificateException("Certificate too large: ${cert.encoded.size} bytes")
    }
  }
  // ... rest of validation
}
```

### 4. Revocation Check Uses Simple String Comparison

**Severity:** MEDIUM
**Component:** `RevocationChecker`
**Location:** `src/main/kotlin/provider/RevocationChecker.kt:45`

**Description:**
The revocation checker converts serial numbers to hexadecimal strings for comparison, which could be vulnerable to case sensitivity issues or leading zero inconsistencies.

**Impact:**
- Potential bypass of revocation checks due to string format mismatches
- Revoked certificates might not be properly detected

**Evidence:**
```kotlin
// RevocationChecker.kt:45
if (revokedSerials.contains(cert.serialNumber.toString(16))) {
```

**Recommendation:**
Use normalized comparison or compare `BigInteger` objects directly:

```kotlin
// Option 1: Normalize to lowercase
if (revokedSerials.contains(cert.serialNumber.toString(16).lowercase())) {

// Option 2: Use BigInteger directly (preferred)
private val revokedSerials: Set<BigInteger>  // Change type
if (revokedSerials.contains(cert.serialNumber)) {
```

Also document the expected format in `revokedSerialsSource()` contract.

### 5. Distinguished Name Parsing Is Simplistic

**Severity:** MEDIUM
**Component:** `KeyAttestationCertPath`
**Location:** `src/main/kotlin/provider/KeyAttestationCertPath.kt:143-154`

**Description:**
The DN parsing implementation splits on commas without considering escaped commas or quoted values, which could lead to incorrect parsing of certificate subject/issuer fields.

**Impact:**
- Incorrect provisioning method detection
- Incorrect security level determination
- Potential bypass of security checks with crafted certificate DNs

**Evidence:**
```kotlin
// KeyAttestationCertPath.kt:143-154
private fun parseDN(dn: String): Map<String, String> {
  val attributes = mutableMapOf<String, String>()
  val parts = dn.split(",")  // Does not handle escaped commas
  for (part in parts) {
    val keyValue = part.trim().split("=", limit = 2)
    if (keyValue.size == 2) {
      attributes[keyValue[0].trim()] = keyValue[1].trim()
    }
  }
  return attributes
}
```

**Recommendation:**
1. Use the existing `X500Principal` API for reliable DN parsing
2. Remove custom parsing logic

```kotlin
private fun parseDN(principal: X500Principal): Map<String, String> {
  val attributes = mutableMapOf<String, String>()
  val rdns = LdapName(principal.getName(X500Principal.RFC2253)).rdns
  for (rdn in rdns) {
    attributes[rdn.type] = rdn.value.toString()
  }
  return attributes
}
```

---

## Low Severity Findings

### 6. Exception Handling May Leak Implementation Details

**Severity:** LOW
**Locations:** Multiple files

**Description:**
Exception messages and stack traces may reveal internal implementation details about the verification process, though this is mitigated by proper error type categorization in `VerificationResult`.

**Recommendation:**
- Review exception messages to ensure no sensitive information is leaked
- Consider adding a sanitization layer for exception messages in production

### 7. Test Data Contains Hardcoded Certificates

**Severity:** LOW (Informational)
**Location:** `testdata/**/*.pem`

**Description:**
Test data includes certificate files. These appear to be for testing purposes only and do not contain private keys.

**Status:** Acceptable for test data, ensure these are never used in production.

### 8. No Rate Limiting in InMemoryLruCache

**Severity:** LOW
**Component:** `InMemoryLruCache`
**Location:** `src/main/kotlin/challengecheckers/InMemoryLruCache.kt`

**Description:**
The cache implementation does not have built-in rate limiting, relying on the application layer to implement this.

**Recommendation:**
Document that applications should implement rate limiting at a higher level to prevent cache pollution attacks.

---

## Positive Security Findings

The audit identified several security best practices correctly implemented:

1. **Proper Certificate Chain Validation**
   - Validates signature chains correctly
   - Checks certificate validity periods (except leaf cert by design)
   - Verifies name chaining

2. **Security Level Enforcement**
   - Verifies attestation and KeyMint security levels match
   - Checks key origin is GENERATED, not IMPORTED

3. **Root of Trust Validation**
   - Requires hardware-enforced root of trust
   - Validates verified boot state

4. **Thread Safety**
   - Classes properly annotated with `@ThreadSafe`
   - Immutable data structures used where appropriate

5. **No Hardcoded Secrets**
   - No hardcoded credentials, API keys, or secrets found (only test data)

6. **Proper Use of Security Provider**
   - Custom security provider properly registered
   - Uses standard Java PKI APIs

---

## Additional Recommendations

### Documentation

1. **Security Guidelines**
   - Document threat model and security boundaries
   - Provide guidance on challenge generation best practices
   - Document expected revocation serial format

2. **API Usage**
   - Document that applications must implement rate limiting
   - Clarify thread-safety guarantees
   - Document timeout expectations for ChallengeChecker implementations

### Code Quality

1. **Input Validation**
   - Add comprehensive input validation with clear size limits
   - Document maximum sizes and lengths

2. **Error Handling**
   - Consider adding structured logging for security events
   - Ensure error messages don't leak sensitive information

3. **Testing**
   - Add security-focused test cases for:
     - Maximum chain length handling
     - Malformed certificate handling
     - Timing attack resistance
     - Resource exhaustion scenarios

### Dependency Management

1. **Regular Updates**
   - Implement automated dependency scanning
   - Establish process for reviewing and applying security updates
   - Subscribe to security advisories for all dependencies

2. **Minimal Dependencies**
   - Current dependency footprint is reasonable
   - Consider auditing transitive dependencies

---

## CBOR Library Analysis

**Library:** `co.nstant.in:cbor:0.9`
**Status:** No known CVEs found for this specific library version

**Observations:**
- This library has limited public security scrutiny
- Last update appears to be several years old
- No active security advisories found

**Recommendation:**
- Monitor the library's GitHub repository for security issues
- Consider migrating to a more actively maintained CBOR library if concerns arise
- Implement additional input validation around CBOR parsing

---

## Priority Action Items

### Immediate (Within 1 week)
1. **CRITICAL:** Upgrade BouncyCastle to version 1.82 or later
2. **HIGH:** Implement constant-time comparison in ChallengeMatcher

### Short-term (Within 1 month)
3. **MEDIUM:** Add certificate chain length and size limits
4. **MEDIUM:** Fix revocation serial number comparison
5. **MEDIUM:** Fix DN parsing or use standard APIs

### Medium-term (Within 3 months)
6. Add comprehensive security testing
7. Implement automated dependency vulnerability scanning
8. Document security best practices for library users

---

## Testing Performed

This security audit included:
- Static code analysis of all Kotlin source files
- Dependency vulnerability scanning
- Review of cryptographic operations
- Analysis of input validation and error handling
- Review of test coverage and test data

**Tools Used:**
- Manual code review
- Grep/pattern matching for security-sensitive code
- Public CVE databases and security advisories

---

## Conclusion

The Android Key Attestation Verifier library demonstrates generally sound security practices with proper certificate validation and security level enforcement. However, the critical dependency vulnerability and timing attack issue require immediate attention. The library would benefit from additional resource limits and more robust parsing implementations.

**Overall Risk Rating:** MEDIUM-HIGH (due to critical dependency issue)
**Recommendation:** Address critical and high severity findings before production deployment.

---

## Appendix: Dependency Versions

```kotlin
// Current dependencies from build.gradle.kts
co.nstant.in:cbor:0.9
com.google.code.gson:gson:2.11.0
com.google.errorprone:error_prone_annotations:2.41.0
com.google.protobuf:protobuf-javalite:4.28.3
com.google.protobuf:protobuf-kotlin-lite:4.28.3
org.bouncycastle:bcpkix-jdk18on:1.78.1 // VULNERABLE - CVE-2025-8916
org.jetbrains.kotlin:kotlin-stdlib:2.2.0
org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2
org.jetbrains.kotlinx:kotlinx-coroutines-guava:1.10.2
com.google.guava:guava:33.5.0-jre
```

---

**Report End**
