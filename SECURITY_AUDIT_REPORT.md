# Security Audit Report: h2 (HTTP/2 Protocol Stack)

**Audit Date:** 2025-12-05
**Auditor:** Claude Code (Security Researcher)
**Repository:** python-hyper/h2
**Version Audited:** 4.4.0+dev

## Executive Summary

A comprehensive security audit was conducted on the h2 library, a pure-Python HTTP/2 protocol implementation. All Python source files were reviewed for CVE-worthy vulnerabilities (Medium, High, or Critical severity).

**Result: No CVE-worthy vulnerabilities were identified.**

## Scope

The following files were reviewed:

### Core Library (`src/h2/`)
- `__init__.py` - Package initialization
- `config.py` - Configuration management
- `connection.py` - HTTP/2 connection state machine
- `errors.py` - Error code definitions
- `events.py` - Event type definitions
- `exceptions.py` - Exception definitions
- `frame_buffer.py` - Frame parsing buffer
- `settings.py` - Settings management
- `stream.py` - Stream state machine
- `utilities.py` - Utility functions and header validation
- `windows.py` - Flow control window management

### Supporting Files
- `visualizer/visualize.py` - Development tool (not shipped)
- `examples/**/*.py` - Example implementations

## Pre-Screening Assessment

| Criterion | Assessment |
|-----------|------------|
| **Trust Boundary** | Library receives untrusted HTTP/2 frames from network peers |
| **Attacker Model** | Remote HTTP/2 peer (client or server) |
| **Security Externalized** | No - protocol-level security is handled internally |
| **Designed Features** | Library is designed to safely parse HTTP/2 protocol data |

## Security Controls Identified

### 1. HPACK Bomb Protection
**Location:** `connection.py:2103-2108`

The library explicitly protects against CVE-2016-6581 (HPACK decompression bomb):

```python
except OversizedHeaderListError as e:
    msg = f"Oversized header block: {e}"
    raise DenialOfServiceError(msg) from e
```

### 2. Continuation Frame Limits
**Location:** `frame_buffer.py:16-23`

```python
CONTINUATION_BACKLOG = 64
```

Limits the number of CONTINUATION frames to prevent unbounded memory allocation.

### 3. Flow Control Window Validation
**Location:** `utilities.py:131-150`, `windows.py:67-71`

Proper bounds checking prevents integer overflow attacks:

```python
LARGEST_FLOW_CONTROL_WINDOW = 2**31 - 1
if new_size > LARGEST_FLOW_CONTROL_WINDOW:
    raise FlowControlError(msg)
```

### 4. Header Validation
**Location:** `utilities.py:219-265`

Comprehensive validation per RFC 9113:
- Rejects illegal characters in header names/values
- Prevents header injection attacks
- Validates pseudo-header fields
- Enforces header ordering rules

### 5. Resource Limits
**Location:** `connection.py:318-321`

```python
MAX_CLOSED_STREAMS = 2**16  # Prevents unbounded memory growth
# MAX_CONCURRENT_STREAMS default: 100
```

### 6. Settings Validation
**Location:** `settings.py:314-334`

All HTTP/2 settings values are validated before acceptance, preventing protocol confusion attacks.

## Potential Concerns (Not CVE-Worthy)

### 1. Application-Layer Timeout Responsibility

**Description:** The library does not enforce timeouts for incomplete header blocks (HEADERS + CONTINUATION sequence). Per RFC 7540, during this sequence, no other frames can be processed.

**Assessment:** This is RFC-compliant behavior. Timeout implementation is explicitly the application's responsibility, as demonstrated in the provided examples.

### 2. Configurable Validation Bypass

**Description:** Header validation can be disabled via `validate_inbound_headers=False`.

**Assessment:** This is documented, opt-in behavior requiring deliberate configuration. Default is secure (`True`).

## Methodology

1. **Static Code Analysis:** Manual review of all Python source files
2. **Trust Boundary Analysis:** Identified where untrusted data enters the system
3. **Input Validation Review:** Examined all input validation logic
4. **Resource Exhaustion Analysis:** Checked for DoS vectors
5. **Known Vulnerability Check:** Verified existing CVE protections
6. **Dangerous Function Search:** No usage of eval(), exec(), pickle, or similar

## Conclusion

The h2 library demonstrates strong security practices:

1. Existing protections against known HTTP/2 attacks
2. Proper bounds checking on all resources
3. Comprehensive input validation
4. Explicit error handling (no reliance on assertions for security)
5. No dangerous function usage
6. No ReDoS vulnerabilities

**No CVE-worthy vulnerabilities were identified in this audit.**

## Recommendations

While no vulnerabilities were found, the following best practices are recommended for users of this library:

1. Always implement connection-level timeouts in your application
2. Keep header validation enabled (default) unless there's a specific requirement
3. Monitor memory usage when processing untrusted HTTP/2 traffic
4. Keep the library updated for any future security patches
