# Candidate Vulnerabilities for the Irssi C Demo

This document identifies deliberately vulnerable variants for scanner demonstrations. The review started from fork commit `43f1727e`; the `vulnerable` branch now contains the mutations listed below.

The marked mutations are intentional demo defects, not upstream Irssi vulnerability claims. A few unmodified baseline code shapes also deserve hardening review; those remain explicitly labeled as candidates rather than confirmed security defects.

## Implemented vulnerable-branch mutations

Every planted source defect is marked at the mutation site using this form:

```c
/* <-- DEMO-VULN-CATEGORY-N: vulnerability description --> */
```

The stable ID connects the source marker to the table and detailed discussion below. Scanner rules must continue to rely on program facts, not these comments.

| Marker | Implemented change | Expected current coverage |
| --- | --- | --- |
| `DEMO-VULN-TLS-1` | Remove hostname verification after `SSL_get_verify_result()` | `crypto-semantics` bug risk |
| `DEMO-VULN-TLS-2` | Compare only a configured certificate-pin prefix | `crypto-semantics` bug risk |
| `DEMO-VULN-TLS-3` | Continue plaintext after STARTTLS setup failure | `crypto-semantics` bug risk |
| `DEMO-VULN-TLS-4` | Configure `SSL_VERIFY_NONE` | `crypto-semantics` bug risk |
| `DEMO-VULN-TLS-5` | Set OpenSSL security level zero | `crypto-semantics` bug risk |
| `DEMO-VULN-MEM-2` | Copy password plus NUL without a destination bound check | `crypto-semantics` bug risk, contract-backed by OpenSSL callback registration |
| `DEMO-VULN-MEM-3` | Copy a hostname with `strcpy()` into 32 stack bytes | `string-semantics`; direct memory analysis should cross-check |
| `DEMO-VULN-LIFE-1` | Free a send-buffer context without cancelling its GLib callback | `callback-lifecycle` bug risk |
| `DEMO-VULN-LIFE-2` | Store `set_pubkey_info()`'s stack buffer in `TLS_REC` | Direct dangling-pointer analysis candidate |
| `DEMO-VULN-CRYPTO-1` | Accept any non-empty SCRAM server verifier | `crypto-semantics` bug risk |
| `DEMO-VULN-CRYPTO-2` | Generate SCRAM nonces with `rand()` | `crypto-semantics` bug risk |
| `DEMO-VULN-INT-1` | Truncate OTR allocation size before the full-length copy | `c-allocation-arithmetic` bug risk |
| `DEMO-VULN-TAINT-1` | Pass server-controlled STARTTLS event text to `system()` | `linux-userspace` callback-parameter taint bug risk |

The unchanged baseline is commit `43f1727e`. Use its diff against the vulnerable branch as the fixed counterpart until dedicated fixed fixtures are extracted.

## Demo rules

- Keep the cloned baseline unchanged on its default branch.
- Put each deliberate vulnerability on its own `demo/vuln-*` branch or commit.
- Add a matching `demo/fixed-*` commit or fixture for every vulnerable form.
- Prefer source-only tests or local harnesses. Do not connect a deliberately vulnerable build to an IRC network.
- Require both sides of the assertion: a bug-risk finding for the vulnerable form and a positive design-strength finding for the fixed form.
- Do not make findings depend on filenames, branch names, `_vuln` suffixes, or comments.

## Recommended sequence

| Priority | Candidate | Area | Primary file/function | Why it is useful |
| --- | --- | --- | --- | --- |
| P0 | TLS-1 | TLS authentication | `src/core/network-openssl.c:irssi_ssl_verify` | Realistic chain-validation versus hostname-binding distinction |
| P0 | MEM-1 | Stack bounds | `src/core/network-openssl.c:set_pubkey_info` | OpenSSL return length used as a stack-array index |
| P0 | LIFE-1 | Callback lifetime | `src/core/net-sendbuffer.c:net_sendbuffer_destroy` | Concrete GLib callback-after-free pair |
| P0 | CRYPTO-1 | Authentication | `src/irc/core/scram.c:process_server_final` | Clear cryptographic verification bypass |
| P1 | TLS-2 | Certificate pinning | `src/core/network-openssl.c:irssi_ssl_handshake` | Exact comparison versus attacker-chosen prefix comparison |
| P1 | TLS-3 | STARTTLS downgrade | `src/irc/core/irc-servers.c:event_starttls` | Security-state transition and fail-open/fail-closed reasoning |
| P1 | MEM-2 | Copy bounds | `src/core/network-openssl.c:get_pem_password_callback` | Small off-by-one boundary rule around `memcpy` |
| P1 | LIFE-2 | Stack lifetime | `src/core/tls.c:tls_rec_set_not_before` | Simple escaping stack-pointer demonstration |
| P2 | INT-1 | Integer/heap bounds | `src/otr/otr.c:enqueue_otr_fragment` | Allocation arithmetic followed by attacker-sized copies |
| P2 | CRYPTO-2 | Randomness | `src/irc/core/scram.c:create_nonce` | Cryptographic RNG versus predictable nonce generation |
| P2 | NULL-1 | Defensive API use | `src/core/network-openssl.c:set_pubkey_info` | OpenSSL nullable-result handling |
| P2 | TAINT-1 | Command injection | `src/irc/core/irc-servers.c:event_starttls` | Network callback parameter reaching a shell sink |

## P0 candidates

### TLS-1: validate the certificate chain but omit hostname verification

Location: `src/core/network-openssl.c`, `irssi_ssl_verify()`.

The baseline performs two distinct checks:

```c
result = SSL_get_verify_result(ssl);
if (result != X509_V_OK)
    return FALSE;
else if (!irssi_ssl_verify_hostname(cert, hostname))
    return FALSE;
```

Deliberate vulnerable change: remove the `irssi_ssl_verify_hostname()` branch while retaining `SSL_get_verify_result()`. A certificate issued by a trusted CA for the wrong host would then be accepted.

Fixed/design-strength form: retain both checks, or migrate to an OpenSSL hostname-binding API such as `SSL_set1_host()` before the handshake.

Scanner objective:

- prove that chain validation occurs;
- prove that hostname binding is absent or present on the accepted path;
- explain both facts in Prolog provenance.

Current limitation: scanning the unchanged baseline currently reports `tls_chain_validation_without_hostname_binding(irssi_ssl_verify)` because hostname verification is implemented in the project-local helper `irssi_ssl_verify_hostname()`. Before using this as a vulnerable/fixed demo, the analysis must learn an interprocedural summary for that helper. The baseline should become a negative test first; otherwise the mutation would not produce a meaningful differential.

### MEM-1: write a terminator past an OpenSSL BIO destination buffer

Location: `src/core/network-openssl.c`, `set_pubkey_info()`.

The function has two instances of this shape:

```c
char buffer[128];
length = BIO_read(bio, buffer, sizeof(buffer));
if (length < 0)
    goto done;
buffer[length] = '\0';
```

If `BIO_read()` returns exactly `sizeof(buffer)`, `buffer[length]` addresses one byte past the array. ASN.1 time strings are normally much shorter, so the current call context may make that state unreachable. The useful demo mutation is to feed the same helper a BIO containing 128 or more bytes, or extract this shape into a harness whose BIO content is input-controlled.

Fixed form:

```c
length = BIO_read(bio, buffer, sizeof(buffer) - 1);
if (length < 0 || (size_t)length >= sizeof(buffer))
    goto done;
buffer[length] = '\0';
```

Scanner objective: connect the return value of a bounded read to a subsequent array index and distinguish a strict `< sizeof(buffer)` guard from a check that only rejects negative values.

Baseline status: hardening candidate, not a confirmed exploitable Irssi vulnerability in the existing ASN.1-time call path.

### LIFE-1: leave a GLib I/O callback registered after freeing its context

Location: `src/core/net-sendbuffer.c`, `net_sendbuffer_destroy()` and `net_sendbuffer_send()`.

The safe ownership relationship is:

```c
rec->send_tag = i_input_add(..., sig_sendbuffer, rec);
...
if (rec->send_tag != -1)
    g_source_remove(rec->send_tag);
g_free(rec);
```

Deliberate vulnerable change: remove `g_source_remove(rec->send_tag)` from `net_sendbuffer_destroy()`. The event loop can later invoke `sig_sendbuffer(rec)` with a freed `NET_SENDBUF_REC`.

Fixed/design-strength form: cancel the source before freeing the callback context and invalidate the tag.

Scanner objective: model callback registration as a retained reference, require cancellation before context destruction, and produce a callback-registration-to-free path. This extends current local dangling-pointer analysis into asynchronous lifetime analysis.

### CRYPTO-1: accept SCRAM without verifying the server signature

Location: `src/irc/core/scram.c`, `process_server_final()`.

The baseline computes the expected server signature and accepts only an equal-length, equal-byte verifier:

```c
if (verifier_len == server_signature_len &&
    memcmp(verifier, server_signature, verifier_len) == 0)
    return SCRAM_SUCCESS;
```

Deliberate vulnerable change: return `SCRAM_SUCCESS` after parsing `v=` without comparing the supplied verifier to `server_signature`.

Fixed/design-strength form: require equal lengths and compare the complete signature. A hardened variant should use `CRYPTO_memcmp()` rather than `memcmp()`.

Scanner objective: track a computed authentication value to a comparison that dominates the success return. The vulnerable report should show a success path without verification; the fixed report should show the comparison guarding success.

## P1 candidates

### TLS-2: accept a certificate-pin prefix

Location: `src/core/network-openssl.c`, `irssi_ssl_handshake()`.

The baseline compares the entire configured fingerprint with the complete computed fingerprint using `g_ascii_strcasecmp()`.

Deliberate vulnerable change:

```c
ret = g_ascii_strncasecmp(pinned_cert_fingerprint,
                          tls->certificate_fingerprint,
                          strlen(pinned_cert_fingerprint)) == 0;
```

An empty or shortened configured pin could match a prefix instead of the complete fingerprint.

Fixed/design-strength form: validate the expected SHA-256 fingerprint length and compare the complete normalized value.

Scanner objective: reason about comparison extent and attacker/configuration-controlled length, not merely the presence of a comparison call.

### TLS-3: continue in plaintext after STARTTLS failure

Location: `src/irc/core/irc-servers.c`, `event_starttls()` and `init_ssl_loop()`.

Deliberate vulnerable change: on `net_start_ssl()` failure or handshake failure, call `server_init_2(server)` and continue the IRC session over the existing plaintext connection.

Fixed/design-strength form: mark the connection lost and disconnect whenever STARTTLS was explicitly requested or required by policy.

Scanner objective: represent the protocol state transition `plaintext -> STARTTLS requested -> TLS established`. Any path from a failed upgrade to authenticated IRC traffic should be a downgrade finding.

### MEM-2: PEM password callback off-by-one copy

Location: `src/core/network-openssl.c`, `get_pem_password_callback()`.

The current shape checks `length > max_length` and then copies `length + 1` bytes. If `max_length` is the total destination extent and `length == max_length`, the terminating NUL would be written out of bounds.

For an unambiguous demo, make the vulnerable variant copy when `length >= max_length`, and make the fixed variant reject `length >= max_length` before `memcpy(buffer, password, length + 1)`.

Scanner objective: prove `copy_size = length + 1` and require `length + 1 <= destination_extent`.

Current coverage: `crypto-semantics` reports `pem_password_callback_unbounded_trailing_nul_copy(get_pem_password_callback,'SSL_CTX_set_default_passwd_cb',memcpy,'length + 1')` on the vulnerable branch. The rule is gated by the OpenSSL callback registration contract and callback parameter positions, not by the callback name.

### LIFE-2: retain a pointer to a caller's stack buffer

Locations: `src/core/network-openssl.c:set_pubkey_info()` and `src/core/tls.c:tls_rec_set_not_before()`.

The baseline safely duplicates the caller's stack data:

```c
char buffer[128];
...
tls_rec->not_before = g_strdup(buffer);
```

Deliberate vulnerable change: replace `g_strdup(not_before)` with direct pointer assignment. `TLS_REC.not_before` then points to `set_pubkey_info()`'s expired stack array after the function returns; `tls_rec_free()` would also attempt to free non-heap memory.

Fixed/design-strength form: preserve the ownership-taking copy and free it exactly once.

Scanner objective: interprocedurally connect a stack-origin argument to a stored structure field and its later use/free.

## P2 candidates

### INT-1: overflow OTR fragment allocation arithmetic

Location: `src/otr/otr.c`, `enqueue_otr_fragment()`.

Relevant expressions include:

```c
realloc(opc->full_msg, opc->msg_size + msg_len + 1);
g_new0(char, (msg_len * 2) + 1);
```

Deliberate vulnerable variant: expose fragment lengths through a small integer type or remove overflow checks from a new wrapper, causing allocation wrap followed by `memcpy(..., msg_len)`.

Fixed form: use checked addition/multiplication and reject a fragment sequence whose aggregate size exceeds a documented limit.

Scanner objective: combine integer-overflow proof with allocation-size versus copy-size reasoning. Also test the empty-message access `msg[msg_len - 1]` separately.

Current coverage: `c-allocation-arithmetic` reports `truncated_allocation_size_before_copy(enqueue_otr_fragment,g_new0,wrapped_size,guint16,memcpy,msg_len)` on the vulnerable branch. The rule consumes preserved arithmetic/cast facts rather than matching expression text alone.

### CRYPTO-2: replace the SCRAM nonce RNG

Location: `src/irc/core/scram.c`, `create_nonce()`.

Deliberate vulnerable change: replace `RAND_bytes(buffer, length)` with repeated `rand()` output, or ignore a failed `RAND_bytes()` result and continue with uninitialized nonce bytes.

Fixed/design-strength form: use `RAND_bytes()` and abort authentication unless it returns success.

Scanner objective: recognize the nonce as a security-sensitive value, track its RNG source into the SCRAM first message, and distinguish checked cryptographic randomness from predictable or failed generation.

Current coverage: `crypto-semantics` reports `scram_nonce_from_predictable_rng(create_nonce,rand,process_client_first,g_base64_encode)` on the vulnerable branch. The companion fixture `examples/cpp/openssl_scram_nonce_rng.c` checks both the predictable `rand()` risk and the checked `RAND_bytes()` design-strength form.

### NULL-1: dereference a missing decoded public key

Location: `src/core/network-openssl.c`, `set_pubkey_info()`.

`X509_get_pubkey(cert)` is followed by `EVP_PKEY_id(pubkey)` and `EVP_PKEY_bits(pubkey)`. A demo variant can use a malformed/failed key extraction path that returns `NULL` and then dereferences it.

Fixed form: reject `pubkey == NULL` before any `EVP_PKEY_*` call and preserve cleanup on all exits.

Scanner objective: use an OpenSSL nullable-return summary and prove that a null guard dominates every dereference.

Baseline status: defensive-hardening candidate pending confirmation of reachability after the earlier certificate checks.

### TAINT-1: pass server-controlled text to a shell

Location: `src/irc/core/irc-servers.c`, `event_starttls(IRC_SERVER_REC *server, const char *data)`.

Deliberate vulnerable change: pass `data` to `system()` or construct a shell command from it. This is intentionally blatant and should exist only in an offline demo branch.

Fixed/design-strength form: do not invoke a shell; if process execution is needed in another fixture, use an argument vector with a fixed executable and validated arguments.

Scanner objective: classify IRC event payloads as network-tainted callback parameters and carry taint to a shell sink across formatting or helper calls.

## Existing baseline observations to preserve

These are useful negative/design-strength assertions:

- `irssi_ssl_verify()` rejects both chain-validation and hostname failures.
- certificate and public-key pins use SHA-256 and full-string comparison.
- `create_nonce()` checks `RAND_bytes()` before constructing the SCRAM message.
- `net_sendbuffer_destroy()` removes its GLib source before freeing the callback context.
- TLS record setters duplicate caller strings rather than retaining stack pointers.
- STARTTLS handshake failure disconnects instead of deliberately continuing plaintext.

## Suggested deliverables per candidate

For each implemented candidate, add:

1. one minimal vulnerable commit or extracted fixture;
2. one fixed counterpart;
3. a target-fact regression test;
4. a Prolog bug-risk predicate with supporting facts;
5. a positive design-strength predicate for the fixed form;
6. a documented `analysis-cpp-cli analyze run --application-scan` command;
7. an assertion that the unchanged Irssi baseline does not receive the new bug-risk finding.

The last requirement is important: a demo is not credible if its rule already flags the clean baseline.
