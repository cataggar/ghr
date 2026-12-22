# Authenticode test fixtures

## `google-protobuf.pkcs7.der`

The `WIN_CERTIFICATE.bCertificate` payload extracted from
`monitor-windows/Google.Protobuf.dll` in
<https://github.com/boumenot/tuna/releases/download/v1.0.0/tuna-1.0.0-windows-x64.zip>.
The original v1.0.0-rc.1 release reported in cataggar/ghr#270 is no longer
available; v1.0.0 carries the same signature described in the issue.

The DLL is signed by Google LLC. Its legacy PKCS#9 countersignature
(`1.2.840.113549.1.9.6`) has `contentType = pkcs7-data`, SHA-256
`messageDigest`, and authenticated UTC `signingTime = 2026-09-17T08:27:19Z`.
The timestamp signer is DigiCert SHA256 RSA4096 Timestamp Responder 2026 1;
both chains anchor to the existing DigiCert Trusted Root G4.
No executable code is included. Extract the payload using the Python
certificate-table recipe below after extracting the DLL from the ZIP.

SHA-256:

- DLL: `0f93ce18692e0b789c41299d0d2af2b477644fc4b13482bd0680b29289603996`
- PKCS#7: `a5c7266ebe6b5b5046bd276dbe4376649e6e0c6a5f2afa66381f6df82b067240`

## `vswhere-3.1.1.pkcs7.der`

The `WIN_CERTIFICATE.bCertificate` payload extracted from `vswhere.exe` in
<https://github.com/microsoft/vswhere/releases/tag/3.1.1>.

Signed by Microsoft Corporation, with an RFC 3161 timestamp of
2022-11-15T03:01:49Z. The Microsoft Time-Stamp Service certificate has a
timestamping-only extended key usage that is not marked critical, as reported in
cataggar/ghr#273. No executable code is included. Extract the payload using the
Python certificate-table recipe below.

SHA-256:

- EXE: `e4242a785e63507ef4c7bf56cf9801fff26c77024bb8b035bfd4a4edb28dfe23`
- PKCS#7: `49c5e5dd1d89f7169abcc89a26ef976e75b637f90e2c97469618b3037e858299`

## `chain/*.der`

Synthetic P-256 certificates for the issuer and key usage checks. They were
issued with OpenSSL 4.1.0, are valid from 2026-01-01 to 2036-01-01, and their
private keys were discarded. Tests verify them at a fixed time.

| File | Issuer | Notable extensions |
|---|---|---|
| `root.der` | itself | CA |
| `intermediate.der` | root | CA, `pathlen:0` |
| `signer.der` | intermediate | code signing |
| `tsa.der` | intermediate | critical time stamping |
| `non-ca.der` | root | `CA:FALSE`, code signing |
| `non-ca-signer.der` | non-ca | code signing |
| `non-ca-tsa.der` | non-ca | critical time stamping |
| `too-deep-ca.der` | intermediate | CA, below a `pathlen:0` issuer |
| `too-deep-signer.der` | too-deep-ca | code signing |
| `no-cert-sign.der` | root | CA, `keyUsage` without `keyCertSign` |
| `no-cert-sign-signer.der` | no-cert-sign | code signing |
| `tls.der` | root | server authentication only |
| `legacy-root.der` | itself | CA |
| `legacy-tsa.der` | legacy-root | time stamping, not critical |

`openssl verify` with `-purpose codesign` or `-purpose timestampsign` accepts
`signer.der` and `tsa.der`, and rejects `tls.der` and every certificate issued
by `non-ca`, `too-deep-ca`, or `no-cert-sign`. It also rejects `legacy-tsa.der`,
because OpenSSL requires the time stamping usage to be critical.

`legacy-countersignature.der` is a PKCS#9 countersignature `SignerInfo` by
`legacy-tsa` over the ASCII bytes `ghr test signature`, with a `signingTime` of
2026-06-01T12:00:00Z.

## `git-lfs-windows-v3.7.1.pkcs7.der`

The `WIN_CERTIFICATE.bCertificate` payload (a PKCS#7 `ContentInfo`
carrying Authenticode `SignedData`) extracted from the certificate
table of `git-lfs-windows-v3.7.1.exe`, published at
<https://github.com/git-lfs/git-lfs/releases/tag/v3.7.1>.

Signed by GitHub, Inc. and chaining to Microsoft Identity Verification
Root Certificate Authority 2020. The signer leaf is one of Microsoft's
short-lived EOC code-signing certificates (valid 2025-10-16 to
2025-10-19), so the fixture is only used for **parsing** coverage —
tests must not validate it against the wall clock.

Regenerate with:

```sh
ghr download --skip-verify git-lfs/git-lfs/git-lfs-windows-v3.7.1.exe
python3 - <<'PY'
import struct
b = open('git-lfs-windows-v3.7.1.exe', 'rb').read()
e_lfanew = struct.unpack_from('<I', b, 0x3C)[0]
opt_off = e_lfanew + 24
plus = struct.unpack_from('<H', b, opt_off)[0] == 0x20b
sec = opt_off + (112 if plus else 96) + 4 * 8
off, size = struct.unpack_from('<II', b, sec)
dwlen = struct.unpack_from('<I', b, off)[0]
open('git-lfs-windows-v3.7.1.pkcs7.der', 'wb').write(b[off + 8:off + dwlen])
PY
```
