# Initial dependency and container review

This is a preparation record dated 2026-09-11, not permanent publication clearance.
The runtime base was `gcr.io/distroless/cc-debian12:nonroot` at digest
`sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f`.
Trivy 0.74.0 reported no high/critical findings under its selected vendor
severity policy. Its full CycloneDX report includes other vendors' ratings,
which can differ. Do not treat the gate as a statement that all databases assign
low severity. The build artifacts retain the full report for assessment.

The source dependencies for the supported Linux target declare MIT, Apache-2.0,
BSD, ISC, Unicode data, Zlib, and MIT-0 licensing, often as alternatives. Cargo
Deny checks the explicit allowlist and unknown sources. This does not complete
third-party notice packaging; preserve notices before distributing release
artifacts publicly. No dependency advisory ignore list has been added.

## Dependency gate findings

The first hosted dependency check identified two advisories and one yanked
version. The lockfile updates h2 to 0.4.16 for
[RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258.html)
and chacha20 to 0.10.2. The latter replaces a yanked release.
The JWT library's supported AWS-LC provider replaces its RustCrypto provider,
removing the unused RSA implementation affected by
[RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html).
AWS-LC was already used by rustls. Identity verification still accepts only
EdDSA; positive and negative identity tests cover the provider change.
No dependency vulnerability is suppressed. Multiple dependency versions remain
warnings because supported transitive dependencies require different major
versions; the gate still rejects advisories and unknown sources.

## Accepted image finding

On 2026-12-22 the repository owner accepted
[CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838)
in Debian 13's `libc6` for 90 days. It is rated high, and Debian has fixed it only
in unstable. Debian marks it as a minor issue for Debian 13, with no separate advisory.

The flaw needs a process to use the CP1255 or CP1258 character set and call
`wcrtomb` or `wcsrtombs`. Only the yi_US locale uses CP1255, and no locale uses
CP1258. A source search of the locked Linux dependencies found no calls to those
functions or to the functions that switch locale. It did not cover Rust's standard
library and does not prove that the code is unreachable.

The image is still affected and its SBOM still lists the finding. Remove the entry
from `.trivyignore.yaml` when a fixed base image is available. The entry expires
on 2027-03-22, and the image job fails again from that date.

## Container findings

The current Dockerfile uses a digest-pinned `base-nossl-debian13` runtime.
The Debian 12 runtime scan reported CVE-2026-136270 in libc6. The
earlier switch to a base without OpenSSL addressed CVE-2026-84782 in
an unused OpenSSL package. The executable uses Rustls and links libc, libm, and the GCC support
library. The final image copies only that support library, its package records,
and GCC copyright notices from the pinned `cc-debian13` image. It retains
the no-OpenSSL base's CA certificates and non-root user. Source-image smoke
tests and fresh SBOM scans remain required. One later finding is suppressed in
the blocking scan; see [Accepted image finding](#accepted-image-finding).

The dispositions below apply to the reviewed preparation snapshot. They do not
suppress scanner results. The low/medium findings below must be revisited if
native interfaces, TLS providers, target architecture, or the image changes.
Source inspection used the workspace manifests and the bounded API/tool paths;
it does not prove that every transitive native path is unreachable. Confirmed
credential, authentication, injection or cryptographic defects must be fixed,
not accepted through this table.

| Finding | Disposition |
| --- | --- |
| [CVE-2010-4756](https://security-tracker.debian.org/tracker/CVE-2010-4756) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2018-20796](https://security-tracker.debian.org/tracker/CVE-2018-20796) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2019-1010022](https://security-tracker.debian.org/tracker/CVE-2019-1010022) | Accept for private preparation: defense-in-depth/ASLR findings require a separate memory-corruption or local observation path. No claim of universal non-exploitability; review again before public release. |
| [CVE-2019-1010023](https://security-tracker.debian.org/tracker/CVE-2019-1010023) | The server does not execute ldd or load caller-provided ELF files. Retain the finding; arbitrary command and filesystem execution are outside its tool surface. |
| [CVE-2019-1010024](https://security-tracker.debian.org/tracker/CVE-2019-1010024) | Accept for private preparation: defense-in-depth/ASLR findings require a separate memory-corruption or local observation path. No claim of universal non-exploitability; review again before public release. |
| [CVE-2019-1010025](https://security-tracker.debian.org/tracker/CVE-2019-1010025) | Accept for private preparation: defense-in-depth/ASLR findings require a separate memory-corruption or local observation path. No claim of universal non-exploitability; review again before public release. |
| [CVE-2019-9192](https://security-tracker.debian.org/tracker/CVE-2019-9192) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2022-27943](https://security-tracker.debian.org/tracker/CVE-2022-27943) | The runtime does not invoke GNU demangling tools on caller input. Retain the finding and refresh the base image. |
| [CVE-2025-27587](https://security-tracker.debian.org/tracker/CVE-2025-27587) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-18374](https://security-tracker.debian.org/tracker/CVE-2026-18374) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-19499](https://security-tracker.debian.org/tracker/CVE-2026-19499) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-19542](https://security-tracker.debian.org/tracker/CVE-2026-19542) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-42767](https://security-tracker.debian.org/tracker/CVE-2026-42767) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-5435](https://security-tracker.debian.org/tracker/CVE-2026-5435) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-5450](https://security-tracker.debian.org/tracker/CVE-2026-5450) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-54874](https://security-tracker.debian.org/tracker/CVE-2026-54874) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-5928](https://security-tracker.debian.org/tracker/CVE-2026-5928) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-6238](https://security-tracker.debian.org/tracker/CVE-2026-6238) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-63072](https://security-tracker.debian.org/tracker/CVE-2026-63072) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-63074](https://security-tracker.debian.org/tracker/CVE-2026-63074) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-63076](https://security-tracker.debian.org/tracker/CVE-2026-63076) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-6368](https://security-tracker.debian.org/tracker/CVE-2026-6368) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-6791](https://security-tracker.debian.org/tracker/CVE-2026-6791) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-75803](https://security-tracker.debian.org/tracker/CVE-2026-75803) | Not used by the application TLS/JWT path: the workspace uses rustls and AWS-LC, not OpenSSL CMP, CMS, DTLS or EVP APIs. Retain visibility and refresh the base image; not a blanket exception for future OpenSSL usage. |
| [CVE-2026-77117](https://security-tracker.debian.org/tracker/CVE-2026-77117) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
| [CVE-2026-80489](https://security-tracker.debian.org/tracker/CVE-2026-80489) | No direct application use of the affected libc interface was found. Accept for private preparation only; transitive/native-library reachability is not certified. Reassess against an updated base before public release. |
