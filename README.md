<div align="center">

<img src="https://img.shields.io/badge/MILESTONE-100th%20Repository-4285F4?style=for-the-badge" alt="100th repository" />

# 🔐 Crane — Mutual TLS

### Registry-scoped client authentication for go-containerregistry

**Invar Gervi · Independent open-source contribution showcase**

<img src="https://skillicons.dev/icons?i=go,linux,docker,git,github" alt="Technology stack" />

![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![Security](https://img.shields.io/badge/Security-mTLS-EA4335?style=for-the-badge)
![Presubmit](https://img.shields.io/badge/Presubmit-Passed-34A853?style=for-the-badge)
![Upstream](https://img.shields.io/badge/Upstream-Not%20submitted-FBBC05?style=for-the-badge)

🟦 🟥 🟨 🟩

[Implementation](https://github.com/InvarGervi123/go-containerregistry/commit/cd93690f) · [Development branch](https://github.com/InvarGervi123/go-containerregistry/tree/feature/crane-mtls) · [Upstream issue](https://github.com/google/go-containerregistry/issues/2046)

</div>

---

## 🏆 Repository #100

A Go implementation of mutual TLS support for Crane, the container image management CLI in Google's open-source [go-containerregistry](https://github.com/google/go-containerregistry) project. The proposed feature allows a client certificate and private key to be configured for a specific registry rather than attached to every outgoing connection.

## 🛡️ Security architecture

```mermaid
flowchart TD
    A[Crane CLI] --> B[Validate mTLS configuration]
    B --> C{Registry host matches?}
    C -->|Yes| D{HTTPS?}
    D -->|Yes| E[Registry-specific TLS transport]
    D -->|No| F[Reject request]
    C -->|No| G[Standard transport]
    E --> H[Configured registry]
    G --> I[Other destination]
    style A fill:#4285F4,color:#fff,stroke:#4285F4
    style B fill:#FBBC05,color:#111,stroke:#FBBC05
    style E fill:#34A853,color:#fff,stroke:#34A853
    style F fill:#EA4335,color:#fff,stroke:#EA4335
```

- Registry-scoped client certificate selection.
- Certificate and private key loading with Go's standard TLS library.
- HTTPS enforcement for the configured registry.
- Rejection of incomplete configuration and insecure TLS mode.
- No new external dependencies.

## ⚙️ Usage

Build from the feature branch; these options are not part of an accepted upstream release.

```bash
go build -o crane ./cmd/crane
./crane catalog registry.example.com \
  --mtls-registry registry.example.com \
  --mtls-certificate client.crt \
  --mtls-key client.key
```

The registry's server certificate must be trusted by the client. Use the exact registry host and port when applicable.

## 🧪 Engineering validation

| Validation | Local result |
|---|---|
| Successful mutual TLS handshake | ✅ Passed |
| Client without certificate rejected | ✅ Passed |
| Certificate isolation against another HTTPS server | ✅ Passed |
| HTTP and insecure TLS rejection | ✅ Passed |
| Invalid configuration tests | ✅ Passed |
| CLI integration (Linux) | ✅ Passed |
| Root module race tests | ✅ Passed |
| Upstream presubmit script | ✅ Passed |
| CLI documentation generation | ✅ Completed |

```bash
go test -race ./...
./hack/presubmit.sh
```

## 📊 Contribution metrics

| Metric | Value |
|---|---|
| Milestone | 100th repository |
| Implementation language | Go |
| Files changed | 33 (including generated documentation) |
| Lines added / removed | +448 / −2 |
| Implementation commit | `cd93690f` |
| Upstream submission | Not submitted |

## 🚀 Development workflow

```mermaid
flowchart LR
    A[Issue analysis] --> B[Go implementation] --> C[Security tests] --> D[CLI integration] --> E[Presubmit] --> F[Personal fork]
    style A fill:#4285F4,color:#fff
    style B fill:#EA4335,color:#fff
    style C fill:#FBBC05,color:#111
    style D fill:#34A853,color:#fff
    style E fill:#4285F4,color:#fff
    style F fill:#34A853,color:#fff
```

## 🔗 Project links

- [Google upstream repository](https://github.com/google/go-containerregistry)
- [Feature request #2046](https://github.com/google/go-containerregistry/issues/2046)
- [Source changes](https://github.com/InvarGervi123/go-containerregistry/commit/cd93690f)
- [Feature branch](https://github.com/InvarGervi123/go-containerregistry/tree/feature/crane-mtls)
- [Original upstream README](https://github.com/google/go-containerregistry/blob/main/README.md)

---

<div align="center">

**Go · DevSecOps · Infrastructure · Container Security**

🟦 🟥 🟨 🟩

Independent fork and proposed contribution. Not affiliated with Google and not an accepted upstream contribution. Local tests are not a comprehensive security audit. CLI integration was verified on Linux only.

</div>
