# DustBowl.Games

[![Website](https://img.shields.io/badge/web-dustbowl.games-EA631F?style=flat-square&labelColor=161B22)](https://dustbowl.games)
[![Status](https://img.shields.io/badge/status-status.dustbowl.games-2EA043?style=flat-square&labelColor=161B22)](https://status.dustbowl.games)
[![Discord](https://img.shields.io/badge/discord-dustbowlgames-5865F2?style=flat-square&labelColor=161B22)](https://discord.gg/dustbowlgames)
[![Twitch](https://img.shields.io/badge/twitch-dustbowlgames-9146FF?style=flat-square&labelColor=161B22)](https://twitch.tv/dustbowlgames)

**Built for players who give a damn. Real hardware, real backups, real monitoring. No ads. Ever.**

DustBowl Games operates whitelisted, member-funded game server communities on bare-metal on-premise infrastructure. Every server ships with custom mods, active moderation, and real operations behind it. We also rescue and harden dying or legacy game communities that commercial panel hosts will not touch, and we stream the infrastructure work live.

## Production Stack

Our platform runs on a 3-node bare-metal [Proxmox VE](https://www.proxmox.com/) cluster (Corosync HA, ZFS NVMe mirrors) hosting an [RKE2](https://docs.rke2.io/) Kubernetes cluster (5 HA control-plane/etcd nodes and 3 worker nodes) alongside isolated game-server workloads.

| Layer | Technology | Role |
|---|---|---|
| **Hypervisor** | Proxmox VE 8.x | 3-node bare-metal HA cluster with ZFS NVMe mirrors |
| **Kubernetes** | RKE2, Ubuntu 24.04 LTS | 5 HA control-plane/etcd nodes (kube-vip) and 3 workers |
| **Networking** | Canal CNI, MetalLB | Pod networking, network policies, L2 load balancing |
| **Ingress** | Traefik, Cloudflare Tunnels | Multi-replica L7 routing, edge tunnels, cert-manager TLS |
| **Storage** | Longhorn | Replicated block storage across workers with snapshots |
| **Databases** | CloudNativePG, MariaDB, Valkey | HA PostgreSQL clusters, game backends, CloudEvents streams |
| **Game Fleet** | Warden (.NET 10) | Internal control plane for Proxmox LXC/Docker game servers |
| **GitOps** | Argo CD, Image Updater, Helm 3 | Declarative cluster state and GHCR digest promotion |
| **Backups** | Proxmox Backup Server, Wasabi S3 | Daily VM backups, hourly etcd snapshots, CNPG WAL archiving |
| **Observability** | Prometheus, Grafana, OpenTelemetry | Metrics, Alertmanager routing, InfluxDB, public Upptime |
| **Identity** | Teleport CE, Authentik, Vaultwarden | Zero-trust SSH/K8s access, OIDC/SAML SSO, HA vault |
| **Security** | Kubewarden, CrowdSec, CIS Operator | Admission policies, collaborative IDS, CIS auditing |

## Platform Services

DustBowl runs a decoupled .NET service architecture managed through Argo CD rather than a generic hosting panel:

- **Warden**: Internal .NET 10 game-server control plane and Proxmox host agents supporting Pterodactyl eggs and a local simulation provider for offline testing.
- **Web & Customer Portal**: ASP.NET Core / Blazor storefront, server catalog, customer portal, and scoped-key gateway in front of internal Warden APIs.
- **Billing & Entitlements**: Dedicated Stripe microservice backed by CloudNativePG that ingests webhooks and broadcasts entitlement events over CloudEvents.
- **Discord Gateways**: Isolated stateful bot daemons separated from web releases to keep WebSocket connections and rate-limit buckets stable.
- **Editorial & Media**: Gaming news CMS, Consumer Trust Index (CTI), Redis-backed mail worker, and automated Steam/IGDB artwork sync to Cloudflare R2.

## Engineering & Security

- **OSS DevSecOps Gates**: Org-wide reusable workflows in [.github](https://github.com/DustBowl-Games/.github) run Gitleaks, Trivy (filesystem, IaC, and OCI images), Semgrep SAST, and Dockerfile/Helm safety audits.
- **Runner Isolation**: Internal builds run on self-hosted Linux runners while external fork pull requests route automatically to ephemeral GitHub-hosted runners.
- **Build & Test Discipline**: .NET projects enforce `TreatWarningsAsErrors=true`, strict Roslyn analyzers, and Stryker .NET mutation testing gates on critical paths.
- **Immutable Promotion**: Services promote staging-first via pinned GHCR image digests reconciled by Argo CD.

## Public Repositories

Most platform services, Helm desired state, and internal runbooks live in private repositories. Public repositories maintained here:

| Repository | Purpose |
|---|---|
| [**status**](https://github.com/DustBowl-Games/status) | Public uptime monitor and fleet status page powered by Upptime ([status.dustbowl.games](https://status.dustbowl.games)). |
| [**Discord&#8209;Conduit**](https://github.com/DustBowl-Games/Discord-Conduit) | MIT-licensed desktop app (.NET / Avalonia) for migrating Discord messages, attachments, and reactions while preserving author identity. |
| [**.github**](https://github.com/DustBowl-Games/.github) | Org profile, reusable GitHub Actions CI/security workflows, shared Semgrep rules, and security policy. |

## Security Disclosure

Do not open public issues for security vulnerabilities. Report issues privately to **security@dustbowl.games** (or via GitHub Private Vulnerability Reporting where enabled). We acknowledge reports within 48 hours. See [SECURITY.md](https://github.com/DustBowl-Games/.github/blob/main/SECURITY.md).

---

[Website](https://dustbowl.games) · [Game Servers](https://dustbowl.games/game-servers) · [Apply](https://join.dustbowl.games) · [Fleet Status](https://status.dustbowl.games) · [Discord](https://discord.gg/dustbowlgames) · [Twitch](https://twitch.tv/dustbowlgames)
