# DustBowl Games

[![Website](https://img.shields.io/badge/web-dustbowl.games-EA631F?style=flat-square)](https://dustbowl.games)
[![Fleet Status](https://img.shields.io/badge/status-status.dustbowl.games-2EA043?style=flat-square)](https://status.dustbowl.games)
[![Hypervisor](https://img.shields.io/badge/hypervisor-Proxmox%20VE-E57000?style=flat-square)](https://www.proxmox.com/)
[![Kubernetes](https://img.shields.io/badge/kubernetes-RKE2-326CE5?style=flat-square)](https://docs.rke2.io/)
[![Runtime](https://img.shields.io/badge/platform-.NET%2010-512BD4?style=flat-square)](https://dotnet.microsoft.com/)
[![Discord](https://img.shields.io/badge/discord-dustbowlgames-5865F2?style=flat-square)](https://discord.gg/dustbowlgames)
[![Twitch](https://img.shields.io/badge/twitch-dustbowlgames-9146FF?style=flat-square)](https://twitch.tv/dustbowlgames)

**Built for players who give a damn. Real hardware, real backups, real monitoring. No ads. Ever.**

DustBowl Games operates whitelisted, member-funded game server communities on bare-metal on-premise infrastructure. Every server we run is purpose-built with custom mods, active moderation, and real operations behind it. We also rescue and harden dying or legacy game communities that commercial panel hosts will not touch, and we stream the infrastructure work live because we have nothing to hide.

---

## Architecture at a Glance

```mermaid
flowchart LR
  subgraph Edge["Edge & Ingress"]
    CF["Cloudflare Edge & Tunnels"]
    CS["CrowdSec IDS"]
    TR["Traefik Ingress (MetalLB L2)"]
    CF --> TR
    CS -.-> TR
  end

  subgraph Cluster["RKE2 Kubernetes on Proxmox VE (5 CP + 3 Workers)"]
    WEB["DustBowl.Games Web (Blazor / ASP.NET Core)"]
    WRD["Warden Control Plane (.NET 10)"]
    BIL["Billing & Entitlements (Stripe + CloudEvents)"]
    BOT["Stateful Discord Gateways & Editorial CMS"]
    DB["CloudNativePG (PostgreSQL) & Valkey/Redis"]
    LH["Longhorn Distributed Storage"]
    TR --> WEB
    WEB --> WRD
    WEB --> BIL
    BIL --> BOT
    WEB --> DB
    WRD --> DB
    BIL --> DB
    DB --> LH
  end

  subgraph Fleet["Bare-Metal Proxmox VE Cluster (3 Nodes, ZFS NVMe)"]
    GS["Isolated Game Servers (LXC / Docker, 59+ Eggs)"]
    WRD --> GS
  end

  subgraph Ops["GitOps, Observability & DR"]
    GHA["GitHub Actions (.github OSS Security Gates)"]
    ARGO["Argo CD + Image Updater (GHCR)"]
    OBS["Prometheus + Grafana + OpenTelemetry + Upptime"]
    DR["Proxmox Backup Server + Wasabi S3"]
    GHA --> ARGO --> Cluster
    Cluster --> OBS
    Fleet --> DR
    DB --> DR
  end
```

---

## Production Infrastructure Stack

Our production platform runs on a 3-node bare-metal [Proxmox VE](https://www.proxmox.com/) cluster (Corosync HA over dedicated inter-node networking with ZFS NVMe mirror pools) hosting an [RKE2](https://docs.rke2.io/) Kubernetes cluster (5 HA control-plane/etcd nodes with `kube-vip` and 3 dedicated worker nodes) alongside isolated game-server workloads.

| Layer | Technology | Role |
|---|---|---|
| **Hypervisor** | Proxmox VE 8.x | 3-node bare-metal HA cluster with ZFS NVMe mirrors |
| **Kubernetes** | RKE2 on Ubuntu 24.04 LTS | 5-node HA control plane + etcd (`kube-vip`) and 3 worker nodes |
| **Networking & CNI** | Canal (Calico + Flannel), MetalLB (L2) | Pod networking, network policies, and bare-metal load balancing |
| **Ingress & Edge** | Traefik, Cloudflare Tunnels, cert-manager | Multi-replica L7 ingress, encrypted edge tunnels, automated TLS |
| **Distributed Storage** | Longhorn | Replicated block storage across worker nodes with scheduled snapshots |
| **Databases & Messaging** | CloudNativePG, MariaDB Operator, Valkey/Redis | HA PostgreSQL clusters, relational game backends, streams, and CloudEvents |
| **Game Control Plane** | Warden (.NET 10) | Internal control plane provisioning Proxmox LXC/Docker game servers |
| **GitOps & Delivery** | Argo CD, Argo CD Image Updater, Helm 3, GHCR | Declarative cluster state and automated container digest promotion |
| **Backups & DR** | Proxmox Backup Server (PBS) + Wasabi S3 | Daily deduplicated VM backups, hourly etcd snapshots, CNPG WAL archiving |
| **Observability** | Prometheus, Grafana, Alertmanager, InfluxDB, OpenTelemetry | Full-stack metrics, alert routing, telemetry, and [public Upptime status](https://status.dustbowl.games) |
| **Identity & Access** | Teleport CE, Authentik, Vaultwarden HA | Zero-trust SSH/K8s gateway, OIDC/SAML SSO, and HA secrets vault |
| **Policy & Intrusion Defense** | Kubewarden, CrowdSec, CIS Benchmark Operator | Kubernetes admission policy enforcement, collaborative IDS, CIS auditing |

---

## Platform Services

Instead of bolting everything onto a single monolith or generic hosting panel, DustBowl Games runs a decoupled .NET platform behind Argo CD:

- **Warden (Game Server Control Plane)**: Custom .NET 10 control plane and per-host node agents managing isolated game servers on Proxmox/LXC-Docker. Includes a Pterodactyl egg parser and renderer covering 59+ game definitions plus a deterministic simulation provider for full local development without live hypervisors.
- **Public Web & Customer Portal**: Blazor and ASP.NET Core storefront, server catalog, account management, and a narrow scoped-key gateway in front of internal Warden APIs.
- **Commerce & Entitlements**: Independent Stripe billing microservice backed by dedicated CloudNativePG PostgreSQL storage, ingesting webhooks and broadcasting platform-wide entitlement updates over CloudEvents.
- **Stateful Discord Gateway Daemons**: Dedicated long-running bot workloads isolated from web deployments so WebSocket sessions stay connected and Discord rate-limit buckets remain stable across releases.
- **Editorial & Media Pipeline**: Gaming news CMS, Consumer Trust Index (CTI) engine, Redis-backed mail worker, and automated Steam/IGDB artwork sync serving canonical assets via Cloudflare R2.

---

## Engineering & Security Standards

We apply the same rigor to game hosting that production SaaS and infrastructure teams expect:

- **Zero-Cost OSS DevSecOps Gates**: Every repository inherits reusable GitHub Actions workflows from [`DustBowl-Games/.github`](https://github.com/DustBowl-Games/.github) running OSS Gitleaks secret scanning, Trivy (filesystem, IaC, and container image scanning), Semgrep SAST with custom code-hygiene rules, and Dockerfile/Helm/Kubernetes safety audits.
- **Runner Isolation**: Internal builds execute on self-hosted Linux runners while untrusted external fork pull requests automatically route to ephemeral `ubuntu-latest` runners.
- **Strict Build & Test Discipline**: .NET services compile with `TreatWarningsAsErrors=true`, strict Roslyn analyzers, and Stryker .NET mutation testing quality gates on critical paths so tests actually verify behavior instead of chasing coverage numbers.
- **Immutable Promotion**: Services promote staging-first via pinned GHCR image digests reconciled into Kubernetes by Argo CD and Argo CD Image Updater.

---

## Public Repositories

Most platform services, Helm desired state, and internal runbooks live in private repositories. Here is what we maintain publicly:

| Repository | Description |
|---|---|
| [`DustBowl-Games/status`](https://github.com/DustBowl-Games/status) | Public uptime monitor and fleet telemetry status page powered by Upptime, live at [status.dustbowl.games](https://status.dustbowl.games). |
| [`DustBowl-Games/Discord-Conduit`](https://github.com/DustBowl-Games/Discord-Conduit) | MIT-licensed cross-platform desktop app (.NET / Avalonia) for migrating Discord messages, attachments, and reactions across channels and threads while preserving original author identity. |
| [`DustBowl-Games/.github`](https://github.com/DustBowl-Games/.github) | Organization profile, canonical reusable GitHub Actions CI and DevSecOps workflows, shared Semgrep rules, and security disclosure policy. |

---

## Security & Responsible Disclosure

Please do not open public GitHub issues for security vulnerabilities. Report issues privately to **security@dustbowl.games** (or via GitHub Private Vulnerability Reporting where enabled). We acknowledge reports within **48 hours**. Full policy: [`SECURITY.md`](https://github.com/DustBowl-Games/.github/blob/main/SECURITY.md).

---

## Find Us

| Channel | Link |
|---|---|
| Website | [dustbowl.games](https://dustbowl.games) |
| Game Servers | [dustbowl.games/game-servers](https://dustbowl.games/game-servers) |
| Apply for Access | [join.dustbowl.games](https://join.dustbowl.games) |
| Fleet Status | [status.dustbowl.games](https://status.dustbowl.games) |
| Discord | [discord.gg/dustbowlgames](https://discord.gg/dustbowlgames) |
| Twitch | [twitch.tv/dustbowlgames](https://twitch.tv/dustbowlgames) |
