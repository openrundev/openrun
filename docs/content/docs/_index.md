---
title: Docs
description: "Documentation for OpenRun, the open-source, self-hosted platform for enterprise internal tools. Deploy on a private server or Kubernetes with SSO, RBAC and GitOps."
summary: "Deploy internal tools on your own server or Kubernetes with GitOps, RBAC and SSO."
sidebar:
  open: true
---

OpenRun is an Apache-2.0 licensed, self-hosted platform for deploying enterprise internal tools. It is a code-first alternative to [Retool]({{< ref "compare/retool-appsmith-budibase" >}}) and a self-hosted alternative to [Replit and Lovable]({{< ref "compare/replit-lovable" >}}). Run it on a private server using Docker/Podman, or deploy it to a Kubernetes cluster.

{{< cards >}}
{{< card link="quickstart" title="Quick Start" subtitle="Install OpenRun, deploy an application and learn the core promotion workflow safely"  icon="pencil" >}}
{{< card link="installation" title="Installation" subtitle="Install and configure OpenRun on Linux, macOS or Windows using supported packages"  icon="server" >}}
{{< card link="configuration" title="Configuration" subtitle="Configure networking, authentication, RBAC, secrets, telemetry and production server operations" icon="adjustments" >}}
{{< card link="use-cases" title="Use-Cases" subtitle="Explore OpenRun deployment patterns for personal applications and secure internal team platforms" icon="map" >}}
{{< card link="use-cases/personal" title="Run OpenRun on a VPS" subtitle="Deploy self-hosted web apps on a Linux VPS with GitOps and automatic TLS" icon="server" >}}
{{< card link="applications" title="Managing apps" subtitle="Install, route, secure and manage applications across development, staging and production" icon="document-duplicate" >}}
{{< card link="applications/servicebindings" title="Database Service Bindings" subtitle="Provision isolated PostgreSQL, MySQL, SQLite and Redis access with unique app credentials; SQL Server, Oracle, MongoDB, Snowflake and ClickHouse via binding providers" icon="database_plain" >}}
{{< card link="applications/litestream" title="SQLite + Litestream" subtitle="Deploy persistent SQLite applications with Litestream replication and automatic recovery from S3" icon="cloud-upload" >}}
{{< card link="develop" title="Developing apps" subtitle="Build secure hypermedia applications with routes, templates, styling and reusable JavaScript components" icon="sparkles" >}}
{{< card link="actions" title="Action apps" subtitle="Generate secure interfaces for backend functions and operational scripts without custom frontend development" icon="terminal" >}}
{{< card link="use-cases/jenkins-rundeck-alternative" title="Jenkins and Rundeck Alternative" subtitle="Ops tools as actions in git: a web form, a CLI command and an MCP tool for AI agents, with RBAC and audit" icon="terminal" >}}
{{< card link="container" title="Containerized apps" subtitle="Build and deploy containerized applications consistently across Docker, Podman and Kubernetes" icon="docker_plain" >}}
{{< card link="app" title="Hypermedia apps" subtitle="Develop server-driven hypermedia applications with HTML routes, templates and minimal JavaScript" icon="html5_plain" >}}
{{< card link="plugins" title="Plugins" subtitle="Extend sandboxed applications with controlled APIs for storage, HTTP, containers and external services" icon="template" >}}
{{< card link="appbuilder" title="AI App Builder" subtitle="Configure agent sessions, preview apps and publish locally or through Git" icon="sparkles" >}}
{{< card link="configuration/remoteaccess" title="Remote API and MCP" subtitle="Connect remote CLI and AI clients with scoped credentials and RBAC" icon="terminal" >}}
{{< card link="reference" title="Reference" subtitle="Index of all Starlark functions and constants, grouped by where they are used" icon="book-open" >}}
{{< /cards >}}
